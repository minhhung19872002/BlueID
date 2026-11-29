using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

public enum WebAuthnPurpose { Register, SignIn, SecondFactor }

/// <summary>Options for navigator.credentials.create/get in their JSON form (base64url strings) plus the signed state to send back.</summary>
public sealed record WebAuthnChallenge(string State, JsonElement PublicKey);

/// <summary>
/// Passkeys and security keys (PROMPT 6.1) on top of <see cref="WebAuthnVerifier"/>. The challenge travels in a signed,
/// encrypted, 5-minute state (Data Protection) and is accepted once (auth.used_tokens). Registration asks for a
/// discoverable credential with user verification, so every key registered can also sign in without a password.
/// </summary>
public sealed class WebAuthnService(
    BlueIdDbContext db, BidSettings settings, IDataProtectionProvider protection, PolicyReader policies, MfaService mfa,
    TimeProvider clock)
{
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);
    private ITimeLimitedDataProtector Protector => protection.CreateProtector("blueid.webauthn").ToTimeLimitedDataProtector();

    public RelyingParty Rp => RelyingParty.FromIssuer(settings.Issuer);

    private sealed record State(string Challenge, WebAuthnPurpose Purpose, Guid? UserId, bool RequireUv);

    public async Task<WebAuthnChallenge> CreationOptionsAsync(User user, CancellationToken ct)
    {
        await mfa.EnsureRoomAsync(user.Id, MfaMethodType.Webauthn, ct);
        var policy = await policies.MfaAsync(user.TenantId, ct);
        var existing = await db.MfaMethods.IgnoreQueryFilters()
            .Where(m => m.UserId == user.Id && m.Type == MfaMethodType.Webauthn && m.DeletedAt == null)
            .Select(m => new { m.CredentialId, m.Transports }).ToListAsync(ct);
        var (state, challenge) = NewState(WebAuthnPurpose.Register, user.Id, requireUv: true);
        var options = new
        {
            rp = new { id = Rp.Id, name = "BlueID" },
            user = new { id = Base64Url.Encode(user.Id.ToByteArray(bigEndian: true)), name = user.UserPrincipalName, displayName = user.DisplayName },
            challenge,
            pubKeyCredParams = Cose.Supported.Select(a => new { type = "public-key", alg = a }),
            timeout = (int)Timeout.TotalMilliseconds,
            excludeCredentials = existing.Select(e => new { type = "public-key", id = Base64Url.Encode(e.CredentialId!), transports = JsonSerializer.Deserialize<string[]>(e.Transports) }),
            authenticatorSelection = new { residentKey = "required", requireResidentKey = true, userVerification = "required" },
            attestation = policy.PasskeyAttestation == PasskeyAttestation.Packed ? "direct" : "none",
        };
        return new WebAuthnChallenge(state, JsonSerializer.SerializeToElement(options));
    }

    /// <summary>Verifies and stores a new credential; returns recovery codes when it is the person's first second factor.</summary>
    public async Task<IReadOnlyList<string>?> RegisterAsync(User user, string state, string credentialJson, string? name, Actor actor, CancellationToken ct)
    {
        var s = Read(state, WebAuthnPurpose.Register) ?? throw new WebAuthnException("state_invalid");
        if (s.UserId != user.Id)
        {
            throw new WebAuthnException("state_other_user");
        }

        var c = Credential.Parse(credentialJson);
        if (c.AttestationObject is null)
        {
            throw new WebAuthnException("attestation_missing");
        }

        var policy = await policies.MfaAsync(user.TenantId, ct);
        var result = WebAuthnVerifier.VerifyRegistration(Rp, Base64Url.Decode(s.Challenge), c.ClientDataJson, c.AttestationObject, true,
            policy.PasskeyAttestation == PasskeyAttestation.Packed);
        if (!CryptographicOperations.FixedTimeEquals(result.CredentialId, c.RawId))
        {
            throw new WebAuthnException("credential_id_mismatch");
        }

        // Allowed models (docs/00 D31): told to the person, unlike verification failures — they need to use another key.
        if (policy.PasskeyAttestation == PasskeyAttestation.Packed && policy.AllowedAaguids.Count > 0 &&
            !(result.Aaguid is { } aaguid && policy.AllowedAaguids.Contains(aaguid)))
        {
            throw AppException.Unprocessable("authenticator_not_allowed");
        }

        await UseOnceAsync(s, ct);
        var row = new MfaMethod
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            Type = MfaMethodType.Webauthn,
            Name = MfaService.CleanName(name, "Passkey"),
            CredentialId = result.CredentialId,
            PublicKey = result.PublicKey,
            SignCount = result.SignCount,
            Aaguid = result.Aaguid,
            Transports = JsonSerializer.Serialize(c.Transports),
            IsPasskey = result.UserVerified,
            AttestationFormat = result.Format,
        };
        return await mfa.ConfirmAsync(user, row, actor, ct);
    }

    /// <summary>
    /// Options for an assertion. Without a user: passkey sign-in (discoverable credentials, user verification required).
    /// With a user: their registered keys as the second factor after the password.
    /// </summary>
    public async Task<WebAuthnChallenge> RequestOptionsAsync(User? user, CancellationToken ct)
    {
        var purpose = user is null ? WebAuthnPurpose.SignIn : WebAuthnPurpose.SecondFactor;
        var (state, challenge) = NewState(purpose, user?.Id, requireUv: user is null);
        var allow = user is null
            ? []
            : await db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == user.Id && m.Type == MfaMethodType.Webauthn && m.ConfirmedAt != null && m.DeletedAt == null)
                .Select(m => new { m.CredentialId, m.Transports }).ToListAsync(ct);
        var options = new
        {
            challenge,
            timeout = (int)Timeout.TotalMilliseconds,
            rpId = Rp.Id,
            allowCredentials = allow.Select(a => new { type = "public-key", id = Base64Url.Encode(a.CredentialId!), transports = JsonSerializer.Deserialize<string[]>(a.Transports) }),
            userVerification = user is null ? "required" : "preferred",
        };
        return new WebAuthnChallenge(state, JsonSerializer.SerializeToElement(options));
    }

    /// <summary>
    /// Verifies an assertion. For a passkey sign-in the user comes from the credential (and must match the user handle);
    /// for a second factor the credential must belong to <paramref name="expectedUser"/>.
    /// </summary>
    public async Task<(User User, FactorResult Result)> AuthenticateAsync(string state, string credentialJson, User? expectedUser, CancellationToken ct)
    {
        var purpose = expectedUser is null ? WebAuthnPurpose.SignIn : WebAuthnPurpose.SecondFactor;
        var s = Read(state, purpose) ?? throw new WebAuthnException("state_invalid");
        if (expectedUser is not null && s.UserId != expectedUser.Id)
        {
            throw new WebAuthnException("state_other_user");
        }

        var c = Credential.Parse(credentialJson);
        if (c.AuthenticatorData is null || c.Signature is null)
        {
            throw new WebAuthnException("assertion_missing");
        }

        var method = await db.MfaMethods.IgnoreQueryFilters()
            .FirstOrDefaultAsync(m => m.CredentialId == c.RawId && m.Type == MfaMethodType.Webauthn && m.ConfirmedAt != null && m.DeletedAt == null, ct)
            ?? throw new WebAuthnException("credential_unknown");
        if (expectedUser is not null && method.UserId != expectedUser.Id)
        {
            throw new WebAuthnException("credential_other_user");
        }

        if (expectedUser is null && (c.UserHandle is null || !CryptographicOperations.FixedTimeEquals(c.UserHandle, method.UserId.ToByteArray(bigEndian: true))))
        {
            throw new WebAuthnException("user_handle_mismatch");
        }

        var result = WebAuthnVerifier.VerifyAssertion(Rp, Base64Url.Decode(s.Challenge), c.RawId, c.ClientDataJson, c.AuthenticatorData, c.Signature,
            method.PublicKey!, s.RequireUv);
        if (!WebAuthnVerifier.CounterAcceptable(method.SignCount, result.SignCount))
        {
            throw new WebAuthnException("counter_regressed");
        }

        await UseOnceAsync(s, ct);
        var now = clock.GetUtcNow();
        // The counter only moves forward, atomically: a replayed or cloned assertion racing this one loses.
        var n = await db.Database.ExecuteSqlAsync($"""
            UPDATE auth.mfa_methods SET sign_count = {result.SignCount}, last_used_at = {now}
            WHERE id = {method.Id} AND (sign_count < {result.SignCount} OR (sign_count = 0 AND {result.SignCount} = 0))
            """, ct);
        if (n == 0)
        {
            throw new WebAuthnException("counter_regressed");
        }

        var user = expectedUser ?? await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == method.UserId && u.DeletedAt == null, ct)
            ?? throw new WebAuthnException("credential_unknown");
        // RFC 8176: hwk = proof of possession of a hardware-secured key; user = user presence/verification gesture.
        IReadOnlyList<string> amr = result.UserVerified ? ["hwk", "user"] : ["hwk"];
        return (user, new FactorResult(true, amr, null, method));
    }

    private (string State, string Challenge) NewState(WebAuthnPurpose purpose, Guid? userId, bool requireUv)
    {
        var challenge = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var state = Protector.Protect(JsonSerializer.Serialize(new State(challenge, purpose, userId, requireUv)), clock.GetUtcNow() + Timeout);
        return (state, challenge);
    }

    private State? Read(string? state, WebAuthnPurpose purpose)
    {
        if (string.IsNullOrEmpty(state) || state.Length > 4096)
        {
            return null;
        }

        try
        {
            var s = JsonSerializer.Deserialize<State>(Protector.Unprotect(state, out var expires));
            return s is not null && s.Purpose == purpose && expires > clock.GetUtcNow() ? s : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private async Task UseOnceAsync(State s, CancellationToken ct)
    {
        var n = await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('webauthn', {s.Challenge}, {clock.GetUtcNow() + Timeout})
            ON CONFLICT (kind, value) DO NOTHING
            """, ct);
        if (n == 0)
        {
            throw new WebAuthnException("challenge_reused");
        }
    }

    /// <summary>A PublicKeyCredential in its JSON form (PublicKeyCredential.toJSON / WebAuthn L3 5.1.8).</summary>
    private sealed record Credential(byte[] RawId, byte[] ClientDataJson, byte[]? AttestationObject, byte[]? AuthenticatorData, byte[]? Signature,
        byte[]? UserHandle, string[] Transports)
    {
        public static Credential Parse(string json)
        {
            if (string.IsNullOrEmpty(json) || json.Length > 64 * 1024)
            {
                throw new WebAuthnException("credential_malformed");
            }

            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
                var root = doc.RootElement;
                if (root.GetProperty("type").GetString() != "public-key")
                {
                    throw new WebAuthnException("credential_type");
                }

                var rawId = Base64Url.Decode(root.GetProperty("rawId").GetString()!);
                if (!string.Equals(root.GetProperty("id").GetString(), Base64Url.Encode(rawId), StringComparison.Ordinal))
                {
                    throw new WebAuthnException("credential_id_mismatch");
                }

                var r = root.GetProperty("response");
                byte[]? Opt(string name) => r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? Base64Url.Decode(v.GetString()!) : null;
                var transports = r.TryGetProperty("transports", out var t) && t.ValueKind == JsonValueKind.Array
                    ? t.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length is > 0 and <= 32).Take(8).ToArray()
                    : [];
                return new Credential(rawId, Opt("clientDataJSON") ?? throw new WebAuthnException("client_data_missing"), Opt("attestationObject"),
                    Opt("authenticatorData"), Opt("signature"), Opt("userHandle"), transports);
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
            {
                throw new WebAuthnException("credential_malformed");
            }
        }
    }
}
