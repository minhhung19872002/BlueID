using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace BlueID.Infrastructure.WebAuthn;

/// <summary>The relying party: RP ID (the issuer's host) and the one origin allowed to talk to it.</summary>
public sealed record RelyingParty(string Id, string Origin)
{
    public static RelyingParty FromIssuer(string issuer)
    {
        var u = new Uri(issuer);
        return new RelyingParty(u.Host, u.GetLeftPart(UriPartial.Authority));
    }
}

public sealed record RegistrationResult(
    byte[] CredentialId, byte[] PublicKey, long SignCount, Guid Aaguid, bool UserVerified, bool BackupEligible, string Format, bool AttestationVerified);

public sealed record AssertionResult(byte[] CredentialId, long SignCount, bool UserVerified);

/// <summary>
/// Server side of WebAuthn Level 2 (PROMPT 6.1), written against the "Registering a New Credential" (7.1) and "Verifying
/// an Authentication Assertion" (7.2) procedures. Everything that can be checked is checked: type, challenge (fixed-time),
/// exact origin, no cross-origin, RP ID hash, UP, UV when required, flags consistency, attested credential data, COSE key,
/// attestation statement (none / packed), signature. The caller keeps the challenge single-use and the counter rule.
/// </summary>
public static class WebAuthnVerifier
{
    private const byte FlagUp = 0x01;
    private const byte FlagUv = 0x04;
    private const byte FlagBe = 0x08;
    private const byte FlagBs = 0x10;
    private const byte FlagAt = 0x40;
    private const byte FlagEd = 0x80;
    public const int MaxCredentialIdLength = 1023;

    public static RegistrationResult VerifyRegistration(
        RelyingParty rp, ReadOnlySpan<byte> expectedChallenge, ReadOnlySpan<byte> clientDataJson, ReadOnlySpan<byte> attestationObject,
        bool requireUserVerification, bool requireAttestation)
    {
        CheckClientData(clientDataJson, "webauthn.create", expectedChallenge, rp);
        CborMap att;
        try
        {
            att = Cbor.Decode(attestationObject) as CborMap ?? throw new WebAuthnException("attestation_not_a_map");
        }
        catch (CborException)
        {
            throw new WebAuthnException("attestation_malformed");
        }

        string fmt;
        byte[] authData;
        CborMap attStmt;
        try
        {
            fmt = att.Get<string>("fmt");
            authData = att.Get<byte[]>("authData");
            attStmt = att.Get<CborMap>("attStmt");
        }
        catch (CborException)
        {
            throw new WebAuthnException("attestation_malformed");
        }

        var parsed = ParseAuthenticatorData(authData, rp, requireUserVerification);
        if (parsed.CredentialId is null || parsed.PublicKey is null)
        {
            throw new WebAuthnException("attested_credential_missing");
        }

        var clientDataHash = SHA256.HashData(clientDataJson);
        var verified = fmt switch
        {
            "none" => attStmt.Count == 0 ? false : throw new WebAuthnException("attestation_none_not_empty"),
            "packed" => VerifyPacked(attStmt, authData, clientDataHash, parsed.PublicKey, parsed.Aaguid),
            // Other formats are accepted only when the tenant does not ask for attestation (statement not evaluated).
            _ => false,
        };
        if (requireAttestation && !verified)
        {
            throw new WebAuthnException("attestation_required");
        }

        return new RegistrationResult(parsed.CredentialId, parsed.PublicKey, parsed.SignCount, parsed.Aaguid, parsed.UserVerified,
            parsed.BackupEligible, fmt, verified);
    }

    public static AssertionResult VerifyAssertion(
        RelyingParty rp, ReadOnlySpan<byte> expectedChallenge, ReadOnlySpan<byte> credentialId, ReadOnlySpan<byte> clientDataJson,
        ReadOnlySpan<byte> authenticatorData, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> storedPublicKey, bool requireUserVerification)
    {
        CheckClientData(clientDataJson, "webauthn.get", expectedChallenge, rp);
        var parsed = ParseAuthenticatorData(authenticatorData, rp, requireUserVerification);
        if (parsed.CredentialId is not null)
        {
            throw new WebAuthnException("assertion_has_attested_data");
        }

        var signed = new byte[authenticatorData.Length + 32];
        authenticatorData.CopyTo(signed);
        SHA256.HashData(clientDataJson, signed.AsSpan(authenticatorData.Length));
        if (!Cose.Verify(storedPublicKey, signed, signature))
        {
            throw new WebAuthnException("signature_invalid");
        }

        return new AssertionResult(credentialId.ToArray(), parsed.SignCount, parsed.UserVerified);
    }

    /// <summary>
    /// Signature counter rule (7.2 step 21): when either side is non-zero the new value must be greater; otherwise the
    /// authenticator may be cloned and the assertion is refused.
    /// </summary>
    public static bool CounterAcceptable(long stored, long received) => (stored == 0 && received == 0) || received > stored;

    private static void CheckClientData(ReadOnlySpan<byte> clientDataJson, string type, ReadOnlySpan<byte> expectedChallenge, RelyingParty rp)
    {
        // JsonDocument does not check UTF-8 inside strings; GetString would then throw InvalidOperationException (found by fuzzing).
        if (!System.Text.Unicode.Utf8.IsValid(clientDataJson))
        {
            throw new WebAuthnException("client_data_malformed");
        }

        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(clientDataJson.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new WebAuthnException("client_data_malformed");
        }

        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("type", out var t) || t.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("challenge", out var c) || c.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("origin", out var o) || o.ValueKind != JsonValueKind.String)
        {
            throw new WebAuthnException("client_data_malformed");
        }

        if (!string.Equals(t.GetString(), type, StringComparison.Ordinal))
        {
            throw new WebAuthnException("client_data_type");
        }

        byte[] challenge;
        try
        {
            challenge = Base64Url.Decode(c.GetString()!);
        }
        catch (FormatException)
        {
            throw new WebAuthnException("challenge_mismatch");
        }

        if (!CryptographicOperations.FixedTimeEquals(challenge, expectedChallenge))
        {
            throw new WebAuthnException("challenge_mismatch");
        }

        if (!string.Equals(o.GetString(), rp.Origin, StringComparison.Ordinal))
        {
            throw new WebAuthnException("origin_mismatch");
        }

        if (root.TryGetProperty("crossOrigin", out var co) && co.ValueKind == JsonValueKind.True)
        {
            throw new WebAuthnException("cross_origin");
        }

        if (root.TryGetProperty("tokenBinding", out var tb) && tb.ValueKind == JsonValueKind.Object &&
            tb.TryGetProperty("status", out var st) && st.ValueKind == JsonValueKind.String && st.GetString() == "present")
        {
            throw new WebAuthnException("token_binding_unsupported");
        }
    }

    private sealed record AuthData(long SignCount, bool UserVerified, bool BackupEligible, Guid Aaguid, byte[]? CredentialId, byte[]? PublicKey);

    private static AuthData ParseAuthenticatorData(ReadOnlySpan<byte> d, RelyingParty rp, bool requireUserVerification)
    {
        if (d.Length < 37)
        {
            throw new WebAuthnException("authenticator_data_short");
        }

        if (!CryptographicOperations.FixedTimeEquals(d[..32], SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(rp.Id))))
        {
            throw new WebAuthnException("rp_id_mismatch");
        }

        var flags = d[32];
        if ((flags & FlagUp) == 0)
        {
            throw new WebAuthnException("user_not_present");
        }

        var uv = (flags & FlagUv) != 0;
        if (requireUserVerification && !uv)
        {
            throw new WebAuthnException("user_not_verified");
        }

        if ((flags & FlagBs) != 0 && (flags & FlagBe) == 0)
        {
            throw new WebAuthnException("backup_flags_invalid");
        }

        var signCount = BinaryPrimitives.ReadUInt32BigEndian(d.Slice(33, 4));
        var pos = 37;
        Guid aaguid = Guid.Empty;
        byte[]? credentialId = null, publicKey = null;
        if ((flags & FlagAt) != 0)
        {
            if (d.Length < pos + 18)
            {
                throw new WebAuthnException("attested_credential_short");
            }

            aaguid = new Guid(d.Slice(pos, 16), bigEndian: true);
            pos += 16;
            var idLength = BinaryPrimitives.ReadUInt16BigEndian(d.Slice(pos, 2));
            pos += 2;
            if (idLength is 0 or > MaxCredentialIdLength || d.Length < pos + idLength)
            {
                throw new WebAuthnException("credential_id_invalid");
            }

            credentialId = d.Slice(pos, idLength).ToArray();
            pos += idLength;
            int keyLength;
            try
            {
                (_, keyLength) = Cbor.DecodeFirst(d[pos..]);
            }
            catch (CborException)
            {
                throw new WebAuthnException("cose_malformed");
            }

            publicKey = d.Slice(pos, keyLength).ToArray();
            Cose.Algorithm(publicKey);
            pos += keyLength;
        }

        if ((flags & FlagEd) != 0)
        {
            try
            {
                var (ext, length) = Cbor.DecodeFirst(d[pos..]);
                if (ext is not CborMap)
                {
                    throw new WebAuthnException("extensions_malformed");
                }

                pos += length;
            }
            catch (CborException)
            {
                throw new WebAuthnException("extensions_malformed");
            }
        }

        if (pos != d.Length)
        {
            throw new WebAuthnException("authenticator_data_trailing_bytes");
        }

        return new AuthData(signCount, uv, (flags & FlagBe) != 0, aaguid, credentialId, publicKey);
    }

    /// <summary>Packed attestation (WebAuthn L2 8.2): self attestation or a full attestation certificate (x5c).</summary>
    private static bool VerifyPacked(CborMap stmt, byte[] authData, byte[] clientDataHash, byte[] credentialKey, Guid aaguid)
    {
        long alg;
        byte[] sig;
        try
        {
            alg = stmt.Get<long>("alg");
            sig = stmt.Get<byte[]>("sig");
        }
        catch (CborException)
        {
            throw new WebAuthnException("packed_statement_malformed");
        }

        var signed = new byte[authData.Length + clientDataHash.Length];
        authData.CopyTo(signed, 0);
        clientDataHash.CopyTo(signed, authData.Length);
        if (!stmt.TryGet("x5c", out var x5cObj))
        {
            // Self attestation: same algorithm as the credential, signed by the credential key.
            if (alg != Cose.Algorithm(credentialKey) || !Cose.Verify(credentialKey, signed, sig))
            {
                throw new WebAuthnException("packed_self_signature_invalid");
            }

            return false;
        }

        if (x5cObj is not List<object?> { Count: > 0 } x5c || x5c[0] is not byte[] leafBytes)
        {
            throw new WebAuthnException("packed_x5c_malformed");
        }

        X509Certificate2 leaf;
        try
        {
            leaf = X509CertificateLoader.LoadCertificate(leafBytes);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            throw new WebAuthnException("packed_x5c_malformed");
        }

        using (leaf)
        {
            // A certificate that loads but whose key or extensions do not decode is refused like any malformed one (found by
            // fuzzing: CryptographicException escaped from the key and from the extensions).
            try
            {
                AsymmetricAlgorithm? key = alg switch
                {
                    Cose.Es256 => leaf.GetECDsaPublicKey(),
                    Cose.Rs256 => leaf.GetRSAPublicKey(),
                    _ => null,
                };

                using (key)
                {
                    if (key is null || !Cose.Verify(key, alg, signed, sig))
                    {
                        throw new WebAuthnException("packed_signature_invalid");
                    }
                }

                // 8.2.1 certificate requirements.
                var subject = leaf.SubjectName.Decode(X500DistinguishedNameFlags.UseNewLines | X500DistinguishedNameFlags.DoNotUsePlusSign)
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                bool Has(string prefix) => subject.Any(s => s.StartsWith(prefix, StringComparison.Ordinal));
                if (leaf.Version != 3 || !Has("C=") || !Has("O=") || !subject.Contains("OU=Authenticator Attestation") || !Has("CN="))
                {
                    throw new WebAuthnException("packed_certificate_requirements");
                }

                if (leaf.Extensions["2.5.29.19"] is X509BasicConstraintsExtension { CertificateAuthority: true })
                {
                    throw new WebAuthnException("packed_certificate_is_ca");
                }

                // id-fido-gen-ce-aaguid: OCTET STRING wrapping the 16-byte AAGUID; must match the authenticator data.
                if (leaf.Extensions["1.3.6.1.4.1.45724.1.1.4"] is { } ext)
                {
                    var raw = ext.RawData;
                    if (raw.Length != 18 || raw[0] != 0x04 || raw[1] != 16 || new Guid(raw.AsSpan(2, 16), bigEndian: true) != aaguid)
                    {
                        throw new WebAuthnException("packed_aaguid_mismatch");
                    }

                    if (ext.Critical)
                    {
                        throw new WebAuthnException("packed_aaguid_critical");
                    }
                }
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
            {
                throw new WebAuthnException("packed_x5c_malformed");
            }
        }

        return true;
    }
}

/// <summary>base64url without padding (RFC 4648 5), as WebAuthn uses it in clientDataJSON and the JSON forms.</summary>
public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) => System.Buffers.Text.Base64Url.EncodeToString(data);

    public static byte[] Decode(string text)
    {
        if (text.Length > 8192 || text.Contains('=', StringComparison.Ordinal))
        {
            throw new FormatException("Not base64url.");
        }

        try
        {
            return System.Buffers.Text.Base64Url.DecodeFromChars(text);
        }
        catch (FormatException)
        {
            throw;
        }
        catch (ArgumentException)
        {
            throw new FormatException("Not base64url.");
        }
    }
}
