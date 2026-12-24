using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Auth;

/// <summary>
/// Certificate-based sign-in (contract 1.42, docs/00 D117, docs/13 row 5i). The proxy asks the browser for a client certificate only on the separate
/// certauth host and hands BlueID the leaf certificate; BlueID builds the chain to one of the tenant's root CAs (no downloads), checks validity,
/// key usage and the tenant's revocation lists (fetched through the outbound guard, signatures checked here), then maps the UPN or e-mail SAN to the
/// person who started the sign-in. Between the hosts travel two protected, short-lived values: a ticket (what was asked) and a single-use code
/// (what was proven), both bound to a nonce cookie of the main host so a code cannot sign another browser in.
/// </summary>
public sealed class CertificateSignIn(BlueIdDbContext db, IDataProtectionProvider protection, IHttpClientFactory http, BidSettings settings, TimeProvider clock,
    ILogger<CertificateSignIn> log)
{
    public const string HeaderName = "X-BlueID-Client-Cert";
    public const string SecretHeaderName = "X-BlueID-Certauth-Proxy";
    public const string NonceCookie = "bid_cba";
    public static readonly TimeSpan TicketLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(2);
    /// <summary>A cached revocation list is fetched again after this long even when it is still current.</summary>
    public static readonly TimeSpan CrlRefresh = TimeSpan.FromHours(4);
    public const int MaxCrlBytes = 10 * 1024 * 1024;
    private const string UpnOid = "1.3.6.1.4.1.311.20.2.3";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string SmartCardLogonOid = "1.3.6.1.4.1.311.20.2.2";

    /// <param name="Language">The sign-in page's language (cookies of the main host do not reach the certauth host).</param>
    public sealed record Ticket(string UserName, Guid TenantId, string ReturnUrl, string Nonce, string Language);

    public sealed record Code(Guid UserId, Guid TenantId, string ReturnUrl, string Nonce, string Jti, bool MultiFactor);

    private ITimeLimitedDataProtector TicketProtector => protection.CreateProtector("blueid.certauth.ticket").ToTimeLimitedDataProtector();
    private ITimeLimitedDataProtector CodeProtector => protection.CreateProtector("blueid.certauth.code").ToTimeLimitedDataProtector();

    public bool Configured => settings.CertAuthHost is not null && settings.CertAuthProxySecret is not null;

    /// <summary>Whether this person's organisation lets them sign in with a certificate here (the sign-in page shows the way in).</summary>
    public async Task<bool> OfferedToAsync(User user, CancellationToken ct) =>
        Configured && await db.CertificateAuthPolicies.IgnoreQueryFilters().AnyAsync(p => p.TenantId == user.TenantId && p.DeletedAt == null && p.Enabled, ct) &&
        await db.CertificateAuthorities.IgnoreQueryFilters().AnyAsync(c => c.TenantId == user.TenantId && c.DeletedAt == null && c.IsRoot && !c.ForDevices, ct);

    /// <summary>
    /// The tenant of the name's verified domain when it offers certificate sign-in (the link shows for the domain, not the person, so it says
    /// nothing about whether an account exists).
    /// </summary>
    public async Task<Guid?> OfferedForNameAsync(string upn, CancellationToken ct)
    {
        if (!Configured)
        {
            return null;
        }

        var domain = Identifiers.DomainOf(upn);
        var tenant = await db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null)
            .Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct);
        return tenant is { } t &&
               await db.CertificateAuthPolicies.IgnoreQueryFilters().AnyAsync(p => p.TenantId == t && p.DeletedAt == null && p.Enabled, ct) &&
               await db.CertificateAuthorities.IgnoreQueryFilters().AnyAsync(c => c.TenantId == t && c.DeletedAt == null && c.IsRoot && !c.ForDevices, ct)
            ? t
            : null;
    }

    public string StartUrl(string ticket) => $"https://{settings.CertAuthHost}/login/certificate?t={Uri.EscapeDataString(ticket)}";

    public string IssueTicket(Ticket t) => TicketProtector.Protect(JsonSerializer.Serialize(t), clock.GetUtcNow() + TicketLifetime);

    public Ticket? ReadTicket(string? value) => Read<Ticket>(TicketProtector, value);

    public string IssueCode(Code c) => CodeProtector.Protect(JsonSerializer.Serialize(c), clock.GetUtcNow() + CodeLifetime);

    /// <summary>The code, once: a second redemption (or one from another browser) gets null.</summary>
    public async Task<Code?> RedeemAsync(string? value, string? nonce, CancellationToken ct)
    {
        var c = Read<Code>(CodeProtector, value);
        if (c is null || string.IsNullOrEmpty(nonce) ||
            !CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(c.Nonce), System.Text.Encoding.UTF8.GetBytes(nonce)))
        {
            return null;
        }

        return await SpendAsync(c.Jti, ct) ? c : null;
    }

    /// <summary>Marks a code as used; false when it was used before.</summary>
    private async Task<bool> SpendAsync(string jti, CancellationToken ct)
    {
        var n = await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('certauth', {jti}, {clock.GetUtcNow() + CodeLifetime})
            ON CONFLICT (kind, value) DO NOTHING
            """, ct);
        return n == 1;
    }

    /// <summary>Whether the request came through the proxy's certauth site (host and shared secret).</summary>
    public bool FromCertAuthProxy(string host, string? secret) =>
        Configured && string.Equals(host, settings.CertAuthHost, StringComparison.OrdinalIgnoreCase) && secret is not null &&
        CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(secret), System.Text.Encoding.UTF8.GetBytes(settings.CertAuthProxySecret!));

    /// <summary>
    /// Checks the certificate for the ticket's person. Returns the person and whether the tenant counts it as two factors, or an error code:
    /// certificate_missing, certificate_invalid, certificate_untrusted, certificate_revoked, certificate_revocation_unknown, certificate_usage,
    /// certificate_user_mismatch, certificate_not_enabled.
    /// </summary>
    public async Task<(User? User, bool MultiFactor, string? Error)> VerifyAsync(Ticket ticket, string? certificateHeader, CancellationToken ct)
    {
        // A browser that offered none: the proxy sends nothing, or (Caddy keeps placeholders it cannot fill) its placeholder unexpanded.
        if (string.IsNullOrWhiteSpace(certificateHeader) || certificateHeader.StartsWith('{'))
        {
            return (null, false, "certificate_missing");
        }

        X509Certificate2 leaf;
        try
        {
            var der = Convert.FromBase64String(certificateHeader.Trim());
            leaf = X509CertificateLoader.LoadCertificate(der);
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return (null, false, "certificate_invalid");
        }

        using (leaf)
        {
            var policy = await db.CertificateAuthPolicies.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(p => p.TenantId == ticket.TenantId && p.DeletedAt == null && p.Enabled, ct);
            if (policy is null)
            {
                return (null, false, "certificate_not_enabled");
            }

            if ((await CheckChainAsync(ticket.TenantId, leaf, forDevices: false, ct)).Error is { } error)
            {
                return (null, false, error);
            }

            var bound = policy.UserBinding == "EMAIL" ? EmailSan(leaf) : UpnSan(leaf);
            if (bound is null || !Identifiers.TryNormalizeAddress(bound, out var name) ||
                !Identifiers.TryNormalizeAddress(ticket.UserName, out var expected) || !string.Equals(name, expected, StringComparison.Ordinal))
            {
                return (null, false, "certificate_user_mismatch");
            }

            var user = await db.Users.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(u => u.TenantId == ticket.TenantId && u.UserPrincipalName == expected && u.DeletedAt == null, ct);
            return user is null ? (null, false, "certificate_user_mismatch") : (user, policy.MultiFactor, null);
        }
    }

    /// <summary>
    /// The chain to one of the tenant's root CAs of the purpose, validity, usage and revocation lists. No error = good, with the root's id.
    /// </summary>
    private async Task<(string? Error, Guid? RootId)> CheckChainAsync(Guid tenantId, X509Certificate2 leaf, bool forDevices, CancellationToken ct)
    {
        var cas = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking().Where(c => c.TenantId == tenantId && c.DeletedAt == null && c.ForDevices == forDevices).ToListAsync(ct);
        var loaded = cas.Select(c => (Row: c, Cert: X509CertificateLoader.LoadCertificate(c.Certificate))).ToList();
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(loaded.Where(x => x.Row.IsRoot).Select(x => x.Cert).ToArray());
            chain.ChainPolicy.ExtraStore.AddRange(loaded.Where(x => !x.Row.IsRoot).Select(x => x.Cert).ToArray());
            // Nothing is fetched from what the certificate names (no AIA, no CRL distribution points): only the tenant's own lists below.
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationTime = clock.GetUtcNow().UtcDateTime;
            chain.ChainPolicy.VerificationTimeIgnored = false;
            if (!chain.Build(leaf))
            {
                var why = string.Join(",", chain.ChainStatus.Select(s => s.Status));
                log.LogInformation("Certificate sign-in refused for tenant {Tenant}: chain {Status}", tenantId, why);
                return (chain.ChainStatus.Any(s => s.Status.HasFlag(X509ChainStatusFlags.NotTimeValid)) ? "certificate_invalid" : "certificate_untrusted", null);
            }

            if (!UsableForSignIn(leaf))
            {
                return ("certificate_usage", null);
            }

            // Every certificate of the chain against its issuer's list, when the tenant gave that issuer one.
            for (var i = 0; i < chain.ChainElements.Count - 1; i++)
            {
                var subject = chain.ChainElements[i].Certificate;
                var issuer = chain.ChainElements[i + 1].Certificate;
                var row = loaded.FirstOrDefault(x => x.Cert.RawData.AsSpan().SequenceEqual(issuer.RawData)).Row;
                if (row?.CrlUrl is null)
                {
                    continue;
                }

                var revoked = await RevokedAsync(row, issuer, subject, ct);
                if (revoked is null)
                {
                    return ("certificate_revocation_unknown", null);
                }

                if (revoked == true)
                {
                    return ("certificate_revoked", null);
                }
            }

            var top = chain.ChainElements[^1].Certificate;
            return (null, loaded.First(x => x.Cert.RawData.AsSpan().SequenceEqual(top.RawData)).Row.Id);
        }
        finally
        {
            foreach (var x in loaded)
            {
                x.Cert.Dispose();
            }
        }
    }

    /// <summary>
    /// Contract 1.56 (docs/00 D134): whether the browser that opened the certauth host holds a certificate of the tenant's device CAs. No certificate
    /// or a bad one = false; a revocation list that cannot be had = null (not known), never true. Also how long the answer counts.
    /// </summary>
    public async Task<(bool? Managed, DateTimeOffset Until, Guid? RootId)> VerifyDeviceAsync(Guid tenantId, string? certificateHeader, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var no = ((bool?)false, now + ManagedDevices.UnmanagedFor, (Guid?)null);
        if (string.IsNullOrWhiteSpace(certificateHeader) || certificateHeader.StartsWith('{'))
        {
            return no;
        }

        X509Certificate2 leaf;
        try
        {
            leaf = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificateHeader.Trim()));
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return no;
        }

        using (leaf)
        {
            var (error, root) = await CheckChainAsync(tenantId, leaf, forDevices: true, ct);
            if (error is not null)
            {
                return error == "certificate_revocation_unknown" ? (null, now + ManagedDevices.UnknownFor, null) : no;
            }

            var ends = new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var until = now + ManagedDevices.ManagedFor;
            return (true, ends < until ? ends : until, root);
        }
    }

    /// <summary>What the main host asks the certauth host about a session's browser, and the single-use answer.</summary>
    public sealed record DeviceTicket(Guid SessionId, Guid TenantId, string ReturnUrl);

    public sealed record DeviceCode(Guid SessionId, bool? Managed, DateTimeOffset Until, Guid? RootId, string ReturnUrl, string Jti);

    /// <summary>Longest certauth address BlueID sends a browser to (request lines are limited to 8 KB).</summary>
    private const int MaxDeviceUrl = 7000;

    private ITimeLimitedDataProtector DeviceTicketProtector => protection.CreateProtector("blueid.certauth.device-ticket").ToTimeLimitedDataProtector();
    private ITimeLimitedDataProtector DeviceCodeProtector => protection.CreateProtector("blueid.certauth.device-code").ToTimeLimitedDataProtector();

    /// <summary>The certauth address that asks for a device certificate; null when the request to come back to is too long to carry (stays not known).</summary>
    public string? DeviceCheckUrl(DeviceTicket t)
    {
        var url = $"https://{settings.CertAuthHost}/login/device?t={Uri.EscapeDataString(DeviceTicketProtector.Protect(JsonSerializer.Serialize(t), clock.GetUtcNow() + TicketLifetime))}";
        return url.Length > MaxDeviceUrl ? null : url;
    }

    public DeviceTicket? ReadDeviceTicket(string? value) => Read<DeviceTicket>(DeviceTicketProtector, value, 8192);

    public string IssueDeviceCode(DeviceCode c) => DeviceCodeProtector.Protect(JsonSerializer.Serialize(c), clock.GetUtcNow() + CodeLifetime);

    /// <summary>The answer, once, and only for the browser holding the session it was asked for (nobody else's device can answer for it).</summary>
    public async Task<DeviceCode?> RedeemDeviceAsync(string? value, Guid? sessionId, CancellationToken ct) =>
        Read<DeviceCode>(DeviceCodeProtector, value, 8192) is { } c && c.SessionId == sessionId && await SpendAsync(c.Jti, ct) ? c : null;

    /// <summary>Key usage digitalSignature and an EKU of client authentication or smart card logon, when the certificate restricts them.</summary>
    public static bool UsableForSignIn(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509KeyUsageExtension ku && !ku.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
            {
                return false;
            }

            if (ext is X509EnhancedKeyUsageExtension eku &&
                !eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value is ClientAuthOid or SmartCardLogonOid))
            {
                return false;
            }
        }

        return true;
    }

    public static string? UpnSan(X509Certificate2 cert) => SanValues(cert).FirstOrDefault(v => v.Kind == "upn").Value;

    public static string? EmailSan(X509Certificate2 cert) => SanValues(cert).FirstOrDefault(v => v.Kind == "email").Value;

    /// <summary>otherName UPN ([0], type 1.3.6.1.4.1.311.20.2.3, UTF8String) and rfc822Name ([1]) entries of the subject alternative name.</summary>
    private static IEnumerable<(string Kind, string Value)> SanValues(X509Certificate2 cert)
    {
        var ext = cert.Extensions.FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");
        if (ext is null)
        {
            return [];
        }

        var found = new List<(string, string)>();
        try
        {
            var names = new AsnReader(ext.RawData, AsnEncodingRules.DER).ReadSequence();
            while (names.HasData)
            {
                var tag = names.PeekTag();
                if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    var other = names.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                    var type = other.ReadObjectIdentifier();
                    var value = other.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                    if (type == UpnOid && value.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UTF8String)))
                    {
                        found.Add(("upn", value.ReadCharacterString(UniversalTagNumber.UTF8String)));
                    }
                }
                else if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
                {
                    found.Add(("email", names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 1))));
                }
                else
                {
                    names.ReadEncodedValue();
                }
            }
        }
        catch (AsnContentException)
        {
            return [];
        }

        return found;
    }

    /// <summary>true = revoked, false = not on a current list, null = no current list could be had (the sign-in is refused).</summary>
    private async Task<bool?> RevokedAsync(CertificateAuthority ca, X509Certificate2 issuer, X509Certificate2 subject, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (ca.Crl is null || ca.CrlNextUpdate is null || ca.CrlNextUpdate <= now || ca.CrlFetchedAt is null || now - ca.CrlFetchedAt > CrlRefresh)
        {
            await RefreshCrlAsync(ca, issuer, ct);
        }

        if (ca.Crl is null || ca.CrlNextUpdate is null || ca.CrlNextUpdate <= now)
        {
            return null;
        }

        var list = CrlReader.Read(ca.Crl, issuer);
        return list is null ? null : list.Revoked.Contains(new BigInteger(subject.SerialNumberBytes.Span, isUnsigned: true, isBigEndian: true));
    }

    private async Task RefreshCrlAsync(CertificateAuthority ca, X509Certificate2 issuer, CancellationToken ct)
    {
        try
        {
            // The client's own limit ends with the headers: this one covers the body too (somebody is waiting to sign in).
            using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
            patience.CancelAfter(TimeSpan.FromSeconds(15));
            using var client = http.CreateClient(Federation.OidcFederation.HttpClientName);
            using var res = await client.GetAsync(ca.CrlUrl, HttpCompletionOption.ResponseHeadersRead, patience.Token);
            if (!res.IsSuccessStatusCode || res.Content.Headers.ContentLength > MaxCrlBytes)
            {
                log.LogWarning("Revocation list of CA {Ca} not fetched: HTTP {Status}", ca.Id, (int)res.StatusCode);
                return;
            }

            await using var stream = await res.Content.ReadAsStreamAsync(patience.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(chunk, patience.Token)) > 0)
            {
                if (buffer.Length + read > MaxCrlBytes)
                {
                    log.LogWarning("Revocation list of CA {Ca} is larger than {Max} bytes", ca.Id, MaxCrlBytes);
                    return;
                }

                buffer.Write(chunk, 0, read);
            }

            var bytes = Pem(buffer.ToArray());
            var list = CrlReader.Read(bytes, issuer);
            if (list is null || list.NextUpdate is null || list.NextUpdate <= clock.GetUtcNow())
            {
                log.LogWarning("Revocation list of CA {Ca} is not a current list signed by the CA", ca.Id);
                return;
            }

            // A list older than the one kept never replaces it (a replayed old list must not un-revoke anyone).
            if (ca.Crl is not null && CrlReader.Read(ca.Crl, issuer) is { } kept && kept.ThisUpdate > list.ThisUpdate)
            {
                return;
            }

            ca.Crl = bytes;
            ca.CrlNextUpdate = list.NextUpdate;
            ca.CrlFetchedAt = clock.GetUtcNow();
            await db.CertificateAuthorities.IgnoreQueryFilters().Where(c => c.Id == ca.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.Crl, bytes).SetProperty(c => c.CrlNextUpdate, list.NextUpdate)
                    .SetProperty(c => c.CrlFetchedAt, ca.CrlFetchedAt), ct);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        {
            log.LogWarning(e, "Revocation list of CA {Ca} not fetched", ca.Id);
        }
    }

    /// <summary>A PEM "X509 CRL" block becomes its DER; DER stays as it is.</summary>
    private static byte[] Pem(byte[] bytes)
    {
        var text = System.Text.Encoding.ASCII.GetString(bytes);
        const string begin = "-----BEGIN X509 CRL-----";
        var start = text.IndexOf(begin, StringComparison.Ordinal);
        var end = text.IndexOf("-----END X509 CRL-----", StringComparison.Ordinal);
        return start >= 0 && end > start ? Convert.FromBase64String(text[(start + begin.Length)..end].Trim()) : bytes;
    }

    private T? Read<T>(ITimeLimitedDataProtector protector, string? value, int maxLength = 4096) where T : class
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(protector.Unprotect(value, out var expires)) is { } t && expires > clock.GetUtcNow() ? t : null;
        }
        catch (Exception e) when (e is CryptographicException or JsonException)
        {
            return null;
        }
    }
}

/// <summary>An X.509 CRL (RFC 5280 5.1) read only after its signature checks out against the issuing CA.</summary>
public sealed record CrlContents(DateTimeOffset ThisUpdate, DateTimeOffset? NextUpdate, HashSet<BigInteger> Revoked);

public static class CrlReader
{
    /// <summary>The list, or null when it is malformed, names another issuer or is not signed by <paramref name="issuer"/>.</summary>
    public static CrlContents? Read(byte[] der, X509Certificate2 issuer)
    {
        try
        {
            var outer = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            var tbsBytes = outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence().ReadObjectIdentifier();
            var signature = outer.ReadBitString(out _);
            if (!Verify(issuer, algorithm, tbsBytes.Span, signature))
            {
                return null;
            }

            var tbs = new AsnReader(tbsBytes, AsnEncodingRules.DER).ReadSequence();
            if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            {
                tbs.ReadInteger();
            }

            tbs.ReadSequence(); // signature algorithm (inside)
            var name = tbs.ReadEncodedValue();
            if (!name.Span.SequenceEqual(issuer.SubjectName.RawData))
            {
                return null;
            }

            var thisUpdate = ReadTime(tbs);
            DateTimeOffset? nextUpdate = null;
            if (tbs.HasData && (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) || tbs.PeekTag().HasSameClassAndValue(Asn1Tag.GeneralizedTime)))
            {
                nextUpdate = ReadTime(tbs);
            }

            var revoked = new HashSet<BigInteger>();
            if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
            {
                var entries = tbs.ReadSequence();
                while (entries.HasData)
                {
                    var entry = entries.ReadSequence();
                    revoked.Add(new BigInteger(entry.ReadIntegerBytes().Span, isUnsigned: true, isBigEndian: true));
                }
            }

            return new CrlContents(thisUpdate, nextUpdate, revoked);
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    private static DateTimeOffset ReadTime(AsnReader r) =>
        r.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? r.ReadUtcTime() : r.ReadGeneralizedTime();

    private static bool Verify(X509Certificate2 issuer, string algorithm, ReadOnlySpan<byte> data, byte[] signature)
    {
        var hash = algorithm switch
        {
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => (HashAlgorithmName?)null,
        };
        if (hash is null)
        {
            return false;
        }

        if (algorithm.StartsWith("1.2.840.113549", StringComparison.Ordinal))
        {
            using var rsa = issuer.GetRSAPublicKey();
            return rsa is not null && rsa.VerifyData(data, signature, hash.Value, RSASignaturePadding.Pkcs1);
        }

        using var ec = issuer.GetECDsaPublicKey();
        return ec is not null && ec.VerifyData(data, signature, hash.Value, DSASignatureFormat.Rfc3279DerSequence);
    }
}
