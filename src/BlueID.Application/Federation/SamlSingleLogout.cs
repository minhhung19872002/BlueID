using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Apps;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Federation;

/// <summary>The SAML addresses of a deployment (one SP for every tenant, one IdP per tenant).</summary>
public static class SamlEndpoints
{
    public static string SpEntityId(string issuer) => issuer.TrimEnd('/') + "/federation/saml/metadata";

    public static string SpAcsUrl(string issuer) => issuer.TrimEnd('/') + "/federation/saml/acs";

    public static string SpSloUrl(string issuer) => issuer.TrimEnd('/') + "/federation/saml/slo";

    public static string IdpEntityId(string issuer, Guid tenantId) => $"{issuer.TrimEnd('/')}/saml/{tenantId}";

    public static string IdpSsoUrl(string issuer, Guid tenantId) => $"{issuer.TrimEnd('/')}/saml/{tenantId}/sso";

    public static string IdpSloUrl(string issuer, Guid tenantId) => $"{issuer.TrimEnd('/')}/saml/{tenantId}/slo";
}

/// <summary>
/// One LogoutRequest BlueID still has to send in a logout: to a SAML application (BlueID as its IdP, Kind "app") or to the customer IdP
/// a session came from (BlueID as SP, Kind "upstream"). It names the person the way they were named at sign-in.
/// </summary>
public sealed record SamlLogoutStep(string Kind, Guid TenantId, Guid TargetId, string NameId, string? NameIdFormat, string? NameQualifier,
    string? SpNameQualifier, string? SessionIndex);

/// <summary>
/// How a logout ends: Kind "redirect" (Url), or a LogoutResponse to the party that asked: "app" (a SAML application) or "upstream" (the
/// customer IdP), with the InResponseTo and RelayState it sent.
/// </summary>
public sealed record SamlLogoutEnd(string Kind, Guid TenantId, Guid TargetId, string? InResponseTo, string? RelayState, string? Url);

/// <summary>What a session said to a customer SAML IdP at sign-in (kept with the session for logout).</summary>
public sealed record UpstreamSamlLogin(Guid ProviderId, string NameId, string? NameIdFormat, string? NameQualifier, string? SpNameQualifier, string? SessionIndex);

/// <summary>
/// SAML Single Logout bookkeeping and messages (docs/00 D51): which SAML applications and which customer IdP a session took part in,
/// and the signed HTTP-Redirect messages to them. The browser walk itself (one party after another) is the web host's.
/// </summary>
public sealed class SamlSingleLogout(BlueIdDbContext db, SamlCertificates certificates, BidSettings settings, TimeProvider clock)
{
    private string Issuer => settings.Issuer.TrimEnd('/');

    public async Task RecordAppAsync(Guid tenantId, Guid sessionId, Guid appId, string nameId, string format, CancellationToken ct) =>
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO apps.saml_sessions (id, tenant_id, session_id, app_id, name_id, name_id_format, created_at, updated_at)
            VALUES ({Guid.CreateVersion7()}, {tenantId}, {sessionId}, {appId}, {nameId}, {format}, {clock.GetUtcNow()}, {clock.GetUtcNow()})
            ON CONFLICT (session_id, app_id) DO UPDATE SET name_id = excluded.name_id, name_id_format = excluded.name_id_format, updated_at = excluded.updated_at
            """, ct);

    public async Task RecordUpstreamAsync(Guid tenantId, Guid sessionId, UpstreamSamlLogin login, CancellationToken ct)
    {
        db.FederatedSessions.Add(new FederatedSession
        {
            TenantId = tenantId, SessionId = sessionId, ProviderId = login.ProviderId, NameId = login.NameId, NameIdFormat = login.NameIdFormat,
            NameQualifier = login.NameQualifier, SpNameQualifier = login.SpNameQualifier, SessionIndex = login.SessionIndex,
        });
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// The LogoutRequests owed for these sessions: every SAML application with a SingleLogoutService they signed in to (except the one that
    /// asked), and the customer IdP they came from when it has one (unless it is the one that asked).
    /// </summary>
    public async Task<List<SamlLogoutStep>> StepsAsync(IReadOnlyCollection<Guid> sessionIds, Guid? exceptApp, Guid? exceptProvider, CancellationToken ct)
    {
        if (sessionIds.Count == 0)
        {
            return [];
        }

        // One request per (application, session): the SessionIndex is BlueID's session id.
        var steps = (await (from s in db.SamlAppSessions.IgnoreQueryFilters()
                            join a in db.SamlApplications.IgnoreQueryFilters() on s.AppId equals a.Id
                            where sessionIds.Contains(s.SessionId) && a.SloUrl != null && a.Enabled && a.DeletedAt == null && s.DeletedAt == null &&
                                  (exceptApp == null || s.AppId != exceptApp)
                            orderby s.CreatedAt
                            select new { s.TenantId, s.AppId, s.SessionId, s.NameId, s.NameIdFormat }).AsNoTracking().ToListAsync(ct))
            .Select(a => new SamlLogoutStep("app", a.TenantId, a.AppId, a.NameId, a.NameIdFormat, null, null, SamlIdpMessages.SessionIndexOf(a.SessionId)))
            .ToList();

        var upstream = await (from f in db.FederatedSessions.IgnoreQueryFilters()
                              join p in db.IdentityProviders.IgnoreQueryFilters() on f.ProviderId equals p.Id
                              where sessionIds.Contains(f.SessionId) && p.Enabled && p.DeletedAt == null && p.Type == IdentityProviderType.Saml && f.DeletedAt == null
                              select new { f, p.Settings }).AsNoTracking().ToListAsync(ct);
        foreach (var u in upstream.Where(u => u.f.ProviderId != exceptProvider))
        {
            if (System.Text.Json.JsonSerializer.Deserialize<SamlProviderSettings>(u.Settings, FederatedSignIn.Json)?.SloUrl is not null)
            {
                steps.Add(new SamlLogoutStep("upstream", u.f.TenantId, u.f.ProviderId, u.f.NameId, u.f.NameIdFormat, u.f.NameQualifier, u.f.SpNameQualifier,
                    u.f.SessionIndex));
            }
        }

        return steps;
    }

    /// <summary>The signed redirect carrying a LogoutRequest for a step, and its ID (the LogoutResponse must answer it); null if the party is gone.</summary>
    public async Task<(string Url, string RequestId)?> RequestAsync(SamlLogoutStep step, CancellationToken ct)
    {
        var id = SamlLogout.NewId();
        var now = clock.GetUtcNow();
        if (step.Kind == "app")
        {
            var app = await AppAsync(step.TenantId, step.TargetId, ct);
            if (app?.SloUrl is null)
            {
                return null;
            }

            using var cert = await certificates.ActiveAsync(step.TenantId, ct);
            using var key = cert.GetRSAPrivateKey()!;
            var xml = SamlLogout.Request(id, SamlEndpoints.IdpEntityId(Issuer, step.TenantId), app.SloUrl, step.NameId, step.NameIdFormat, null, null,
                step.SessionIndex, now);
            return (SamlBinding.RedirectUrl(app.SloUrl, "SAMLRequest", xml, null, key), id);
        }

        var provider = await ProviderAsync(step.TargetId, ct);
        if (provider?.SloUrl is null)
        {
            return null;
        }

        using var spKey = await SpKeyAsync(ct);
        var request = SamlLogout.Request(id, SamlEndpoints.SpEntityId(Issuer), provider.SloUrl, step.NameId, step.NameIdFormat, step.NameQualifier,
            step.SpNameQualifier, step.SessionIndex, now);
        return (SamlBinding.RedirectUrl(provider.SloUrl, "SAMLRequest", request, null, spKey), id);
    }

    /// <summary>The signed redirect carrying the LogoutResponse that ends a logout another party asked for; null if that party is gone.</summary>
    public async Task<string?> ResponseAsync(SamlLogoutEnd end, string status, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (end.Kind == "app")
        {
            var app = await AppAsync(end.TenantId, end.TargetId, ct);
            if (app?.SloUrl is null)
            {
                return null;
            }

            using var cert = await certificates.ActiveAsync(end.TenantId, ct);
            using var key = cert.GetRSAPrivateKey()!;
            return SamlBinding.RedirectUrl(app.SloUrl, "SAMLResponse",
                SamlLogout.Response(SamlLogout.NewId(), SamlEndpoints.IdpEntityId(Issuer, end.TenantId), app.SloUrl, end.InResponseTo!, status, now), end.RelayState, key);
        }

        var provider = await ProviderAsync(end.TargetId, ct);
        if (provider?.SloUrl is null)
        {
            return null;
        }

        using var spKey = await SpKeyAsync(ct);
        return SamlBinding.RedirectUrl(provider.SloUrl, "SAMLResponse",
            SamlLogout.Response(SamlLogout.NewId(), SamlEndpoints.SpEntityId(Issuer), provider.SloUrl, end.InResponseTo!, status, now), end.RelayState, spKey);
    }

    /// <summary>Sessions a LogoutRequest from a SAML application names: its SessionIndex values, else every session it holds for that NameID.</summary>
    public async Task<List<Guid>> SessionsOfAppAsync(Guid appId, string nameId, IReadOnlyList<string> sessionIndexes, CancellationToken ct)
    {
        var named = sessionIndexes.Select(SamlIdpMessages.SessionOfIndex).OfType<Guid>().ToList();
        var query = db.SamlAppSessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.AppId == appId && s.NameId == nameId && s.DeletedAt == null);
        if (sessionIndexes.Count > 0)
        {
            query = query.Where(s => named.Contains(s.SessionId));
        }

        return await query.Select(s => s.SessionId).Distinct().ToListAsync(ct);
    }

    /// <summary>
    /// Sessions a customer IdP's LogoutRequest names: by NameID, narrowed to its SessionIndex values when it gives any. A session whose
    /// sign-in carried no SessionIndex (an assertion without AuthnStatement, as Keycloak can send) cannot be told apart, so it matches:
    /// ending one session too many is the safe side of a logout (docs/00 D51).
    /// </summary>
    public async Task<List<Guid>> SessionsOfUpstreamAsync(Guid providerId, string nameId, IReadOnlyList<string> sessionIndexes, CancellationToken ct)
    {
        var query = db.FederatedSessions.IgnoreQueryFilters().AsNoTracking().Where(f => f.ProviderId == providerId && f.NameId == nameId && f.DeletedAt == null);
        if (sessionIndexes.Count > 0)
        {
            query = query.Where(f => f.SessionIndex == null || sessionIndexes.Contains(f.SessionIndex));
        }

        return await query.Select(f => f.SessionId).Distinct().ToListAsync(ct);
    }

    /// <summary>BlueID's SP key (decryption tries all published ones; signing uses the active one).</summary>
    public async Task<RSA> SpKeyAsync(CancellationToken ct) => (await certificates.ServiceProviderAsync(ct))[0].GetRSAPrivateKey()!;

    public async Task<IReadOnlyList<RSA>> SpDecryptionKeysAsync(CancellationToken ct) =>
        (await certificates.ServiceProviderAsync(ct)).Select(c => c.GetRSAPrivateKey()!).ToList();

    public async Task<SamlApplication?> AppAsync(Guid tenantId, Guid appId, CancellationToken ct) =>
        await db.SamlApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == appId && a.TenantId == tenantId && a.Enabled && a.DeletedAt == null, ct);

    private async Task<SamlProviderSettings?> ProviderAsync(Guid providerId, CancellationToken ct)
    {
        var p = await db.IdentityProviders.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == providerId && x.Enabled && x.DeletedAt == null && x.Type == IdentityProviderType.Saml, ct);
        return p is null ? null : FederatedSignIn.Saml(p);
    }

    /// <summary>The enabled SAML providers whose entityID is this issuer, each with its signing certificates.</summary>
    public async Task<List<(IdentityProvider Provider, SamlProviderSettings Settings, IReadOnlyList<X509Certificate2> Certificates)>> ProvidersByIssuerAsync(string issuer,
        CancellationToken ct)
    {
        // Across tenants (an IdP's message names no tenant): by the entityID in the settings document.
        var rows = await db.IdentityProviders
            .FromSql($"SELECT * FROM federation.identity_providers WHERE settings->>'entityId' = {issuer}")
            .IgnoreQueryFilters().AsNoTracking().Where(p => p.Type == IdentityProviderType.Saml && p.Enabled && p.DeletedAt == null).ToListAsync(ct);
        return rows.Select(p => (p, FederatedSignIn.Saml(p))).Where(x => x.Item2.EntityId == issuer)
            .Select(x => (x.p, x.Item2, FederatedSignIn.Certificates(x.Item2))).ToList();
    }
}
