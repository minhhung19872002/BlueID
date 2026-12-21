using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.WebAuthn;
using MediatR;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Application.Features.Admin;

// PROMPT 6.5 / 6.8: applications of the tenant (registered by its administrators), secrets with an end date, consents
// (people's and the administrator's for the whole tenant), and the tenant's own settings.

public sealed record TenantAppDto(Guid Id, string ClientId, string Name, string Kind, bool Enabled, IReadOnlyList<string> RedirectUris, IReadOnlyList<string> Scopes,
    DateTimeOffset? SecretExpiresAt, DateTimeOffset CreatedAt, bool RequirePar = false, string TokenSigningAlgorithm = "RS256", bool MultiTenant = false,
    IReadOnlyList<AppCertificateDto>? Certificates = null, DateTimeOffset? PreviousSecretExpiresAt = null,
    IReadOnlyList<string>? PostLogoutRedirectUris = null, string? HomePageUrl = null, IReadOnlyList<string>? OptionalClaims = null);

/// <summary>Contract 1.39 (docs/00 D81): a certificate the application authenticates with (private_key_jwt); kid = x5t.</summary>
public sealed record AppCertificateDto(Guid Id, string Thumbprint, string Kid, string Subject, DateTimeOffset NotAfter, bool Expired, DateTimeOffset AddedAt);

public sealed record AddAppCertificate(Guid Id, string? Certificate) : IRequest<TenantAppDto>;

public sealed record RemoveAppCertificate(Guid Id, Guid CertificateId) : IRequest<TenantAppDto>;

/// <summary>Another publisher's application this tenant added (PROMPT 6.5).</summary>
public sealed record ExternalAppDto(Guid ApplicationId, string ClientId, string Name, string? Publisher, DateTimeOffset AddedAt);

public sealed record ListExternalApps : IRequest<IReadOnlyList<ExternalAppDto>>;

public sealed record AddExternalApp(string ClientId) : IRequest<ExternalAppDto>;

public sealed record RemoveExternalApp(Guid ApplicationId) : IRequest<Unit>;

public sealed class ExternalAppHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me)
    : IRequestHandler<ListExternalApps, IReadOnlyList<ExternalAppDto>>, IRequestHandler<AddExternalApp, ExternalAppDto>, IRequestHandler<RemoveExternalApp, Unit>
{
    public async Task<IReadOnlyList<ExternalAppDto>> Handle(ListExternalApps r, CancellationToken ct) =>
        await (from l in db.TenantAppLinks.IgnoreQueryFilters()
               join a in db.ClientApplications.IgnoreQueryFilters() on l.ApplicationId equals a.Id
               where l.TenantId == me.TenantId && l.DeletedAt == null && a.DeletedAt == null
               orderby a.Name, a.Id
               select new ExternalAppDto(a.Id, a.ClientId, a.Name, a.Publisher, l.CreatedAt)).AsNoTracking().ToListAsync(ct);

    public async Task<ExternalAppDto> Handle(AddExternalApp r, CancellationToken ct)
    {
        await writer.AddExternalAppAsync(me.TenantId, (r.ClientId ?? "").Trim(), me.Actor, ct);
        return (await Handle(new ListExternalApps(), ct)).First(a => a.ClientId == r.ClientId!.Trim());
    }

    public async Task<Unit> Handle(RemoveExternalApp r, CancellationToken ct)
    {
        await writer.RemoveExternalAppAsync(me.TenantId, r.ApplicationId, me.Actor, ct);
        return Unit.Value;
    }
}

public sealed record ListTenantApps : IRequest<IReadOnlyList<TenantAppDto>>;

/// <summary>Kind: "confidential" (a server; gets a secret) or "public" (SPA, mobile, desktop; PKCE only).</summary>
/// <summary>
/// RequirePar: authorization requests only through PAR (RFC 9126, PROMPT 2.6 "PAR bắt buộc cho ứng dụng nhạy cảm"); TokenSigningAlgorithm: RS256
/// (default) or ES256 for the application's ID tokens and access tokens (docs/00 D21 PerClientSigning). Fixed at registration.
/// </summary>
public sealed record RegisterApp(string Name, string Kind, IReadOnlyList<string> RedirectUris, IReadOnlyList<string> Scopes, int SecretDays = 365,
    bool RequirePar = false, string? TokenSigningAlgorithm = null, bool MultiTenant = false)
    : IRequest<RegisteredApp>;

/// <summary>The secret is shown once.</summary>
public sealed record RegisteredApp(TenantAppDto App, string? ClientSecret);

/// <summary>KeepPreviousDays (contract 1.40, docs/00 D86): 0..30 days the replaced secret keeps working; 0 = it stops at once.</summary>
public sealed record RotateAppSecret(Guid Id, int SecretDays = 365, int KeepPreviousDays = 0) : IRequest<RegisteredApp>;

/// <summary>End the replaced secret's overlap now (the application was redeployed with the new one).</summary>
public sealed record EndPreviousAppSecret(Guid Id) : IRequest<TenantAppDto>;

/// <summary>Contract 1.40 (docs/13 row 9b): change where the application's sign-ins and sign-outs may return; exact URIs, as at registration.</summary>
/// <summary>Contract 1.40 (docs/13 row 3a): the address the app launcher opens (https); null = not in the launcher.</summary>
public sealed record SetAppHomePage(Guid Id, string? HomePageUrl) : IRequest<TenantAppDto>;

/// <summary>Contract 1.41 (docs/00 D108, docs/13 row 9i): extra id_token claims of the organisation's own application.</summary>
public sealed record SetAppOptionalClaims(Guid Id, IReadOnlyList<string>? Claims) : IRequest<TenantAppDto>;

public sealed record SetAppRedirectUris(Guid Id, IReadOnlyList<string>? RedirectUris, IReadOnlyList<string>? PostLogoutRedirectUris) : IRequest<TenantAppDto>;

public sealed record RemoveApp(Guid Id) : IRequest<Unit>;

public sealed record ConsentDto(Guid Id, Guid ApplicationId, string Application, Guid? UserId, string? UserPrincipalName, IReadOnlyList<string> Scopes,
    DateTimeOffset GrantedAt);

public sealed record ListTenantConsents : IRequest<IReadOnlyList<ConsentDto>>;

public sealed record RevokeTenantConsent(Guid Id) : IRequest<Unit>;

public sealed record GrantAdminConsent(Guid ApplicationId, IReadOnlyList<string> Scopes) : IRequest<ConsentDto>;

public sealed record TenantSettingsDto(Guid Id, string Name, string Slug, string DefaultLocale, string DefaultTimeZone, string Status, string Type,
    bool UsersMayConsent = true, TenantProfile? Profile = null, string? DataRegion = null, string UserConsent = "ALL");

public sealed record GetTenantSettings : IRequest<TenantSettingsDto>;

/// <summary>UsersMayConsent (PROMPT 6.5): left out = unchanged. UserConsent (1.40, D97): ALL, LOW_RISK_VERIFIED or NONE; wins over UsersMayConsent.</summary>
public sealed record UpdateTenantSettings(string? Name, string? DefaultLocale, string? DefaultTimeZone, bool? UsersMayConsent = null,
    TenantProfile? Profile = null, string? UserConsent = null) : IRequest<TenantSettingsDto>;

/// <summary>docs/00 D97 (docs/13 row 11d): delegated permissions the tenant classified as low risk.</summary>
public sealed record GetPermissionClassifications : IRequest<PermissionClassificationsDto>;

public sealed record SetPermissionClassifications(IReadOnlyList<string> Low) : IRequest<PermissionClassificationsDto>;

public sealed record PermissionClassificationsDto(IReadOnlyList<string> Low, IReadOnlyList<string> AlwaysLow);

public sealed class PermissionClassificationHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetPermissionClassifications, PermissionClassificationsDto>, IRequestHandler<SetPermissionClassifications, PermissionClassificationsDto>
{
    public async Task<PermissionClassificationsDto> Handle(GetPermissionClassifications r, CancellationToken ct) =>
        new(await db.PermissionClassifications.AsNoTracking().Where(c => c.TenantId == me.TenantId).Select(c => c.Scope).OrderBy(c => c).ToListAsync(ct),
            UserConsent.BasicScopes);

    public async Task<PermissionClassificationsDto> Handle(SetPermissionClassifications r, CancellationToken ct) =>
        new(await writer.SetLowRiskPermissionsAsync(me.TenantId, r.Low ?? [], me.Actor, ct), UserConsent.BasicScopes);
}

/// <summary>Contract 1.26 (BlueChat R2, docs/00 D62): the application's own API for tabs inside Blue products.</summary>
public sealed record GetAppApi(Guid Id) : IRequest<TabApiDto>;

public sealed record SetAppApi(Guid Id, bool Enabled, IReadOnlyList<string>? PreAuthorizedResources) : IRequest<TabApiDto>;

/// <summary>Contract 1.42 (docs/00 D112, docs/13 row 9f): the roles the organisation defines for its application's API.</summary>
public sealed record SetAppApiRoles(Guid Id, IReadOnlyList<ApiRoleDefinition>? Roles) : IRequest<TabApiDto>;

public sealed record ListApiRoleAssignments(Guid Id) : IRequest<IReadOnlyList<ApiRoleAssignmentDto>>;

public sealed record AssignApiRole(Guid Id, string Role, Guid? UserId, Guid? GroupId) : IRequest<ApiRoleAssignmentDto>;

public sealed record RemoveApiRoleAssignment(Guid Id, Guid AssignmentId) : IRequest<Unit>;

/// <param name="Kind">USER or GROUP.</param>
public sealed record ApiRoleAssignmentDto(Guid Id, string Role, string Kind, Guid PrincipalId, string DisplayName, DateTimeOffset CreatedAt);

public sealed class ApiRoleHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, IMediator mediator)
    : IRequestHandler<SetAppApiRoles, TabApiDto>, IRequestHandler<ListApiRoleAssignments, IReadOnlyList<ApiRoleAssignmentDto>>,
      IRequestHandler<AssignApiRole, ApiRoleAssignmentDto>, IRequestHandler<RemoveApiRoleAssignment, Unit>
{
    public async Task<TabApiDto> Handle(SetAppApiRoles r, CancellationToken ct)
    {
        await writer.SetApiRolesAsync(me.TenantId, r.Id, r.Roles ?? [], me.Actor, ct);
        return await mediator.Send(new GetAppApi(r.Id), ct);
    }

    public async Task<IReadOnlyList<ApiRoleAssignmentDto>> Handle(ListApiRoleAssignments r, CancellationToken ct)
    {
        await OwnAppAsync(r.Id, ct);
        var rows = await db.ApiRoleAssignments.AsNoTracking().Where(a => a.ApplicationId == r.Id && a.TenantId == me.TenantId).OrderBy(a => a.Role)
            .ThenBy(a => a.CreatedAt).ToListAsync(ct);
        var userIds = rows.Where(a => a.UserId != null).Select(a => a.UserId!.Value).ToList();
        var groupIds = rows.Where(a => a.GroupId != null).Select(a => a.GroupId!.Value).ToList();
        var users = await db.Users.AsNoTracking().Where(u => userIds.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.DisplayName, ct);
        var groups = await db.Groups.AsNoTracking().Where(g => groupIds.Contains(g.Id)).ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        // Rows of a deleted group stay for its restore (D112) but are not shown.
        return rows.Where(a => a.UserId is { } u ? users.ContainsKey(u) : groups.ContainsKey(a.GroupId!.Value)).Select(Dto(users, groups)).ToList();
    }

    public async Task<ApiRoleAssignmentDto> Handle(AssignApiRole r, CancellationToken ct)
    {
        var row = await writer.AssignApiRoleAsync(me.TenantId, r.Id, r.Role ?? "", r.UserId, r.GroupId, me.Actor, ct);
        var users = await db.Users.AsNoTracking().Where(u => u.Id == row.UserId).ToDictionaryAsync(u => u.Id, u => u.DisplayName, ct);
        var groups = await db.Groups.AsNoTracking().Where(g => g.Id == row.GroupId).ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        return Dto(users, groups)(row);
    }

    public async Task<Unit> Handle(RemoveApiRoleAssignment r, CancellationToken ct)
    {
        await writer.RemoveApiRoleAssignmentAsync(me.TenantId, r.Id, r.AssignmentId, me.Actor, ct);
        return Unit.Value;
    }

    private static Func<ApiRoleAssignment, ApiRoleAssignmentDto> Dto(Dictionary<Guid, string> users, Dictionary<Guid, string> groups) => a =>
        a.UserId is { } u
            ? new ApiRoleAssignmentDto(a.Id, a.Role, "USER", u, users.GetValueOrDefault(u, ""), a.CreatedAt)
            : new ApiRoleAssignmentDto(a.Id, a.Role, "GROUP", a.GroupId!.Value, groups.GetValueOrDefault(a.GroupId.Value, ""), a.CreatedAt);

    private async Task OwnAppAsync(Guid id, CancellationToken ct)
    {
        if (!await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == id && a.TenantId == me.TenantId && a.DeletedAt == null && !a.FirstParty &&
                !a.ConformanceTestClient, ct))
        {
            throw AppException.NotFound("application_not_found");
        }
    }
}

public sealed class AppApiHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, Microsoft.Extensions.Configuration.IConfiguration config,
    Infrastructure.Configuration.BidSettings settings)
    : IRequestHandler<GetAppApi, TabApiDto>, IRequestHandler<SetAppApi, TabApiDto>
{
    public async Task<TabApiDto> Handle(GetAppApi r, CancellationToken ct) => await DtoAsync(await OwnAppAsync(r.Id, ct), ct);

    public async Task<TabApiDto> Handle(SetAppApi r, CancellationToken ct)
    {
        await OwnAppAsync(r.Id, ct);
        var wanted = (r.PreAuthorizedResources ?? []).Distinct(StringComparer.Ordinal).ToList();
        var products = TabApis.ProductIdentifiers(config, settings);
        if (wanted.Count > 10 || wanted.Any(w => !products.Contains(w, StringComparer.Ordinal)))
        {
            // Only Blue products (their own applications exchange the person's token); never another tenant's application.
            throw new ValidationFailedException([new FieldError("preAuthorizedResources", "preauthorized_resource_invalid")]);
        }

        var resources = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => wanted.Contains(x.Identifier) && x.DeletedAt == null).ToListAsync(ct);
        if (resources.Count != wanted.Count)
        {
            throw new ValidationFailedException([new FieldError("preAuthorizedResources", "preauthorized_resource_invalid")]);
        }

        return await DtoAsync(await writer.SetApplicationApiAsync(me.TenantId, r.Id, r.Enabled, resources, me.Actor, ct), ct);
    }

    private async Task<ClientApplication> OwnAppAsync(Guid id, CancellationToken ct) =>
        await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == id && a.TenantId == me.TenantId && a.DeletedAt == null && !a.FirstParty && !a.ConformanceTestClient, ct)
        ?? throw AppException.NotFound("application_not_found");

    private async Task<TabApiDto> DtoAsync(ClientApplication a, CancellationToken ct)
    {
        var ids = TabApis.PreAuthorized(a);
        var identifiers = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => ids.Contains(x.Id) && x.DeletedAt == null)
            .OrderBy(x => x.Identifier).Select(x => x.Identifier).ToListAsync(ct);
        return new TabApiDto(a.ApiEnabled, TabApis.IdentifierOf(a), TabApis.Scope, identifiers, TabApis.RolesOf(a));
    }
}

public sealed class AppHandlers(BlueIdDbContext db, ICurrentUser me, ApplicationRegistry registry, IOpenIddictApplicationManager apps, IOpenIddictScopeManager scopeManager,
    IDirectoryWriter writer, ConsentTokens consentTokens, AuditWriter audit, TimeProvider clock)
    : IRequestHandler<ListTenantApps, IReadOnlyList<TenantAppDto>>, IRequestHandler<RegisterApp, RegisteredApp>, IRequestHandler<RotateAppSecret, RegisteredApp>,
      IRequestHandler<RemoveApp, Unit>, IRequestHandler<ListTenantConsents, IReadOnlyList<ConsentDto>>, IRequestHandler<RevokeTenantConsent, Unit>,
      IRequestHandler<GrantAdminConsent, ConsentDto>, IRequestHandler<GetTenantSettings, TenantSettingsDto>, IRequestHandler<UpdateTenantSettings, TenantSettingsDto>,
      IRequestHandler<AddAppCertificate, TenantAppDto>, IRequestHandler<RemoveAppCertificate, TenantAppDto>, IRequestHandler<EndPreviousAppSecret, TenantAppDto>,
      IRequestHandler<SetAppRedirectUris, TenantAppDto>, IRequestHandler<SetAppHomePage, TenantAppDto>, IRequestHandler<SetAppOptionalClaims, TenantAppDto>
{
    public async Task<TenantAppDto> Handle(SetAppOptionalClaims r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        var wanted = (r.Claims ?? []).Select(c => c?.Trim() ?? "").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (wanted.Count > OptionalClaims.MaxPerApplication)
        {
            throw new ValidationFailedException([new FieldError("claims", "optional_claims_too_many")]);
        }

        var extensionNames = wanted.Where(c => c.StartsWith(OptionalClaims.ExtensionPrefix, StringComparison.Ordinal)).Select(c => c[OptionalClaims.ExtensionPrefix.Length..]).ToList();
        var defined = await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == me.TenantId && !x.Security && x.DeletedAt == null && extensionNames.Contains(x.Name))
            .Select(x => x.Name).ToListAsync(ct);
        var errors = wanted.Select((c, i) => (c, i))
            .Where(x => !OptionalClaims.Fixed.Contains(x.c, StringComparer.Ordinal) &&
                        !(x.c.StartsWith(OptionalClaims.ExtensionPrefix, StringComparison.Ordinal) && defined.Contains(x.c[OptionalClaims.ExtensionPrefix.Length..], StringComparer.Ordinal)))
            .Select(x => new FieldError($"claims[{x.i}]", "optional_claim_unknown")).ToList();
        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var tracked = await db.ClientApplications.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        var before = OptionalClaims.Of(tracked);
        tracked.OptionalClaims = System.Text.Json.JsonSerializer.Serialize(wanted);
        await db.SaveChangesAsync(ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("app.optional_claims_changed", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "application",
            row.Id.ToString("D"), new { claims = before }, new { claims = wanted }), ct);
        return await DtoAsync(tracked, ct);
    }

    public async Task<TenantAppDto> Handle(SetAppHomePage r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        var url = string.IsNullOrWhiteSpace(r.HomePageUrl) ? null : r.HomePageUrl.Trim();
        if (url is not null && (url.Length > 2000 || !Uri.TryCreate(url, UriKind.Absolute, out var u) || !string.IsNullOrEmpty(u.Fragment) || !string.IsNullOrEmpty(u.UserInfo) ||
                                !(u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback))))
        {
            throw new ValidationFailedException([new FieldError("homePageUrl", "home_page_url_invalid")]);
        }

        var tracked = await db.ClientApplications.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        var before = tracked.HomePageUrl;
        tracked.HomePageUrl = url;
        await db.SaveChangesAsync(ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("app.home_page_changed", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "application",
            row.Id.ToString("D"), new { homePageUrl = before }, new { homePageUrl = url }), ct);
        return await DtoAsync(tracked, ct);
    }

    public async Task<IReadOnlyList<TenantAppDto>> Handle(ListTenantApps r, CancellationToken ct)
    {
        var rows = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == me.TenantId && a.DeletedAt == null && !a.ConformanceTestClient).OrderBy(a => a.Name).ThenBy(a => a.Id).ToListAsync(ct);
        var list = new List<TenantAppDto>();
        foreach (var a in rows)
        {
            list.Add(await DtoAsync(a, ct));
        }

        return list;
    }

    public async Task<RegisteredApp> Handle(RegisterApp r, CancellationToken ct)
    {
        var kind = r.Kind switch
        {
            "confidential" => ApplicationKind.Confidential,
            "public" => ApplicationKind.Public,
            _ => throw new ValidationFailedException([new FieldError("kind", "app_kind_invalid")]),
        };
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        if (name.Length is 0 or > 200)
        {
            throw new ValidationFailedException([new FieldError("name", "app_name_invalid")]);
        }

        if (r.RedirectUris is null || r.RedirectUris.Count is 0 or > 20)
        {
            throw new ValidationFailedException([new FieldError("redirectUris", "redirect_uri_invalid")]);
        }

        var algorithm = r.TokenSigningAlgorithm ?? "RS256";
        if (algorithm is not ("RS256" or "ES256"))
        {
            throw new ValidationFailedException([new FieldError("tokenSigningAlgorithm", "token_alg_invalid")]);
        }

        var resources = await ResourcesOfAsync(r.Scopes ?? [], ct);
        var clientId = "app-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var secret = kind == ApplicationKind.Confidential ? Base64Url.Encode(RandomNumberGenerator.GetBytes(32)) : null;
        var row = await registry.EnsureClientAsync(me.TenantId, new ClientDefinition(clientId, name, kind, r.RedirectUris, [],
            // Contract 1.36 (BlueChat R7): a confidential application also acts as itself, with the application roles the tenant assigns it.
            kind == ApplicationKind.Confidential ? [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials]
                : [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], resources, [.. r.Scopes ?? []], ClientSecret: secret,
            SecretExpiresAt: secret is null ? null : clock.GetUtcNow().AddDays(SecretDays(r.SecretDays)), Publisher: await TenantNameAsync(ct),
            RequirePar: r.RequirePar, TokenSigningAlgorithm: algorithm, MultiTenant: r.MultiTenant), ct);
        await AuditAsync("app.registered", row.Id, new { clientId, name, kind = r.Kind, r.RedirectUris, r.Scopes, r.RequirePar, algorithm }, ct);
        return new RegisteredApp(await DtoAsync(row, ct), secret);
    }

    public async Task<RegisteredApp> Handle(RotateAppSecret r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        if (row.Kind != ApplicationKind.Confidential)
        {
            throw AppException.Conflict("app_has_no_secret");
        }

        if (r.KeepPreviousDays is < 0 or > 30)
        {
            throw new ValidationFailedException([new FieldError("keepPreviousDays", "keep_previous_days_invalid")]);
        }

        var now = clock.GetUtcNow();
        var expires = now.AddDays(SecretDays(r.SecretDays));
        var secret = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var app = await apps.FindByClientIdAsync(row.ClientId, ct) ?? throw AppException.NotFound("application_not_found");
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app, ct);
        // The stored value is OpenIddict's hash of the current secret: it becomes the previous one (D86), never the secret itself.
        var replaced = descriptor.ClientSecret;
        descriptor.ClientSecret = secret;
        await apps.UpdateAsync(app, descriptor, ct);
        var tracked = await db.ClientApplications.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        var keepUntil = new[] { now.AddDays(r.KeepPreviousDays), tracked.SecretExpiresAt ?? DateTimeOffset.MaxValue, expires }.Min();
        var keep = r.KeepPreviousDays > 0 && !string.IsNullOrEmpty(replaced) && keepUntil > now;
        tracked.PreviousSecretHash = keep ? replaced : null;
        tracked.PreviousSecretExpiresAt = keep ? keepUntil : null;
        tracked.SecretExpiresAt = expires;
        await db.SaveChangesAsync(ct);
        await AuditAsync("app.secret_rotated", row.Id, new { row.ClientId, tracked.SecretExpiresAt, tracked.PreviousSecretExpiresAt }, ct);
        return new RegisteredApp(await DtoAsync(tracked, ct), secret);
    }

    public async Task<TenantAppDto> Handle(EndPreviousAppSecret r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        var tracked = await db.ClientApplications.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        if (tracked.PreviousSecretHash is null)
        {
            throw AppException.NotFound("previous_secret_not_found");
        }

        tracked.PreviousSecretHash = null;
        tracked.PreviousSecretExpiresAt = null;
        await db.SaveChangesAsync(ct);
        await AuditAsync("app.previous_secret_ended", row.Id, new { row.ClientId }, ct);
        return await DtoAsync(tracked, ct);
    }

    public async Task<TenantAppDto> Handle(SetAppRedirectUris r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        if (row.FirstParty)
        {
            // Product applications' addresses come from the operator's file (docs/00 D36).
            throw AppException.Conflict("app_redirects_not_allowed");
        }

        var redirects = r.RedirectUris ?? [];
        var logouts = r.PostLogoutRedirectUris ?? [];
        if (redirects.Count is 0 or > 20 || logouts.Count > 20 || !redirects.Concat(logouts).All(ApplicationRegistry.IsValidRedirectUri))
        {
            throw new ValidationFailedException([new FieldError("redirectUris", "redirect_uri_invalid")]);
        }

        var app = await apps.FindByClientIdAsync(row.ClientId, ct) ?? throw AppException.NotFound("application_not_found");
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app, ct);
        var before = new { redirectUris = descriptor.RedirectUris.Select(u => u.ToString()).ToList(), postLogoutRedirectUris = descriptor.PostLogoutRedirectUris.Select(u => u.ToString()).ToList() };
        descriptor.RedirectUris.Clear();
        descriptor.PostLogoutRedirectUris.Clear();
        foreach (var u in redirects.Distinct(StringComparer.Ordinal))
        {
            descriptor.RedirectUris.Add(new Uri(u));
        }

        foreach (var u in logouts.Distinct(StringComparer.Ordinal))
        {
            descriptor.PostLogoutRedirectUris.Add(new Uri(u));
        }

        await apps.UpdateAsync(app, descriptor, ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("app.redirects_changed", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "application",
            row.Id.ToString("D"), before, new { redirectUris = redirects, postLogoutRedirectUris = logouts }), ct);
        return await DtoAsync(row, ct);
    }

    public async Task<TenantAppDto> Handle(AddAppCertificate r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        if (row.Kind != ApplicationKind.Confidential || row.FirstParty)
        {
            // Public clients hold no credential; product apps' keys come from the operator's file (docs/00 D36).
            throw AppException.Conflict("app_certificate_not_allowed");
        }

        var now = clock.GetUtcNow();
        using var cert = AppCertificates.Read(r.Certificate, now);
        var der = Convert.ToBase64String(cert.RawData);
        var live = await db.AppCertificates.IgnoreQueryFilters().Where(c => c.ApplicationId == row.Id && c.DeletedAt == null).ToListAsync(ct);
        if (live.Any(c => c.Thumbprint == cert.Thumbprint))
        {
            throw AppException.Conflict("app_certificate_exists");
        }

        if (live.Count >= AppCertificates.MaxPerApplication)
        {
            throw AppException.Conflict("app_certificate_limit");
        }

        var added = new AppCertificate
        {
            TenantId = me.TenantId, ApplicationId = row.Id, Thumbprint = cert.Thumbprint, Certificate = der,
            NotAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero),
        };
        db.AppCertificates.Add(added);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException e) when (e.InnerException is Npgsql.PostgresException { SqlState: "23505" })
        {
            throw AppException.Conflict("app_certificate_exists");
        }

        await PublishKeysAsync(row, [.. live.Select(c => c.Certificate), der], ct);
        await AuditAsync("app.certificate_added", row.Id, new { row.ClientId, thumbprint = cert.Thumbprint, notAfter = added.NotAfter }, ct);
        return await DtoAsync(row, ct);
    }

    public async Task<TenantAppDto> Handle(RemoveAppCertificate r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        var cert = await db.AppCertificates.IgnoreQueryFilters()
            .FirstOrDefaultAsync(c => c.Id == r.CertificateId && c.ApplicationId == row.Id && c.DeletedAt == null, ct)
            ?? throw AppException.NotFound("app_certificate_not_found");
        cert.DeletedAt = clock.GetUtcNow();
        await db.SaveChangesAsync(ct);
        var rest = await db.AppCertificates.IgnoreQueryFilters().AsNoTracking().Where(c => c.ApplicationId == row.Id && c.DeletedAt == null)
            .Select(c => c.Certificate).ToListAsync(ct);
        await PublishKeysAsync(row, rest, ct);
        await AuditAsync("app.certificate_removed", row.Id, new { row.ClientId, thumbprint = cert.Thumbprint }, ct);
        return await DtoAsync(row, ct);
    }

    /// <summary>The application's key set in OpenIddict = its certificates still in the table (the check handler refuses expired ones).</summary>
    private async Task PublishKeysAsync(ClientApplication row, IReadOnlyList<string> certificates, CancellationToken ct)
    {
        var app = await apps.FindByClientIdAsync(row.ClientId, ct) ?? throw AppException.NotFound("application_not_found");
        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app, ct);
        descriptor.JsonWebKeySet = AppCertificates.KeySet(certificates);
        await apps.UpdateAsync(app, descriptor, ct);
    }

    public async Task<Unit> Handle(RemoveApp r, CancellationToken ct)
    {
        var row = await OwnAppAsync(r.Id, ct);
        await db.AppCertificates.IgnoreQueryFilters().Where(c => c.ApplicationId == row.Id && c.DeletedAt == null)
            .ExecuteUpdateAsync(u => u.SetProperty(c => c.DeletedAt, clock.GetUtcNow()), ct);
        await db.AppOwners.IgnoreQueryFilters().Where(o => o.ApplicationId == row.Id).ExecuteDeleteAsync(ct);
        await registry.RemoveClientAsync(row.ClientId, ct);
        await AuditAsync("app.removed", row.Id, new { row.ClientId, row.Name }, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<ConsentDto>> Handle(ListTenantConsents r, CancellationToken ct)
    {
        var rows = await (from c in db.Consents.IgnoreQueryFilters()
                          join a in db.ClientApplications.IgnoreQueryFilters() on c.ApplicationId equals a.Id
                          join u in db.Users.IgnoreQueryFilters() on c.UserId equals u.Id into users
                          from u in users.DefaultIfEmpty()
                          where c.TenantId == me.TenantId && c.RevokedAt == null && c.DeletedAt == null
                          orderby a.Name, c.Id
                          select new { c, App = a.Name, Upn = u == null ? null : u.UserPrincipalName }).AsNoTracking().Take(1000).ToListAsync(ct);
        return rows.Select(x => new ConsentDto(x.c.Id, x.c.ApplicationId, x.App, x.c.UserId, x.Upn, JsonSerializer.Deserialize<string[]>(x.c.Scopes) ?? [], x.c.GrantedAt))
            .ToList();
    }

    public async Task<Unit> Handle(RevokeTenantConsent r, CancellationToken ct)
    {
        var consent = await writer.RevokeConsentAsync(me.TenantId, r.Id, me.Actor, ct);
        await consentTokens.RevokeAsync(consent, ct);
        return Unit.Value;
    }

    public async Task<ConsentDto> Handle(GrantAdminConsent r, CancellationToken ct)
    {
        foreach (var scope in r.Scopes ?? [])
        {
            if (!ApplicationRegistry.OidcScopes.Contains(scope, StringComparer.Ordinal) && await scopeManager.FindByNameAsync(scope, ct) is null)
            {
                throw new ValidationFailedException([new FieldError("scopes", "scope_unknown")]);
            }
        }

        var consent = await writer.GrantTenantConsentAsync(me.TenantId, r.ApplicationId, r.Scopes ?? [], me.Actor, ct);
        return (await Handle(new ListTenantConsents(), ct)).Single(c => c.Id == consent.Id);
    }

    public async Task<TenantSettingsDto> Handle(GetTenantSettings r, CancellationToken ct)
    {
        var t = await db.Tenants.AsNoTracking().FirstAsync(x => x.Id == me.TenantId, ct);
        return new TenantSettingsDto(t.Id, t.Name, t.Slug, t.DefaultLocale, t.DefaultTimeZone, EnumConversions.ToUpperName(t.Status), EnumConversions.ToUpperName(t.Type),
            t.UsersMayConsent, TenantProfile.Read(t.Profile), t.DataRegion, UserConsent.ModeOf(t));
    }

    public async Task<TenantSettingsDto> Handle(UpdateTenantSettings r, CancellationToken ct)
    {
        bool? may = r.UsersMayConsent, lowOnly = null;
        if (r.UserConsent is { } mode)
        {
            (may, lowOnly) = mode switch
            {
                UserConsent.All => ((bool?)true, (bool?)false),
                UserConsent.LowRiskVerified => (true, true),
                UserConsent.None => (false, false),
                _ => throw new ValidationFailedException([new FieldError("userConsent", "user_consent_invalid")]),
            };
        }

        await writer.UpdateTenantAsync(me.TenantId, r.Name, r.DefaultLocale, r.DefaultTimeZone, me.Actor, ct, may, r.Profile, lowOnly);
        return await Handle(new GetTenantSettings(), ct);
    }

    private static int SecretDays(int days) => days is >= 1 and <= 730 ? days
        : throw new ValidationFailedException([new FieldError("secretDays", "secret_days_invalid")]);

    /// <summary>Every non-OIDC scope must exist; its resource becomes one the application may ask tokens for.</summary>
    private async Task<IReadOnlyList<string>> ResourcesOfAsync(IReadOnlyList<string> scopes, CancellationToken ct)
    {
        var resources = new HashSet<string>(StringComparer.Ordinal);
        foreach (var scope in scopes)
        {
            if (ApplicationRegistry.OidcScopes.Contains(scope, StringComparer.Ordinal))
            {
                continue;
            }

            // Scopes of the products' own back office (BUG-103) are never given to an application a tenant registers.
            if (AdminConsentScopes.ProductOnly(scope))
            {
                throw new ValidationFailedException([new FieldError("scopes", "scope_product_only")]);
            }

            var entity = await scopeManager.FindByNameAsync(scope, ct) ?? throw new ValidationFailedException([new FieldError("scopes", "scope_unknown")]);
            resources.UnionWith(await scopeManager.GetResourcesAsync(entity, ct));
        }

        return [.. resources];
    }

    private async Task<ClientApplication> OwnAppAsync(Guid id, CancellationToken ct) =>
        await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == id && a.TenantId == me.TenantId && a.DeletedAt == null, ct)
        ?? throw AppException.NotFound("application_not_found");

    private async Task<string> TenantNameAsync(CancellationToken ct) => await db.Tenants.AsNoTracking().Where(t => t.Id == me.TenantId).Select(t => t.Name).FirstAsync(ct);

    private async Task<TenantAppDto> DtoAsync(ClientApplication a, CancellationToken ct)
    {
        var redirects = new List<string>();
        var logouts = new List<string>();
        var scopes = new List<string>();
        if (await apps.FindByClientIdAsync(a.ClientId, ct) is { } app)
        {
            redirects.AddRange((await apps.GetRedirectUrisAsync(app, ct)).Select(u => u.ToString()));
            logouts.AddRange((await apps.GetPostLogoutRedirectUrisAsync(app, ct)).Select(u => u.ToString()));
            scopes.AddRange((await apps.GetPermissionsAsync(app, ct)).Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
                .Select(p => p[Permissions.Prefixes.Scope.Length..]));
        }

        var now = clock.GetUtcNow();
        var certificates = new List<AppCertificateDto>();
        foreach (var c in await db.AppCertificates.IgnoreQueryFilters().AsNoTracking().Where(c => c.ApplicationId == a.Id && c.DeletedAt == null)
                     .OrderBy(c => c.NotAfter).ThenBy(c => c.Id).ToListAsync(ct))
        {
            using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(c.Certificate));
            certificates.Add(new AppCertificateDto(c.Id, c.Thumbprint, AppCertificates.X5t(cert), cert.Subject, c.NotAfter, c.NotAfter <= now, c.CreatedAt));
        }

        return new TenantAppDto(a.Id, a.ClientId, a.Name, EnumConversions.ToUpperName(a.Kind).ToLowerInvariant(), a.Enabled, redirects, scopes, a.SecretExpiresAt, a.CreatedAt,
            a.RequirePar, a.TokenSigningAlgorithm, a.MultiTenant, certificates,
            a.PreviousSecretHash is not null && a.PreviousSecretExpiresAt > now ? a.PreviousSecretExpiresAt : null, logouts, a.HomePageUrl, OptionalClaims.Of(a));
    }

    private async Task AuditAsync(string action, Guid id, object value, CancellationToken ct)
    {
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry(action, AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "application", id.ToString("D"), null, value), ct);
    }
}
