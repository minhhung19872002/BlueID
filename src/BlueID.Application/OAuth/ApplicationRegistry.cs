using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Application.OAuth;

public sealed record ResourceScope(string Value, string Description, bool AdminConsentRequired = false);

public sealed record AppRoleDefinition(string Value, string DisplayName);

public sealed record ResourceDefinition(string Identifier, string Name, IReadOnlyList<ResourceScope> Scopes, IReadOnlyList<string>? LicenseSkus = null,
    string? EventEndpoint = null, IReadOnlyList<AppRoleDefinition>? AppRoles = null, GroupClaims GroupClaims = GroupClaims.None,
    bool EventsEnabled = false, IReadOnlyList<string>? EventTypes = null, string? EventBearerToken = null,
    int? AccessTokenMinutes = null, int? RefreshTokenDays = null, int? PublicClientRefreshTokenDays = null, string? StatusBaseUrl = null,
    IReadOnlyDictionary<string, IReadOnlyDictionary<string, long>>? SkuLimits = null,
    /// <summary>Contract 1.54 (B-46): the service plans of each SKU.</summary>
    IReadOnlyDictionary<string, IReadOnlyList<Directory.ServicePlan>>? ServicePlans = null,
    /// <summary>Contract 1.80: the product's tiles in the portal's app launcher.</summary>
    IReadOnlyList<Directory.LaunchTile>? LaunchTiles = null);

public sealed record ClientDefinition(
    string ClientId,
    string Name,
    ApplicationKind Kind,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> GrantTypes,
    IReadOnlyList<string> Resources,
    IReadOnlyList<string> Scopes,
    string? ClientSecret = null,
    JsonWebKeySet? Jwks = null,
    bool FirstParty = false,
    bool MultiTenant = false,
    string? BackchannelLogoutUri = null,
    bool ConformanceTestClient = false,
    bool RequirePar = false,
    bool AllowClientSecretPost = false,
    string? ResourceIdentifier = null,
    string TokenSigningAlgorithm = "RS256",
    DateTimeOffset? SecretExpiresAt = null,
    string? Publisher = null);

/// <summary>
/// The one way to register resources and clients: BlueID's apps.* rows and OpenIddict's oauth.* rows are written in one
/// transaction. Scope values are unique across every resource (the "resource" parameter then names the audience).
/// </summary>
public sealed class ApplicationRegistry(
    BlueIdDbContext db,
    IOpenIddictApplicationManager apps,
    IOpenIddictScopeManager scopes,
    IConfiguration config,
    Infrastructure.Security.MasterKey master,
    ILogger<ApplicationRegistry> log)
{
    public static readonly string[] OidcScopes = [Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.OfflineAccess, "bid.locale"];

    /// <summary>docs/00 D14: the conformance exemption exists only in processes started with BID_CONFORMANCE_MODE=true.</summary>
    public bool ConformanceMode => string.Equals(config["BID_CONFORMANCE_MODE"], "true", StringComparison.OrdinalIgnoreCase);

    public async Task<ApiResource> EnsureResourceAsync(Guid ownerTenantId, ResourceDefinition d, CancellationToken ct)
    {
        if (!Uri.TryCreate(d.Identifier, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ValidationFailedException([new FieldError("identifier", "resource_identifier_invalid")]);
        }

        var row = await db.ApiResources.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Identifier == d.Identifier && r.DeletedAt == null, ct);
        if (row is null)
        {
            row = new ApiResource { TenantId = ownerTenantId, Identifier = d.Identifier };
            db.ApiResources.Add(row);
        }

        row.Name = d.Name;

        row.Scopes = JsonSerializer.Serialize(d.Scopes.Select(s => new { value = s.Value, description = s.Description, adminConsentRequired = s.AdminConsentRequired }));
        row.LicenseSkus = JsonSerializer.Serialize(d.LicenseSkus ?? []);
        row.AppRoles = JsonSerializer.Serialize((d.AppRoles ?? []).Select(r => new { value = r.Value, displayName = r.DisplayName }));
        row.GroupClaims = d.GroupClaims;
        row.EventEndpoint = d.EventEndpoint;
        row.StatusBaseUrl = d.StatusBaseUrl;
        // Contract 1.20: only SKUs of this resource carry limits.
        if (d.SkuLimits?.Keys.FirstOrDefault(k => !(d.LicenseSkus ?? []).Contains(k, StringComparer.Ordinal)) is { } foreign)
        {
            throw new InvalidOperationException($"Resource {d.Identifier}: skuLimits names {foreign}, which is not one of its SKUs.");
        }

        row.SkuLimits = JsonSerializer.Serialize(d.SkuLimits ?? new Dictionary<string, IReadOnlyDictionary<string, long>>());
        if (d.ServicePlans?.Keys.FirstOrDefault(k => !(d.LicenseSkus ?? []).Contains(k, StringComparer.Ordinal)) is { } other)
        {
            throw new InvalidOperationException($"Resource {d.Identifier}: servicePlans names {other}, which is not one of its SKUs.");
        }

        row.ServicePlans = Directory.ServicePlans.Store(d.ServicePlans);
        if (d.LaunchTiles?.FirstOrDefault(t => !(d.LicenseSkus ?? []).Contains(t.Sku, StringComparer.Ordinal)) is { } tile)
        {
            throw new InvalidOperationException($"Resource {d.Identifier}: launchTiles names {tile.Sku}, which is not one of its SKUs.");
        }

        row.LaunchTiles = Directory.LaunchTiles.Store(d.LaunchTiles);
        row.EventsEnabled = d.EventsEnabled || d.EventEndpoint is not null;
        row.EventTypes = JsonSerializer.Serialize(d.EventTypes ?? []);
        // docs/05 5.4: the resource may shorten token lifetimes (TokenLifetimes takes the shorter of tenant and resource).
        row.TokenLifetimeOverrides = TokenLifetimes.Overrides(d.AccessTokenMinutes, d.RefreshTokenDays, d.PublicClientRefreshTokenDays);
        row.EventAuth = d.EventBearerToken is { Length: > 0 } bearer ? Events.EventAuth.Bearer(bearer, master) : "{}";
        foreach (var s in d.Scopes)
        {
            if (OidcScopes.Contains(s.Value, StringComparer.Ordinal))
            {
                throw new ValidationFailedException([new FieldError("scopes", "scope_reserved")]);
            }

            var existing = await scopes.FindByNameAsync(s.Value, ct);
            if (existing is null)
            {
                await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = s.Value, Description = s.Description, Resources = { d.Identifier } }, ct);
            }
            else
            {
                var owners = await scopes.GetResourcesAsync(existing, ct);
                if (!owners.All(o => o == d.Identifier))
                {
                    throw AppException.Conflict("scope_taken");
                }
            }
        }

        await db.SaveChangesAsync(ct);
        return row;
    }

    /// <summary>
    /// A resource BlueID seeds itself whose identifier changed (a new issuer renames the directory resource, an operator changes
    /// BID_RESOURCE_*): the platform resource that still owns the definition's scopes is moved to the new identifier, so start-up
    /// does not stop on scope_taken (BlueDrive B10). Returns the former identifiers.
    /// </summary>
    public async Task<IReadOnlyList<string>> RenameSeededAsync(Guid platformTenantId, ResourceDefinition d, CancellationToken ct)
    {
        var owners = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in d.Scopes)
        {
            if (await scopes.FindByNameAsync(s.Value, ct) is { } scope)
            {
                owners.UnionWith((await scopes.GetResourcesAsync(scope, ct)).Where(o => o != d.Identifier));
            }
        }

        var formers = await db.ApiResources.IgnoreQueryFilters()
            .Where(r => r.TenantId == platformTenantId && r.DeletedAt == null && owners.Contains(r.Identifier)).Select(r => r.Identifier).ToListAsync(ct);
        foreach (var former in formers)
        {
            await MergeResourceAsync(former, d.Identifier, ct);
            log.LogWarning("Resource {Former} renamed to {Target}: products must ask for the new identifier", former, d.Identifier);
        }

        return formers;
    }

    /// <summary>
    /// Contract 1.19: one product's resource joins another's (BlueSite into BlueDrive). Everything that names the former resource moves
    /// to the target in one transaction — scope owners, app role assignments, legal holds (the later date wins), app passwords,
    /// exchange rules (a rule that becomes target → target goes), bound applications — and the former row is retired. Idempotent.
    /// </summary>
    public async Task MergeResourceAsync(string former, string target, CancellationToken ct)
    {
        var from = await db.ApiResources.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Identifier == former && r.DeletedAt == null, ct);
        if (from is null)
        {
            return;
        }

        var into = await db.ApiResources.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Identifier == target && r.DeletedAt == null, ct);
        await using var tx = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync(ct) : null;
        if (into is null)
        {
            // The target is new: the former row simply takes its identifier (its id stays, so nothing else has to move).
            from.Identifier = target;
            await db.SaveChangesAsync(ct);
        }
        else
        {
            var (f, t) = (from.Id, into.Id);
            await db.Database.ExecuteSqlAsync($"""
                UPDATE apps.app_role_assignments a SET deleted_at = now() WHERE a.resource_id = {f} AND a.deleted_at IS NULL AND EXISTS (
                    SELECT 1 FROM apps.app_role_assignments b WHERE b.resource_id = {t} AND b.deleted_at IS NULL AND b.role = a.role
                    AND b.user_id IS NOT DISTINCT FROM a.user_id AND b.group_id IS NOT DISTINCT FROM a.group_id AND b.application_id IS NOT DISTINCT FROM a.application_id);
                UPDATE apps.app_role_assignments SET resource_id = {t} WHERE resource_id = {f} AND deleted_at IS NULL;
                UPDATE directory.legal_holds b SET until = greatest(b.until, a.until) FROM directory.legal_holds a
                    WHERE a.resource_id = {f} AND a.deleted_at IS NULL AND b.resource_id = {t} AND b.deleted_at IS NULL AND b.user_id = a.user_id;
                UPDATE directory.legal_holds a SET deleted_at = now() WHERE a.resource_id = {f} AND a.deleted_at IS NULL AND EXISTS (
                    SELECT 1 FROM directory.legal_holds b WHERE b.resource_id = {t} AND b.deleted_at IS NULL AND b.user_id = a.user_id);
                UPDATE directory.legal_holds SET resource_id = {t} WHERE resource_id = {f} AND deleted_at IS NULL;
                UPDATE auth.app_passwords SET resource_id = {t} WHERE resource_id = {f};
                UPDATE apps.exchange_rules SET from_resource_id = {t} WHERE from_resource_id = {f};
                UPDATE apps.exchange_rules SET to_resource_id = {t} WHERE to_resource_id = {f};
                UPDATE apps.exchange_rules SET deleted_at = now() WHERE from_resource_id = to_resource_id AND deleted_at IS NULL;
                UPDATE apps.applications SET resource_id = {t} WHERE resource_id = {f};
                UPDATE apps.resources SET deleted_at = now() WHERE id = {f};
                """, ct);
        }

        // OpenIddict scopes the former resource owned now belong to the target (EnsureResourceAsync refuses a scope of another resource).
        foreach (var value in JsonSerializer.Deserialize<JsonElement[]>(from.Scopes)?.Select(s => s.GetProperty("value").GetString()!) ?? [])
        {
            if (await scopes.FindByNameAsync(value, ct) is { } scope)
            {
                var descriptor = new OpenIddictScopeDescriptor();
                await scopes.PopulateAsync(descriptor, scope, ct);
                if (descriptor.Resources.Remove(former))
                {
                    descriptor.Resources.Add(target);
                    await scopes.UpdateAsync(scope, descriptor, ct);
                }
            }
        }

        // Clients allowed to ask for the former resource may ask for the target (OpenIddict "rst:" permissions).
        var permission = Permissions.Prefixes.Resource + former;
        var allowed = new List<object>();
        await foreach (var app in apps.ListAsync(null, null, ct))
        {
            if ((await apps.GetPermissionsAsync(app, ct)).Contains(permission, StringComparer.Ordinal))
            {
                allowed.Add(app);
            }
        }

        foreach (var app in allowed)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, app, ct);
            descriptor.Permissions.Remove(permission);
            descriptor.Permissions.Add(Permissions.Prefixes.Resource + target);
            await apps.UpdateAsync(app, descriptor, ct);
        }

        if (tx is not null)
        {
            await tx.CommitAsync(ct);
        }
    }

    /// <summary>Exact registered URIs only; no wildcards, no fragments (RFC 6749 3.1.2).</summary>
    public static bool IsValidRedirectUri(string u) =>
        Uri.TryCreate(u, UriKind.Absolute, out var parsed) && string.IsNullOrEmpty(parsed.Fragment) && !u.Contains('*', StringComparison.Ordinal);

    public async Task<ClientApplication> EnsureClientAsync(Guid ownerTenantId, ClientDefinition d, CancellationToken ct)
    {
        if (d.ConformanceTestClient && !ConformanceMode)
        {
            throw AppException.Forbidden("conformance_mode_off");
        }

        if (!d.RedirectUris.Concat(d.PostLogoutRedirectUris).All(IsValidRedirectUri))
        {
            throw new ValidationFailedException([new FieldError("redirectUris", "redirect_uri_invalid")]);
        }

        var row = await db.ClientApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.ClientId == d.ClientId && a.DeletedAt == null, ct);
        if (row is null)
        {
            row = new ClientApplication { TenantId = ownerTenantId, ClientId = d.ClientId };
            db.ClientApplications.Add(row);
        }

        row.Name = d.Name;
        row.Publisher = d.Publisher;
        if (d.ClientSecret is not null)
        {
            // A new secret brings its own end date; editing other fields keeps the current one.
            row.SecretExpiresAt = d.SecretExpiresAt;
        }
        row.Kind = d.Kind;
        row.FirstParty = d.FirstParty;
        row.TokenSigningAlgorithm = d.TokenSigningAlgorithm is "RS256" or "ES256" ? d.TokenSigningAlgorithm
            : throw new ValidationFailedException([new FieldError("tokenSigningAlgorithm", "signing_algorithm_unsupported")]);
        row.ResourceId = d.ResourceIdentifier is { } ri
            ? await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == ri && r.DeletedAt == null).Select(r => (Guid?)r.Id).FirstOrDefaultAsync(ct)
              ?? throw new ValidationFailedException([new FieldError("resource", "resource_not_found")])
            : null;
        row.MultiTenant = d.MultiTenant;
        if (row.BackchannelLogoutUri != d.BackchannelLogoutUri)
        {
            // Pending logout tokens for the old URI are not retried against it any more (BUG-017).
            await db.LogoutDeliveries.Where(x => x.ClientId == d.ClientId && x.Status == DeliveryStatus.Pending)
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.Status, DeliveryStatus.Failed).SetProperty(v => v.LastError, "backchannel_logout_uri changed"), ct);
        }

        row.BackchannelLogoutUri = d.BackchannelLogoutUri;
        row.ConformanceTestClient = d.ConformanceTestClient;
        row.RequirePar = d.RequirePar;
        row.AllowClientSecretPost = d.AllowClientSecretPost;
        row.Enabled = true;

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = d.ClientId,
            DisplayName = d.Name,
            ClientType = d.Kind == ApplicationKind.Public ? ClientTypes.Public : ClientTypes.Confidential,
            ClientSecret = d.ClientSecret,
            JsonWebKeySet = d.Jwks,
            // Consent is BlueID's own (apps.consents); OpenIddict does not ask.
            ConsentType = ConsentTypes.Explicit,
        };
        foreach (var u in d.RedirectUris)
        {
            descriptor.RedirectUris.Add(new Uri(u));
        }

        foreach (var u in d.PostLogoutRedirectUris)
        {
            descriptor.PostLogoutRedirectUris.Add(new Uri(u));
        }

        descriptor.Permissions.UnionWith([Permissions.Endpoints.Token, Permissions.Endpoints.Revocation, Permissions.Endpoints.Introspection]);
        if (d.GrantTypes.Contains(GrantTypes.AuthorizationCode))
        {
            descriptor.Permissions.UnionWith([Permissions.Endpoints.Authorization, Permissions.Endpoints.EndSession, Permissions.Endpoints.PushedAuthorization,
                Permissions.ResponseTypes.Code]);
        }

        if (d.GrantTypes.Contains(GrantTypes.DeviceCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.DeviceAuthorization);
        }

        foreach (var g in d.GrantTypes)
        {
            // Implicit and password grants are never granted, whatever a definition says (PROMPT 3).
            if (g is GrantTypes.Implicit or GrantTypes.Password)
            {
                throw new ValidationFailedException([new FieldError("grantTypes", "grant_type_forbidden")]);
            }

            descriptor.Permissions.Add(Permissions.Prefixes.GrantType + g);
        }

        foreach (var s in d.Scopes)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + s);
        }

        foreach (var r in d.Resources)
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Resource + r);
        }

        if (!d.ConformanceTestClient)
        {
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (d.RequirePar)
        {
            descriptor.Requirements.Add(Requirements.Features.PushedAuthorizationRequests);
        }

        await using var tx = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync(ct) : null;
        var existing = await apps.FindByClientIdAsync(d.ClientId, ct);
        if (existing is null)
        {
            await apps.CreateAsync(descriptor, ct);
        }
        else
        {
            if (d.ClientSecret is null && d.Kind == ApplicationKind.Confidential)
            {
                // Keep the stored secret hash when the definition does not carry a new secret.
                var current = new OpenIddictApplicationDescriptor();
                await apps.PopulateAsync(current, existing, ct);
                descriptor.ClientSecret = current.ClientSecret;
            }

            await apps.UpdateAsync(existing, descriptor, ct);
        }

        await db.SaveChangesAsync(ct);
        if (tx is not null)
        {
            await tx.CommitAsync(ct);
        }

        return row;
    }

    /// <summary>
    /// docs/00 D14 at start: without BID_CONFORMANCE_MODE=true every conformance client is disabled and gets the PKCE
    /// requirement back, so a dev database copied to production opens nothing.
    /// </summary>
    /// <summary>Removes an application: its BlueID row (soft) and OpenIddict's (with its authorizations and tokens).</summary>
    public async Task RemoveClientAsync(string clientId, CancellationToken ct)
    {
        await using var tx = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync(ct) : null;
        var row = await db.ClientApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.ClientId == clientId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("application_not_found");
        row.Enabled = false;
        row.DeletedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        if (await apps.FindByClientIdAsync(clientId, ct) is { } app)
        {
            await apps.DeleteAsync(app, ct);
        }

        if (tx is not null)
        {
            await tx.CommitAsync(ct);
        }
    }

    /// <summary>
    /// Contract 1.36 (BlueChat R7, docs/00 D76): an organisation's confidential applications act as themselves with the application roles the
    /// tenant assigned them. Applications registered before 1.36 get the client credentials grant once, at start (idempotent).
    /// </summary>
    public async Task GrantClientCredentialsToTenantAppsAsync(CancellationToken ct)
    {
        var clientIds = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.DeletedAt == null && a.Kind == ApplicationKind.Confidential && a.ResourceId == null && !a.FirstParty && !a.ConformanceTestClient)
            .Select(a => a.ClientId).ToListAsync(ct);
        foreach (var clientId in clientIds)
        {
            if (await apps.FindByClientIdAsync(clientId, ct) is not { } app ||
                await apps.HasPermissionAsync(app, Permissions.GrantTypes.ClientCredentials, ct))
            {
                continue;
            }

            var descriptor = new OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, app, ct);
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
            await apps.UpdateAsync(app, descriptor, ct);
        }
    }

    public async Task EnforceConformanceModeAsync(CancellationToken ct)
    {
        if (ConformanceMode)
        {
            log.LogWarning("BID_CONFORMANCE_MODE=true: conformance-suite clients are exempt from PKCE. Never set this in production.");
            return;
        }

        var flagged = await db.ClientApplications.IgnoreQueryFilters().Where(a => a.ConformanceTestClient && a.Enabled).ToListAsync(ct);
        foreach (var a in flagged)
        {
            a.Enabled = false;
            if (await apps.FindByClientIdAsync(a.ClientId, ct) is { } app)
            {
                var descriptor = new OpenIddictApplicationDescriptor();
                await apps.PopulateAsync(descriptor, app, ct);
                descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
                await apps.UpdateAsync(app, descriptor, ct);
            }

            log.LogWarning("Conformance client {ClientId} disabled: BID_CONFORMANCE_MODE is not set", a.ClientId);
        }

        await db.SaveChangesAsync(ct);
    }
}
