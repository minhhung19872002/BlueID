using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.26 (BlueChat R2, docs/00 D62): an application a tenant registered may expose an API, <c>api://{clientId}</c>, and pre-authorize
/// Blue products for it. A pre-authorized product's own application then exchanges a person's token for the product (Token Exchange) for a
/// token of that API — no consent asked, no iframe (tabs inside a product). One fixed delegated scope; tokens only by exchange, never refreshed.
/// </summary>
public static class TabApis
{
    public const string Prefix = "api://";
    public const string Scope = "access_as_user";

    public static string IdentifierOf(ClientApplication app) => Prefix + app.ClientId;

    public static bool IsTabResource(string? resource) => resource is not null && resource.StartsWith(Prefix, StringComparison.Ordinal);

    public static IReadOnlyList<Guid> PreAuthorized(ClientApplication app) => JsonSerializer.Deserialize<Guid[]>(app.PreAuthorizedResources) ?? [];

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    /// <summary>Contract 1.42 (docs/00 D112): the roles the organisation defined for the application's API.</summary>
    public static IReadOnlyList<Directory.ApiRoleDefinition> RolesOf(ClientApplication app) =>
        JsonSerializer.Deserialize<Directory.ApiRoleDefinition[]>(app.ApiRoles, Web) ?? [];

    /// <summary>
    /// The API roles a person holds — directly or through any live group (nested) — given by their own organisation, the application's
    /// owner; roles no longer defined do not count. Another organisation's people using a multi-tenant application get none.
    /// </summary>
    public static async Task<IReadOnlyList<string>> RolesForUserAsync(BlueIdDbContext db, Directory.GroupGraph graph, ClientApplication app, User user,
        CancellationToken ct)
    {
        var defined = RolesOf(app).Select(r => r.Value).ToList();
        if (defined.Count == 0 || user.TenantId != app.TenantId)
        {
            return [];
        }

        var groups = await graph.GroupsOfUserAsync(user.Id, ct);
        var held = await db.ApiRoleAssignments.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.ApplicationId == app.Id && a.TenantId == user.TenantId && a.DeletedAt == null &&
                        (a.UserId == user.Id || (a.GroupId != null && groups.Contains(a.GroupId.Value))))
            .Select(a => a.Role).Distinct().ToListAsync(ct);
        return held.Where(defined.Contains).Order(StringComparer.Ordinal).ToList();
    }

    /// <summary>The application behind <c>api://{clientId}</c>, when it exposes its API.</summary>
    public static async Task<ClientApplication?> FindAsync(BlueIdDbContext db, string resource, CancellationToken ct)
    {
        if (!IsTabResource(resource))
        {
            return null;
        }

        var clientId = resource[Prefix.Length..];
        return await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.ClientId == clientId && a.ApiEnabled && a.Enabled && a.DeletedAt == null, ct);
    }

    /// <summary>The identifiers of the Blue products (BID_RESOURCE_*, not the admin center) — the only resources that can be pre-authorized.</summary>
    public static IReadOnlyList<string> ProductIdentifiers(IConfiguration config, BidSettings settings) =>
        Seeding.OAuthSeeder.Products.Select(p => config[p.Variable]).Where(v => !string.IsNullOrEmpty(v) && v != settings.AdminCenterResource).Select(v => v!).ToList();

    /// <summary>
    /// Replaces OpenIddict's Exchange.ValidateResourcePermissions: unchanged for every request but a Token Exchange, whose target (a tab API,
    /// another product, the directory) no product's application holds a permission for; OidcController decides it instead.
    /// </summary>
    public sealed class ResourcePermissions(IOpenIddictApplicationManager applications, BlueIdDbContext db) : IOpenIddictServerHandler<ValidateTokenRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
            .UseScopedHandler<ResourcePermissions>()
            .SetOrder(OpenIddictServerHandlers.Exchange.ValidateResourcePermissions.Descriptor.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

        public async ValueTask HandleAsync(ValidateTokenRequestContext context)
        {
            var resources = context.Request.GetResources();
            // A Token Exchange's target is decided in OidcController: a tab API by its pre-authorization, any other resource by the platform
            // rule or a built-in exchange (BUG-128).
            if (ExchangePermissions.IsExchange(context))
            {
                return;
            }

            if (string.IsNullOrEmpty(context.ClientId) || resources.Length == 0)
            {
                return;
            }

            // Contract 1.36 (BlueChat R7, docs/00 D76): an organisation's own application acting as itself reaches the resources whose
            // application roles its tenant assigned it — decided in OidcController, not by resource permissions fixed at registration.
            if (context.Request.IsClientCredentialsGrantType() && await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a =>
                    a.ClientId == context.ClientId && a.DeletedAt == null && a.ResourceId == null && !a.FirstParty, context.CancellationToken))
            {
                return;
            }

            var application = await applications.FindByClientIdAsync(context.ClientId, context.CancellationToken)
                              ?? throw new InvalidOperationException("The client application was not found.");
            foreach (var resource in resources)
            {
                if (!await applications.HasPermissionAsync(application, OpenIddictConstants.Permissions.Prefixes.Resource + resource, context.CancellationToken))
                {
                    context.Reject(OpenIddictConstants.Errors.InvalidRequest, "This client application is not allowed to use the specified resource.");
                    return;
                }
            }
        }
    }
}

/// <param name="Roles">Contract 1.42 (docs/00 D112): the roles the organisation defined for the API.</param>
public sealed record TabApiDto(bool Enabled, string Identifier, string Scope, IReadOnlyList<string> PreAuthorizedResources,
    IReadOnlyList<Directory.ApiRoleDefinition> Roles);
