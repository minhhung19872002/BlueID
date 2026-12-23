using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.23 (BlueAdmin B-02, B-04, B-06, docs/00 D56): what only the admin center's application may hold. It is the confidential
/// product application bound to <c>BID_RESOURCE_ADMIN</c>; the operator declares it in <c>BID_PRODUCT_CLIENTS_FILE</c> like every product.
/// </summary>
public static class AdminCenter
{
    /// <summary>Delegated scopes of <c>{issuer}/directory</c> that open <c>/admin/v1</c> (the administrator's own roles still decide).</summary>
    public static readonly string[] DirectoryScopes = [Web.AdminBearerMiddleware.ReadScope, Web.AdminBearerMiddleware.WriteScope];

    /// <summary>
    /// Contract 1.32 (BlueAdmin B-27, docs/00 D72): delegated <c>/directory/v1</c> scopes the admin center's built-in exchange also gives for
    /// <c>{issuer}/directory</c>, so its scripts read and write the directory as the person (roles decide, as for every delegated caller).
    /// Not reserved: tenant applications keep asking for them with consent.
    /// </summary>
    public static readonly string[] ExchangeDirectoryScopes = ["directory.read", "directory.readwrite"];

    /// <summary>Delegated scope of each Blue product's resource: the product's administration contract on an administrator's behalf.</summary>
    public static readonly IReadOnlyDictionary<string, string> ProductScopes = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["BID_RESOURCE_MAIL"] = "mail.admin",
        ["BID_RESOURCE_CHAT"] = "chat.admin",
        ["BID_RESOURCE_DRIVE"] = "drive.admin",
        ["BID_RESOURCE_OFFICE"] = "office.admin",
    };

    /// <summary>App role every Blue product resource declares; given to the admin center's own tokens for a tenant (B-06 b).</summary>
    public const string ReadRole = "AdminCenter.Read";

    /// <summary>
    /// Contract 1.38 (BlueAdmin B-31, docs/00 D79): delegated scope of the admin center's resource that reads the organisation's custom tiles of
    /// the app launcher. Only Blue products' applications obtain it, by the built-in exchange of their member's token (<see cref="LauncherAllowed"/>).
    /// </summary>
    public const string LauncherScope = "launcher.read";

    /// <summary>
    /// Contract 1.53 (BlueAdmin B-45, docs/00 D131): application scope of <c>{issuer}/directory</c>: links that let members take over groups without
    /// an owner, from the admin center's weekly reminders (nobody signed in). Its application only, with <c>tenant</c>.
    /// </summary>
    public const string OwnerClaimsScope = "directory.groups.owner_claims";

    /// <summary>A scope no other application is given (seeding) nor may ask for (tenant applications: <see cref="AdminConsentScopes.ProductOnly"/>).</summary>
    public static bool Reserved(string scope) => DirectoryScopes.Contains(scope, StringComparer.Ordinal) || ProductScopes.Values.Contains(scope, StringComparer.Ordinal) ||
        scope is LauncherScope or OwnerClaimsScope;

    /// <summary>
    /// Contract 1.38 (B-31): whether <paramref name="app"/> (the exchanging application, already a confidential product application) may trade its
    /// person's token for <see cref="LauncherScope"/> of <paramref name="target"/> — a first-party application and the admin center's resource.
    /// No platform rule; guests are refused later, once the person is loaded.
    /// </summary>
    public static bool LauncherAllowed(ClientApplication app, string? target, Infrastructure.Configuration.BidSettings settings) =>
        app.FirstParty && target is not null && settings.AdminCenterResource is { } resource && target == resource;

    /// <summary>
    /// Contract 1.31 (BlueAdmin B-26, docs/00 D70): the reserved scopes the admin center's application obtains by Token Exchange for
    /// <paramref name="target"/> — no platform rule — when the subject token was issued to one of the admin center's own first-party
    /// applications (its CLI, itself) for its resource. The same scopes its own sign-in gives, plus <see cref="ExchangeDirectoryScopes"/> for the
    /// directory (1.32); the person's roles still decide. Empty otherwise.
    /// </summary>
    public static async Task<IReadOnlyList<string>> ExchangeScopesAsync(BlueIdDbContext db, ClientApplication app, string? subjectClientId, string target,
        Infrastructure.Configuration.BidSettings settings, CancellationToken ct)
    {
        var resource = settings.AdminCenterResource;
        if (resource is null || subjectClientId is null || !await IsApplicationAsync(db, app, resource, ct) ||
            !await (from a in db.ClientApplications.IgnoreQueryFilters()
                    join r in db.ApiResources.IgnoreQueryFilters() on a.ResourceId equals r.Id
                    where a.ClientId == subjectClientId && a.FirstParty && a.DeletedAt == null && r.Identifier == resource && r.DeletedAt == null
                    select a.Id).AnyAsync(ct))
        {
            return [];
        }

        if (target == settings.Issuer + Seeding.OAuthSeeder.DirectoryResourceSuffix)
        {
            return [.. DirectoryScopes, .. ExchangeDirectoryScopes];
        }

        var api = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.Identifier == target && r.DeletedAt == null, ct);
        return api is null ? [] : ExchangeRules.ScopeValues(api).Where(s => ProductScopes.Values.Contains(s, StringComparer.Ordinal)).ToList();
    }

    public static async Task<bool> IsApplicationAsync(BlueIdDbContext db, ClientApplication app, string? adminCenterResource, CancellationToken ct) =>
        adminCenterResource is not null && ProductTenants.IsProductApplication(app) &&
        await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Id == app.ResourceId && r.Identifier == adminCenterResource && r.DeletedAt == null, ct);
}
