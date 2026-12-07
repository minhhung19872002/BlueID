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

    /// <summary>A scope no other application is given (seeding) nor may ask for (tenant applications: <see cref="AdminConsentScopes.ProductOnly"/>).</summary>
    public static bool Reserved(string scope) => DirectoryScopes.Contains(scope, StringComparer.Ordinal) || ProductScopes.Values.Contains(scope, StringComparer.Ordinal);

    public static async Task<bool> IsApplicationAsync(BlueIdDbContext db, ClientApplication app, string? adminCenterResource, CancellationToken ct) =>
        adminCenterResource is not null && ProductTenants.IsProductApplication(app) &&
        await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Id == app.ResourceId && r.Identifier == adminCenterResource && r.DeletedAt == null, ct);
}
