using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.34 (BlueAdmin B-29, docs/00 D74): whether an organisation blocked an application. Asked at every way a person or the application
/// gets tokens in that tenant (authorize, code/refresh/device redemption, client credentials, Token Exchange), on the consent page and before a
/// consent request; a new way to issue tokens asks too.
/// </summary>
public static class BlockedApps
{
    /// <summary>The <c>error_description</c> of every refusal (the code <c>app_blocked</c> is only in /admin/v1 and the sign-in log).</summary>
    public const string Description = "The application is blocked in this organisation.";

    /// <summary>The reason recorded in the sign-in log.</summary>
    public const string LogReason = "app_blocked";

    public static Task<bool> IsBlockedAsync(BlueIdDbContext db, Guid applicationId, Guid tenantId, CancellationToken ct) =>
        db.BlockedApplications.IgnoreQueryFilters().AnyAsync(b => b.TenantId == tenantId && b.ApplicationId == applicationId && b.DeletedAt == null, ct);
}
