using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.33 (BlueAdmin B-28, docs/00 D73): admin consent requests. A person who may not consent (the tenant turned user consent off, or
/// a permission needs an administrator) asks with a reason on the consent page; the tenant's global and application administrators get a mail
/// once per new request; the person gets a mail when the application is approved or denied.
/// </summary>
public sealed class ConsentRequests(BlueIdDbContext db, IDirectoryWriter writer, IOpenIddictScopeManager scopeManager, MailQueue mail)
{
    /// <summary>Roles whose people decide (tenant-wide apps.write) and hear about new requests.</summary>
    public static readonly string[] Approvers = [AdminRoles.GlobalAdmin, AdminRoles.PlatformAdmin, AdminRoles.AppAdmin];

    /// <summary>The person's pending request for the application, if any (the consent page shows it instead of the form).</summary>
    public Task<ConsentRequest?> PendingAsync(Guid tenantId, Guid userId, Guid applicationId, CancellationToken ct) =>
        db.ConsentRequests.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.TenantId == tenantId && r.RequestedBy == userId &&
            r.ApplicationId == applicationId && r.Status == ConsentRequestStatus.Pending && r.DeletedAt == null, ct);

    public async Task<ConsentRequest> RequestAsync(Guid tenantId, Guid userId, ClientApplication app, IEnumerable<string> scopes, string reason, Actor actor,
        CancellationToken ct)
    {
        // Only scopes that exist: the list comes from the authorize URL the page was given.
        var known = new List<string>();
        foreach (var scope in scopes.Distinct(StringComparer.Ordinal))
        {
            if (ApplicationRegistry.OidcScopes.Contains(scope, StringComparer.Ordinal) || await scopeManager.FindByNameAsync(scope, ct) is not null)
            {
                known.Add(scope);
            }
        }

        var (request, created) = await writer.RequestConsentAsync(tenantId, userId, app.Id, known, reason, actor, ct);
        if (created)
        {
            await NotifyApproversAsync(request, app, ct);
        }

        return request;
    }

    /// <summary>Tells each requester settled by a decision (their language).</summary>
    public async Task NotifyDecisionAsync(IReadOnlyList<ConsentRequest> settled, CancellationToken ct)
    {
        foreach (var r in settled)
        {
            var person = await db.Users.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(u => u.Id == r.RequestedBy && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active, ct);
            if (person is null)
            {
                continue;
            }

            var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == r.TenantId, ct);
            var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().Where(a => a.Id == r.ApplicationId).Select(a => a.Name).FirstAsync(ct);
            var approved = r.Status == ConsentRequestStatus.Approved;
            await mail.EnqueueAsync(r.TenantId, person.Id, approved ? "consent_request_approved" : "consent_request_denied", person.Mail!,
                SecurityNotices.LanguageOf(person, tenant), new Dictionary<string, object?>
                {
                    ["name"] = person.DisplayName,
                    ["application"] = app,
                    ["organisation"] = tenant.Name,
                    ["reason"] = string.IsNullOrEmpty(r.DecisionReason) ? "-" : r.DecisionReason,
                }, ct);
        }
    }

    private async Task NotifyApproversAsync(ConsentRequest request, ClientApplication app, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == request.RequestedBy, ct);
        var approvers = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                               join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                               where a.TenantId == request.TenantId && Approvers.Contains(a.RoleCode) && a.DeletedAt == null && u.DeletedAt == null &&
                                     u.Mail != null && u.Status == UserStatus.Active && u.Id != request.RequestedBy
                               select u).AsNoTracking().Distinct().ToListAsync(ct);
        var scopes = string.Join(", ", JsonSerializer.Deserialize<string[]>(request.Scopes) ?? []);
        foreach (var approver in approvers)
        {
            await mail.EnqueueAsync(request.TenantId, approver.Id, "consent_request", approver.Mail!, SecurityNotices.LanguageOf(approver, tenant),
                new Dictionary<string, object?>
                {
                    ["name"] = approver.DisplayName,
                    ["person"] = person.DisplayName,
                    ["account"] = person.UserPrincipalName,
                    ["application"] = app.Name,
                    ["publisher"] = app.Publisher ?? "-",
                    ["scopes"] = scopes,
                    ["reason"] = request.Reason,
                }, ct);
        }
    }
}
