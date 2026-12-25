using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>Contract 1.28 (B-22): whether a group expires and when (<paramref name="ExpiresAt"/> null when it does not).</summary>
public sealed record GroupExpirationDto(Guid GroupId, bool Covered, DateTimeOffset? ExpiresAt, DateTimeOffset? RenewedAt);

/// <summary>
/// Group expiry (contract 1.28, BlueAdmin B-22, docs/00 D67). The expiry date is computed when read: last renewal (or creation) + days, never
/// sooner than 30 days after the expiry part of the policy changed. Groups synchronised by SCIM/LDAP and privileged groups never expire.
/// </summary>
public sealed class GroupExpiry(BlueIdDbContext db, PolicyReader policies, PrivilegedGroups privileged, IDirectoryWriter writer)
{
    public static readonly TimeSpan Grace = TimeSpan.FromDays(30);

    /// <summary>Reminders, in days before the expiry date; reminder n (1-based) is due once the time left is at most NoticeDays[n-1].</summary>
    public static readonly int[] NoticeDays = [30, 15, 1];

    /// <summary>Whether the policy covers the group, privileged or not.</summary>
    public static bool InScope(GroupPolicy p, Group g) =>
        p.ExpirationEnabled && GroupNaming.Applies(g.Source) && (p.ExpirationAudience == ResetAudience.All || p.ExpirationGroupIds.Contains(g.Id));

    public static DateTimeOffset ExpiresAt(GroupPolicy p, Group g)
    {
        var due = (g.RenewedAt ?? g.CreatedAt) + TimeSpan.FromDays(p.ExpirationDays);
        var floor = (p.ExpirationSince ?? due - Grace) + Grace;
        return due > floor ? due : floor;
    }

    /// <summary>How many reminders are due with <paramref name="left"/> before the expiry date (0–3).</summary>
    public static int NoticesDue(TimeSpan left) => NoticeDays.Count(d => left <= TimeSpan.FromDays(d));

    public async Task<(GroupExpirationDto Expiration, GroupPolicy? CoveredBy)> OfAsync(Guid tenantId, Group g, CancellationToken ct)
    {
        var policy = await policies.GroupAsync(tenantId, ct);
        var covered = InScope(policy, g) && !await privileged.IsPrivilegedAsync(tenantId, g.Id, ct);
        return (new GroupExpirationDto(g.Id, covered, covered ? ExpiresAt(policy, g) : null, g.RenewedAt), covered ? policy : null);
    }

    public async Task<GroupExpirationDto> OfAsync(Guid tenantId, Guid groupId, CancellationToken ct) =>
        (await OfAsync(tenantId, await FindAsync(tenantId, groupId, ct), ct)).Expiration;

    public async Task<GroupExpirationDto> RenewAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct)
    {
        var group = await FindAsync(tenantId, groupId, ct);
        var (_, coveredBy) = await OfAsync(tenantId, group, ct);
        var renewed = await writer.RenewGroupAsync(tenantId, groupId, coveredBy, actor, ct);
        return new GroupExpirationDto(renewed.Id, coveredBy is not null, coveredBy is null ? null : ExpiresAt(coveredBy, renewed), renewed.RenewedAt);
    }

    private async Task<Group> FindAsync(Guid tenantId, Guid groupId, CancellationToken ct) =>
        await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(g => g.Id == groupId && g.TenantId == tenantId && g.DeletedAt == null, ct)
        ?? throw AppException.NotFound("group_not_found");
}

/// <summary>
/// Contract 1.28: reminds owners of groups that expire soon (30, 15, 1 days before; group.expiring) and soft-deletes groups past their date
/// (group.deleted, reason expired). Runs on every node with background work each hour; a reminder is sent by the node that marks it.
/// </summary>
public sealed class GroupExpiryMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<GroupExpiryMonitor> log) : BackgroundService
{
    public async Task<(int Reminded, int Deleted)> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<BlueIdDbContext>();
        var privileged = sp.GetRequiredService<PrivilegedGroups>();
        var notices = sp.GetRequiredService<Mail.SecurityNotices>();
        var now = clock.GetUtcNow();
        var reminded = 0;
        var deleted = 0;
        var tenantPolicies = await (from p in db.GroupPolicies.IgnoreQueryFilters().AsNoTracking()
                                    join t in db.Tenants.IgnoreQueryFilters() on p.TenantId equals t.Id
                                    where p.DeletedAt == null && p.ExpirationEnabled && t.DeletedAt == null &&
                                          (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial)
                                    select p).ToListAsync(ct);
        foreach (var policy in tenantPolicies)
        {
            var groups = await db.Groups.IgnoreQueryFilters().AsNoTracking()
                .Where(g => g.TenantId == policy.TenantId && g.DeletedAt == null && g.Source != UserSource.Scim && g.Source != UserSource.LdapSync &&
                            (policy.ExpirationAudience == ResetAudience.All || policy.ExpirationGroupIds.Contains(g.Id)))
                .ToListAsync(ct);
            foreach (var g in groups)
            {
                try
                {
                    await OneAsync(policy, g);
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    // One group never keeps the others (or other organisations) waiting; it is looked at again next hour.
                    log.LogError(e, "Expiry of group {GroupId} of tenant {TenantId} failed", g.Id, policy.TenantId);
                }
            }
        }

        return (reminded, deleted);

        async Task OneAsync(GroupPolicy policy, Group g)
        {
            var expiresAt = GroupExpiry.ExpiresAt(policy, g);
            if (expiresAt > now + TimeSpan.FromDays(GroupExpiry.NoticeDays[0]))
            {
                return;
            }

            var left = expiresAt - now;
            var sent = g.ExpiryNoticeFor == expiresAt ? g.ExpiryNotices : 0;
            var due = left <= TimeSpan.Zero ? 0 : GroupExpiry.NoticesDue(left);
            if (left > TimeSpan.Zero && due <= sent)
            {
                return;
            }

            if (await privileged.IsPrivilegedAsync(policy.TenantId, g.Id, ct))
            {
                return;
            }

            await using var one = scopes.CreateAsyncScope();
            var writer = one.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            if (left <= TimeSpan.Zero)
            {
                try
                {
                    await writer.DeleteGroupAsync(policy.TenantId, g.Id, Actor.System, ct, "expired");
                    deleted++;
                }
                catch (AppException)
                {
                    // Deleted meanwhile (by another node or an administrator).
                }

                return;
            }

            // One node, one reminder: whoever moves the mark sends.
            var claimed = await db.Groups.IgnoreQueryFilters()
                .Where(x => x.Id == g.Id && x.DeletedAt == null && x.ExpiryNoticeFor == g.ExpiryNoticeFor && x.ExpiryNotices == g.ExpiryNotices)
                .ExecuteUpdateAsync(x => x.SetProperty(y => y.ExpiryNoticeFor, expiresAt).SetProperty(y => y.ExpiryNotices, due), ct);
            if (claimed == 1)
            {
                var daysLeft = (int)Math.Ceiling(left.TotalDays);
                await writer.GroupExpiringAsync(policy.TenantId, g.Id, expiresAt, daysLeft, ct);
                await notices.GroupExpiringAsync(g, expiresAt, daysLeft, ct);
                reminded++;
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try
            {
                var (reminded, deleted) = await RunOnceAsync(stoppingToken);
                if (reminded + deleted > 0)
                {
                    log.LogInformation("Group expiry: {Reminded} reminders, {Deleted} groups deleted", reminded, deleted);
                }
                Monitoring.JobHealth.Ran("GROUP_EXPIRY");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("GROUP_EXPIRY", ex);
                log.LogWarning(ex, "Group expiry run failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
