using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.50 (B-41, docs/00 D128): schedules another number of seats and/or another SKU of the same product for a live subscription,
    /// strictly in the future and before the subscription ends.
    /// </summary>
    Task<SubscriptionChange> ScheduleSubscriptionChangeAsync(Guid tenantId, string sku, DateTimeOffset effectiveAt, int? seats, string? toSku, Actor actor, CancellationToken ct);

    /// <summary>Withdraws a waiting change, or puts away a failed one.</summary>
    Task CancelSubscriptionChangeAsync(Guid tenantId, Guid changeId, Actor actor, CancellationToken ct);

    /// <summary>
    /// Makes the changes that are due, in their order. One that cannot take effect (more people hold the licence than its seats, the
    /// subscription ended) leaves everything as it was and is returned as failed.
    /// </summary>
    Task<IReadOnlyList<SubscriptionChange>> ApplySubscriptionChangesAsync(CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxPendingSubscriptionChanges = 20;
    public static readonly TimeSpan SubscriptionChangeHorizon = TimeSpan.FromDays(3 * 366);

    public async Task<SubscriptionChange> ScheduleSubscriptionChangeAsync(Guid tenantId, string sku, DateTimeOffset effectiveAt, int? seats, string? toSku, Actor actor,
        CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (seats is null && toSku is null)
        {
            throw new ValidationFailedException([new FieldError("seats", "subscription_change_empty")]);
        }

        if (seats is < 0 or > 1_000_000)
        {
            throw new ValidationFailedException([new FieldError("seats", "policy_value_out_of_range", new Dictionary<string, object?> { ["min"] = 0, ["max"] = 1_000_000 })]);
        }

        if (effectiveAt <= now || effectiveAt > now + SubscriptionChangeHorizon)
        {
            throw new ValidationFailedException([new FieldError("effectiveAt", "subscription_change_date_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await LiveSubscriptionAsync(tenantId, sku, now, ct) ?? throw AppException.NotFound("subscription_not_found");
            if (row.ValidTo is { } end && effectiveAt >= end)
            {
                throw new ValidationFailedException([new FieldError("effectiveAt", "subscription_change_after_end")]);
            }

            if (toSku is not null)
            {
                await EnsureSwitchableAsync(tenantId, sku, toSku, now, ct);
            }

            if (await db.SubscriptionChanges.IgnoreQueryFilters().CountAsync(c => c.TenantId == tenantId && c.ProductSku == sku &&
                    c.Status == SubscriptionChangeStatus.Pending && c.DeletedAt == null, ct) >= MaxPendingSubscriptionChanges)
            {
                throw AppException.Conflict("subscription_changes_too_many");
            }

            var change = new SubscriptionChange { TenantId = tenantId, ProductSku = sku, EffectiveAt = effectiveAt.ToUniversalTime(), Seats = seats, ToSku = toSku };
            db.SubscriptionChanges.Add(change);
            await SaveUniqueAsync(ct, ("ux_subscription_changes_pending", "subscription_change_exists"));
            await audit.WriteAsync(Audit(actor, tenantId, "license.subscription_change_scheduled", "subscription", row.Id, null,
                new { changeId = change.Id, sku, effectiveAt = change.EffectiveAt, seats, toSku }), ct);
            return change;
        }, ct);
    }

    public async Task CancelSubscriptionChangeAsync(Guid tenantId, Guid changeId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var change = await db.SubscriptionChanges.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == changeId && c.TenantId == tenantId && c.DeletedAt == null, ct)
                         ?? throw AppException.NotFound("subscription_change_not_found");
            if (change.Status is not (SubscriptionChangeStatus.Pending or SubscriptionChangeStatus.Failed))
            {
                throw AppException.Conflict("subscription_change_settled");
            }

            var before = EnumConversions.ToUpperName(change.Status);
            change.Status = SubscriptionChangeStatus.Cancelled;
            change.SettledAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "license.subscription_change_cancelled", "subscription_change", changeId, new { status = before },
                new { sku = change.ProductSku, effectiveAt = change.EffectiveAt, change.Seats, change.ToSku }), ct);
            return true;
        }, ct);

    public async Task<IReadOnlyList<SubscriptionChange>> ApplySubscriptionChangesAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var due = await db.SubscriptionChanges.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.Status == SubscriptionChangeStatus.Pending && c.DeletedAt == null && c.EffectiveAt <= now)
            .OrderBy(c => c.EffectiveAt).ThenBy(c => c.Id).Select(c => new { c.Id, c.TenantId }).ToListAsync(ct);
        var failed = new List<SubscriptionChange>();
        foreach (var d in due)
        {
            await DueItemAsync("Subscription change", d.TenantId, d.Id, () => ApplyOneAsync(d.Id, d.TenantId), ct);
        }

        return failed;

        async Task ApplyOneAsync(Guid id, Guid tenantId)
        {
            try
            {
                await InTransactionAsync(async () =>
                {
                    await LockTenantAsync(tenantId, ct);
                    // Cancelled or made by another node meanwhile. Read afresh: a switch before it may have moved it to the new SKU.
                    if (await PendingChangeAsync(id, ct) is { } change)
                    {
                        await ApplySubscriptionChangeAsync(change, now, ct);
                    }

                    return true;
                }, ct);
            }
            catch (AppException e)
            {
                if (await FailSubscriptionChangeAsync(tenantId, id, e.Code, now, ct) is { } row)
                {
                    failed.Add(row);
                }
            }
        }
    }

    private async Task<SubscriptionChange?> PendingChangeAsync(Guid id, CancellationToken ct)
    {
        db.ChangeTracker.Clear();
        return await db.SubscriptionChanges.IgnoreQueryFilters()
            .FirstOrDefaultAsync(c => c.Id == id && c.Status == SubscriptionChangeStatus.Pending && c.DeletedAt == null, ct);
    }

    private async Task ApplySubscriptionChangeAsync(SubscriptionChange change, DateTimeOffset now, CancellationToken ct)
    {
        var (tenantId, sku) = (change.TenantId, change.ProductSku);
        var row = await LiveSubscriptionAsync(tenantId, sku, now, ct) ?? throw AppException.Conflict("subscription_not_active");
        var before = new { sku, row.Seats };
        if (change.ToSku is { } to)
        {
            await EnsureSwitchableAsync(tenantId, sku, to, now, ct);
            await SwitchSkuAsync(row, to, change.Seats ?? row.Seats, change.Id, ct);
        }
        else
        {
            row.Seats = change.Seats!.Value;
            await db.SaveChangesAsync(ct);
            await SubscriptionChangedAsync(row, true, ct);
        }

        // The rule of an immediate change: nobody loses a product silently, the administrators free seats first.
        if (await licensing.SeatsUsedAsync(tenantId, row.ProductSku, ct) > row.Seats)
        {
            throw AppException.Conflict("license_seats_in_use");
        }

        change.Status = SubscriptionChangeStatus.Applied;
        change.SettledAt = now;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(Audit(Actor.System, tenantId, "license.subscription_change_applied", "subscription", row.Id, before,
            new { changeId = change.Id, sku = row.ProductSku, row.Seats }), ct);
    }

    /// <summary>
    /// The subscription becomes one of another SKU: everything that names the old SKU for this tenant follows — assignments, waiting requests,
    /// later changes, the auto-claim policy and lifecycle workflows — so nobody holds or hands out a licence nobody pays for.
    /// </summary>
    private async Task SwitchSkuAsync(Subscription row, string to, int seats, Guid changeId, CancellationToken ct)
    {
        var (tenantId, from, now) = (row.TenantId, row.ProductSku, clock.GetUtcNow());
        var people = (await licensing.HoldersAsync(tenantId, from, ct)).Union(await licensing.HoldersAsync(tenantId, to, ct)).ToList();
        var before = await licensing.EffectiveAsync(people, ct);
        await SubscriptionChangedAsync(row, false, ct);

        // An ended subscription of the target makes room; its assignments, kept for a renewal, count again.
        await db.Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == tenantId && s.ProductSku == to && s.DeletedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.DeletedAt, now), ct);
        row.ProductSku = to;
        row.Seats = seats;
        row.Limits = null; // overrides were named for the old SKU
        await db.SaveChangesAsync(ct);

        var old = db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.TenantId == tenantId && a.ProductSku == from && a.DeletedAt == null);
        await old.Where(a => db.LicenseAssignments.IgnoreQueryFilters().Any(x => x.TenantId == tenantId && x.ProductSku == to && x.DeletedAt == null &&
                x.UserId == a.UserId && x.GroupId == a.GroupId))
            .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
        await old.ExecuteUpdateAsync(a => a.SetProperty(x => x.ProductSku, to), ct);

        var requests = db.LicenseRequests.IgnoreQueryFilters().Where(r => r.TenantId == tenantId && r.ProductSku == from &&
            r.Status == LicenseRequestStatus.Pending && r.DeletedAt == null);
        await requests.Where(r => db.LicenseRequests.IgnoreQueryFilters().Any(x => x.UserId == r.UserId && x.ProductSku == to &&
                x.Status == LicenseRequestStatus.Pending && x.DeletedAt == null))
            .ExecuteUpdateAsync(r => r.SetProperty(x => x.DeletedAt, now), ct);
        await requests.ExecuteUpdateAsync(r => r.SetProperty(x => x.ProductSku, to), ct);

        // What was scheduled for the target's ended subscription ended with it; what was scheduled (or failed) for this one goes along.
        await db.SubscriptionChanges.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.ProductSku == to && c.Status == SubscriptionChangeStatus.Pending &&
                c.DeletedAt == null)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.Status, SubscriptionChangeStatus.Cancelled).SetProperty(x => x.SettledAt, now), ct);
        await db.SubscriptionChanges.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.ProductSku == from && c.Id != changeId && c.DeletedAt == null &&
                (c.Status == SubscriptionChangeStatus.Pending || c.Status == SubscriptionChangeStatus.Failed))
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.ProductSku, to), ct);

        foreach (var policy in await db.LicenseAutoClaimPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null).ToListAsync(ct))
        {
            policy.Skus = [.. policy.Skus.Select(s => s == from ? to : s).Distinct(StringComparer.Ordinal)];
        }

        foreach (var workflow in await db.LifecycleWorkflows.IgnoreQueryFilters().Where(w => w.TenantId == tenantId && w.DeletedAt == null).ToListAsync(ct))
        {
            var tasks = LifecycleTasks.Read(workflow.Tasks);
            if (tasks.Any(t => t.Skus?.Contains(from) == true))
            {
                workflow.Tasks = JsonSerializer.Serialize(tasks.Select(t => t.Skus is null ? t
                    : t with { Skus = [.. t.Skus.Select(x => x == from ? to : x).Distinct(StringComparer.Ordinal)] }), LifecycleTasks.Json);
            }
        }

        await db.SaveChangesAsync(ct);
        await SubscriptionChangedAsync(row, true, ct);
        await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(people, ct), ct);
    }

    private async Task<SubscriptionChange?> FailSubscriptionChangeAsync(Guid tenantId, Guid id, string code, DateTimeOffset now, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            if (await PendingChangeAsync(id, ct) is not { } change)
            {
                return null;
            }

            change.Status = SubscriptionChangeStatus.Failed;
            change.FailureCode = code;
            change.SettledAt = now;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(new Infrastructure.Audit.AuditEntry("license.subscription_change_failed", AuditResult.Failure, tenantId, null, null, null,
                null, "subscription_change", id.ToString("D"), null, new { sku = change.ProductSku, change.Seats, change.ToSku, code }), ct);
            return change;
        }, ct);

    private async Task<Subscription?> LiveSubscriptionAsync(Guid tenantId, string sku, DateTimeOffset now, CancellationToken ct) =>
        await db.Subscriptions.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.TenantId == tenantId && s.ProductSku == sku && s.DeletedAt == null, ct) is { } row &&
        Licensing.Live(row, now) ? row : null;

    /// <summary>Another SKU of the same product that the organisation does not have already.</summary>
    private async Task EnsureSwitchableAsync(Guid tenantId, string sku, string to, DateTimeOffset now, CancellationToken ct)
    {
        var owners = await licensing.SkuOwnersAsync(ct);
        if (to == sku || !owners.TryGetValue(to, out var product) || !owners.TryGetValue(sku, out var current) || product != current)
        {
            throw new ValidationFailedException([new FieldError("toSku", "subscription_change_sku_invalid")]);
        }

        if (await LiveSubscriptionAsync(tenantId, to, now, ct) is not null)
        {
            throw AppException.Conflict("subscription_exists");
        }
    }
}
