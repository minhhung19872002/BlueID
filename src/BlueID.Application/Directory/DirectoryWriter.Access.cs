using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Creates (id null) or replaces a conditional access policy; the caller has validated it (Features/Access).</summary>
    Task<AccessPolicy> SaveAccessPolicyAsync(Guid tenantId, Guid? id, string name, PolicyState state, string conditions, string grant, string session, Actor actor,
        CancellationToken ct);

    Task DeleteAccessPolicyAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    Task<NamedLocation> SaveNamedLocationAsync(Guid tenantId, Guid? id, string name, IReadOnlyList<string> ipRanges, bool trusted, Actor actor, CancellationToken ct);

    Task DeleteNamedLocationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>Replaces the tenant's emergency accounts (1–5 active global administrators who are members).</summary>
    Task SetEmergencyAccountsAsync(Guid tenantId, IReadOnlyList<Guid> userIds, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<AccessPolicy> SaveAccessPolicyAsync(Guid tenantId, Guid? id, string name, PolicyState state, string conditions, string grant, string session,
        Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            AccessPolicy? row = null;
            if (id is { } existing)
            {
                row = await db.AccessPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == existing && p.TenantId == tenantId && p.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("access_policy_not_found");
            }

            var before = row is null ? null : new { row.Name, State = EnumConversions.ToUpperName(row.State), row.Conditions, row.Grant, row.Session };
            if (row is null)
            {
                row = new AccessPolicy { TenantId = tenantId };
                db.AccessPolicies.Add(row);
            }

            row.Name = name;
            row.State = state;
            row.Conditions = conditions;
            row.Grant = grant;
            row.Session = session;
            await SaveUniqueAsync(ct, ("ux_access_policies_name", "access_policy_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "policy.access_created" : "policy.access_changed", "access_policy", row.Id, before,
                new { name, State = EnumConversions.ToUpperName(state), conditions, grant, session }), ct);
            return row;
        }, ct);

    public async Task DeleteAccessPolicyAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.AccessPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId && p.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("access_policy_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.access_deleted", "access_policy", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task<NamedLocation> SaveNamedLocationAsync(Guid tenantId, Guid? id, string name, IReadOnlyList<string> ipRanges, bool trusted, Actor actor,
        CancellationToken ct)
    {
        var clean = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        var errors = new List<FieldError>();
        if (clean.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "location_name_invalid"));
        }

        var ranges = new List<string>();
        foreach (var r in ipRanges ?? [])
        {
            if (System.Net.IPNetwork.TryParse(r.Trim(), out var n))
            {
                ranges.Add(n.ToString());
            }
            else
            {
                errors.Add(new FieldError("ipRanges", "ip_range_invalid", new Dictionary<string, object?> { ["value"] = r }));
            }
        }

        if (ranges.Count is 0 or > 500)
        {
            errors.Add(new FieldError("ipRanges", "ip_ranges_required"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            NamedLocation? row = null;
            if (id is { } existing)
            {
                row = await db.NamedLocations.IgnoreQueryFilters().FirstOrDefaultAsync(l => l.Id == existing && l.TenantId == tenantId && l.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("location_not_found");
            }

            var before = row is null ? null : new { row.Name, row.IpRanges, row.Trusted };
            if (row is null)
            {
                row = new NamedLocation { TenantId = tenantId };
                db.NamedLocations.Add(row);
            }

            row.Name = clean;
            row.IpRanges = JsonSerializer.Serialize(ranges.Distinct(StringComparer.Ordinal));
            row.Trusted = trusted;
            await SaveUniqueAsync(ct, ("ux_named_locations_name", "location_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.location_saved", "named_location", row.Id, before, new { row.Name, row.IpRanges, row.Trusted }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteNamedLocationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.NamedLocations.IgnoreQueryFilters().FirstOrDefaultAsync(l => l.Id == id && l.TenantId == tenantId && l.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("location_not_found");
        // A location a policy names cannot disappear under it (the policy would silently change meaning).
        var key = id.ToString("D");
        var conditions = await db.AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null).Select(p => p.Conditions).ToListAsync(ct);
        if (conditions.Any(c => c.Contains(key, StringComparison.OrdinalIgnoreCase)))
        {
            throw AppException.Conflict("location_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.location_deleted", "named_location", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetEmergencyAccountsAsync(Guid tenantId, IReadOnlyList<Guid> userIds, Actor actor, CancellationToken ct)
    {
        var ids = (userIds ?? []).Distinct().ToList();
        if (ids.Count is < 1 or > 5)
        {
            throw new ValidationFailedException([new FieldError("userIds", "emergency_accounts_count")]);
        }

        var admins = await (from u in db.Users.IgnoreQueryFilters()
                            join a in db.AdminRoleAssignments.IgnoreQueryFilters() on u.Id equals a.UserId
                            where u.TenantId == tenantId && ids.Contains(u.Id) && u.DeletedAt == null && u.Status == UserStatus.Active &&
                                  u.AccountType == AccountType.Member && a.RoleCode == Security.AdminRoles.GlobalAdmin && a.DeletedAt == null
                            select u.Id).Distinct().CountAsync(ct);
        if (admins != ids.Count)
        {
            throw new ValidationFailedException([new FieldError("userIds", "emergency_account_not_admin")]);
        }

        await InTransactionAsync(async () =>
        {
            var before = await db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == tenantId && e.DeletedAt == null).Select(e => e.UserId).ToListAsync(ct);
            await db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == tenantId && e.DeletedAt == null && !ids.Contains(e.UserId))
                .ExecuteUpdateAsync(e => e.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            foreach (var id in ids.Where(i => !before.Contains(i)))
            {
                db.EmergencyAccounts.Add(new EmergencyAccount { TenantId = tenantId, UserId = id });
            }

            await SaveUniqueAsync(ct, ("ux_emergency_accounts_user", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.emergency_accounts_set", "tenant", tenantId, before, ids), ct);
            return true;
        }, ct);
    }
}
