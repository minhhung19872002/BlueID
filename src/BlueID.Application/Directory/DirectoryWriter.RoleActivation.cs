using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D102: makes a person eligible for an admin role (same rules as a permanent assignment).</summary>
    Task<AdminRoleEligibility> AddRoleEligibilityAsync(Guid tenantId, Guid userId, string roleCode, AdminScope scope, Guid? orgUnitId, DateTimeOffset? expiresAt,
        Actor actor, CancellationToken ct);

    /// <summary>docs/00 D102: removes an eligibility and ends its live activation.</summary>
    Task RemoveRoleEligibilityAsync(Guid tenantId, Guid eligibilityId, Actor actor, CancellationToken ct);

    /// <summary>
    /// docs/00 D102: the person activates their eligible role for <paramref name="hours"/>. <paramref name="sessionAmr"/> = the amr of the session asking
    /// (the tenant may require MFA in it).
    /// </summary>
    Task<AdminRoleAssignment> ActivateRoleAsync(Guid tenantId, Guid userId, Guid eligibilityId, int hours, string? justification, IReadOnlyList<string> sessionAmr,
        Actor actor, CancellationToken ct);

    /// <summary>docs/00 D102: the person ends one of their activations early.</summary>
    Task DeactivateRoleAsync(Guid tenantId, Guid userId, Guid assignmentId, Actor actor, CancellationToken ct);

    Task SetRoleActivationSettingsAsync(Guid tenantId, int maxHours, bool requireMfa, bool requireJustification, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D102: ends activations and eligibilities whose time is over (background monitor; tests call it).</summary>
    Task<int> ExpireRoleActivationsAsync(CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<AdminRoleEligibility> AddRoleEligibilityAsync(Guid tenantId, Guid userId, string roleCode, AdminScope scope, Guid? orgUnitId,
        DateTimeOffset? expiresAt, Actor actor, CancellationToken ct)
    {
        await ValidateRoleGrantAsync(tenantId, userId, roleCode, scope, orgUnitId, ct);
        if (expiresAt is { } end && end <= clock.GetUtcNow())
        {
            throw new ValidationFailedException([new FieldError("expiresAt", "eligibility_expiry_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            var row = new AdminRoleEligibility
            {
                TenantId = tenantId, UserId = userId, RoleCode = roleCode, Scope = scope, ScopeId = scope == AdminScope.OrgUnit ? orgUnitId : null, ExpiresAt = expiresAt,
            };
            db.AdminRoleEligibilities.Add(row);
            await SaveUniqueAsync(ct, ("ux_admin_role_eligibilities", "role_eligibility_exists"));
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.eligibility_added", "user", userId, null,
                new { role = roleCode, scope = scope.ToString(), orgUnitId, expiresAt }), ct);
            return row;
        }, ct);
    }

    public async Task RemoveRoleEligibilityAsync(Guid tenantId, Guid eligibilityId, Actor actor, CancellationToken ct)
    {
        var row = await db.AdminRoleEligibilities.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(e => e.Id == eligibilityId && e.TenantId == tenantId && e.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("role_eligibility_not_found");
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            row.DeletedAt = now;
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.EligibilityId == eligibilityId && a.DeletedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.DeletedAt, now), ct);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.eligibility_removed", "user", row.UserId, new { role = row.RoleCode, scope = row.Scope.ToString(),
                row.ScopeId }, null), ct);
            return true;
        }, ct);
    }

    public async Task<AdminRoleAssignment> ActivateRoleAsync(Guid tenantId, Guid userId, Guid eligibilityId, int hours, string? justification,
        IReadOnlyList<string> sessionAmr, Actor actor, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var eligibility = await db.AdminRoleEligibilities.IgnoreQueryFilters().FirstOrDefaultAsync(e => e.Id == eligibilityId && e.TenantId == tenantId &&
                              e.UserId == userId && e.DeletedAt == null && (e.ExpiresAt == null || e.ExpiresAt > now), ct)
                          ?? throw AppException.NotFound("role_eligibility_not_found");
        EnsureCanSignIn(await FindUserAsync(tenantId, userId, ct));
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
        var reason = Infrastructure.Text.Identifiers.CleanText(justification ?? "");
        var errors = new List<FieldError>();
        if (hours < 1 || hours > tenant.RoleActivationMaxHours)
        {
            errors.Add(new FieldError("hours", "role_activation_hours_invalid"));
        }

        if (reason.Length > 500 || (tenant.RoleActivationRequireJustification && reason.Length == 0))
        {
            errors.Add(new FieldError("justification", "role_activation_justification_required"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        // Like Entra: a role is worth an attacker's effort, so the person proves a second factor in the session that asks.
        if (tenant.RoleActivationRequireMfa && !OAuth.TokenClaims.Satisfies(sessionAmr, OAuth.TokenClaims.AcrMultiFactor))
        {
            throw AppException.Forbidden("role_activation_mfa_required");
        }

        var expires = now.AddHours(hours);
        if (eligibility.ExpiresAt is { } end && end < expires)
        {
            expires = end;
        }

        return await InTransactionAsync(async () =>
        {
            // An activation that ran out but was not swept yet must not block the new one (same unique key).
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.TenantId == tenantId && a.UserId == userId && a.RoleCode == eligibility.RoleCode &&
                                                                          a.ExpiresAt != null && a.ExpiresAt <= now && a.DeletedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.DeletedAt, now), ct);
            var row = new AdminRoleAssignment
            {
                TenantId = tenantId, UserId = userId, RoleCode = eligibility.RoleCode, Scope = eligibility.Scope, ScopeId = eligibility.ScopeId, ExpiresAt = expires,
                EligibilityId = eligibility.Id, Justification = reason.Length == 0 ? null : reason,
            };
            db.AdminRoleAssignments.Add(row);
            await SaveUniqueAsync(ct, ("ux_admin_role_assignments", "role_already_active"));
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.activated", "user", userId, null,
                new { role = row.RoleCode, scope = row.Scope.ToString(), row.ScopeId, expiresAt = expires, justification = row.Justification }), ct);
            return row;
        }, ct);
    }

    public async Task DeactivateRoleAsync(Guid tenantId, Guid userId, Guid assignmentId, Actor actor, CancellationToken ct)
    {
        var row = await db.AdminRoleAssignments.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId && a.UserId == userId &&
                      a.EligibilityId != null && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("role_activation_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.deactivated", "user", userId, new { role = row.RoleCode, row.ExpiresAt }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetRoleActivationSettingsAsync(Guid tenantId, int maxHours, bool requireMfa, bool requireJustification, Actor actor, CancellationToken ct)
    {
        if (maxHours is < 1 or > 24)
        {
            throw new ValidationFailedException([new FieldError("maxHours", "role_activation_settings_invalid")]);
        }

        await InTransactionAsync(async () =>
        {
            var tenant = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Id == tenantId, ct);
            var before = new { tenant.RoleActivationMaxHours, tenant.RoleActivationRequireMfa, tenant.RoleActivationRequireJustification };
            tenant.RoleActivationMaxHours = maxHours;
            tenant.RoleActivationRequireMfa = requireMfa;
            tenant.RoleActivationRequireJustification = requireJustification;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.role_activation_changed", "tenant", tenantId, before,
                new { tenant.RoleActivationMaxHours, tenant.RoleActivationRequireMfa, tenant.RoleActivationRequireJustification }), ct);
            return true;
        }, ct);
    }

    public async Task<int> ExpireRoleActivationsAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var ended = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.ExpiresAt != null && a.ExpiresAt <= now && a.DeletedAt == null)
            .Select(a => new { a.Id, a.TenantId, a.UserId, a.RoleCode }).Take(1000).ToListAsync(ct);
        var gone = await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => e.ExpiresAt != null && e.ExpiresAt <= now && e.DeletedAt == null)
            .Select(e => new { e.Id, e.TenantId, e.UserId, e.RoleCode }).Take(1000).ToListAsync(ct);
        if (ended.Count == 0 && gone.Count == 0)
        {
            return 0;
        }

        await InTransactionAsync(async () =>
        {
            var endedIds = ended.Select(x => x.Id).ToList();
            var goneIds = gone.Select(x => x.Id).ToList();
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => endedIds.Contains(a.Id) && a.DeletedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.DeletedAt, now), ct);
            await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => goneIds.Contains(e.Id) && e.DeletedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(e => e.DeletedAt, now), ct);
            foreach (var x in ended)
            {
                await audit.WriteAsync(Audit(Actor.System, x.TenantId, "admin_role.activation_ended", "user", x.UserId ?? Guid.Empty, null, new { role = x.RoleCode }), ct);
            }

            foreach (var x in gone)
            {
                await audit.WriteAsync(Audit(Actor.System, x.TenantId, "admin_role.eligibility_ended", "user", x.UserId, null, new { role = x.RoleCode }), ct);
            }

            return true;
        }, ct);
        return ended.Count + gone.Count;
    }

    /// <summary>What a permanent assignment and an eligibility both check: known role of this tenant, scope allowed for it, person can sign in.</summary>
    private async Task ValidateRoleGrantAsync(Guid tenantId, Guid userId, string roleCode, AdminScope scope, Guid? orgUnitId, CancellationToken ct)
    {
        EnsureCanSignIn(await FindUserAsync(tenantId, userId, ct));
        // docs/00 D100: a custom role of this tenant counts like a built-in one.
        var custom = Security.AdminRoles.IsCustom(roleCode)
            ? await db.AdminRoles.AsNoTracking().Where(r => r.Code == roleCode && r.TenantId == tenantId).Select(r => r.Permissions).FirstOrDefaultAsync(ct)
            : null;
        if ((!Security.AdminRoles.BuiltIn.ContainsKey(roleCode) && custom is null) || roleCode == Security.AdminRoles.PlatformAdmin)
        {
            throw new ValidationFailedException([new FieldError("role", "admin_role_unknown")]);
        }

        if (scope == AdminScope.OrgUnit && custom is not null &&
            (JsonSerializer.Deserialize<string[]>(custom) ?? []).Any(p => !Security.Permissions.OrgUnitScoped.Contains(p)))
        {
            throw new ValidationFailedException([new FieldError("scope", "admin_role_tenant_only")]);
        }

        if (scope == AdminScope.OrgUnit)
        {
            // A product admin role has no BlueID permission to narrow to a unit (contract 1.27): tenant-wide only.
            if (Security.AdminRoles.ProductAdmins.ContainsKey(roleCode))
            {
                throw new ValidationFailedException([new FieldError("scope", "admin_role_tenant_only")]);
            }

            await FindOrgUnitAsync(tenantId, orgUnitId ?? throw new ValidationFailedException([new FieldError("orgUnitId", "org_unit_not_found")]), ct);
        }
    }
}
