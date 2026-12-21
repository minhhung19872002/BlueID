using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.42 (docs/00 D113, docs/13 row 15f): the tenant's self-service sign-up policy. Domains must be verified and not sent to an
    /// identity provider; groups must be static groups the organisation manages in BlueID (privileged groups are refused by the caller).
    /// </summary>
    Task<SelfServiceSignUpPolicy> SetSelfServiceSignUpPolicyAsync(Guid tenantId, bool enabled, IReadOnlyList<string> domains, IReadOnlyList<Guid> groupIds,
        Actor actor, CancellationToken ct);

    /// <summary>
    /// D113: creates the member account a proven sign-up asked for, spends the request and adds the person to the given groups, all in one
    /// transaction (a refused password or a taken address leaves the link usable). Raises user.created like any new person.
    /// </summary>
    Task<User> SignUpUserAsync(Guid tenantId, Guid requestId, NewUser input, IReadOnlyList<Guid> groupIds, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxSignUpDomains = 50;
    public const int MaxSignUpGroups = 10;

    public async Task<SelfServiceSignUpPolicy> SetSelfServiceSignUpPolicyAsync(Guid tenantId, bool enabled, IReadOnlyList<string> domains, IReadOnlyList<Guid> groupIds,
        Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        var names = new List<string>();
        var known = await db.Domains.IgnoreQueryFilters()
            .Where(d => d.TenantId == tenantId && d.DeletedAt == null && d.VerifiedAt != null && d.FederationId == null)
            .Select(d => d.Domain).ToListAsync(ct);
        for (var i = 0; i < domains.Count; i++)
        {
            if (!Identifiers.TryNormalizeDomain(domains[i] ?? "", out var name) || !known.Contains(name))
            {
                errors.Add(new FieldError($"domains[{i}]", "signup_domain_invalid"));
            }
            else if (!names.Contains(name))
            {
                names.Add(name);
            }
        }

        if (domains.Count > MaxSignUpDomains || (enabled && domains.Count == 0))
        {
            errors.Add(new FieldError("domains", "signup_domain_invalid"));
        }

        // The platform's own people (operators) are never self-made.
        if (enabled && await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == tenantId && t.Type == TenantType.Platform, ct))
        {
            errors.Add(new FieldError("enabled", "policy_value_invalid"));
        }

        var ids = groupIds.Distinct().ToList();
        var eligible = await db.Groups.IgnoreQueryFilters()
            .Where(g => g.TenantId == tenantId && ids.Contains(g.Id) && g.DeletedAt == null && g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local)
            .Select(g => g.Id).ToListAsync(ct);
        for (var i = 0; i < groupIds.Count; i++)
        {
            if (!eligible.Contains(groupIds[i]))
            {
                errors.Add(new FieldError($"groupIds[{i}]", "signup_group_invalid"));
            }
        }

        if (ids.Count > MaxSignUpGroups)
        {
            errors.Add(new FieldError("groupIds", "signup_group_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.SelfServiceSignUpPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.Enabled, row.Domains, row.GroupIds };
            if (row is null)
            {
                row = new SelfServiceSignUpPolicy { TenantId = tenantId };
                db.SelfServiceSignUpPolicies.Add(row);
            }

            row.Enabled = enabled;
            row.Domains = names;
            row.GroupIds = ids;
            await SaveUniqueAsync(ct, ("ux_self_service_signup_policies_tenant", "conflict"));
            // Links already mailed die with the policy: turning it off must not leave week-old invitations to join.
            if (!enabled)
            {
                var now = clock.GetUtcNow();
                await db.SignUpRequests.IgnoreQueryFilters().Where(r => r.TenantId == tenantId && r.UsedAt == null && r.ExpiresAt > now)
                    .ExecuteUpdateAsync(r => r.SetProperty(x => x.ExpiresAt, now), ct);
            }

            await audit.WriteAsync(Audit(actor, tenantId, "policy.self_service_signup_changed", "self_service_signup_policy", row.Id, before,
                new { row.Enabled, row.Domains, row.GroupIds }), ct);
            return row;
        }, ct);
    }

    public async Task<User> SignUpUserAsync(Guid tenantId, Guid requestId, NewUser input, IReadOnlyList<Guid> groupIds, Actor actor, CancellationToken ct)
    {
        if (input.AccountType != AccountType.Member || input.Source != UserSource.Local)
        {
            throw new InvalidOperationException("Self-service sign-up creates local members only.");
        }

        return await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            var user = await CreateUserAsync(tenantId, input, actor, ct);
            var spent = await db.SignUpRequests.IgnoreQueryFilters()
                .Where(r => r.Id == requestId && r.TenantId == tenantId && r.UsedAt == null && r.ExpiresAt > now && r.DeletedAt == null)
                .ExecuteUpdateAsync(r => r.SetProperty(x => x.UsedAt, now).SetProperty(x => x.UserId, user.Id), ct);
            if (spent == 0)
            {
                throw AppException.Unprocessable("signup_link_invalid");
            }

            foreach (var groupId in groupIds)
            {
                await AddMemberAsync(tenantId, groupId, user.Id, null, actor, ct);
            }

            await audit.WriteAsync(Audit(actor, tenantId, "user.signed_up", "user", user.Id, null,
                new { user.UserPrincipalName, groups = groupIds }), ct);
            return user;
        }, ct);
    }
}
