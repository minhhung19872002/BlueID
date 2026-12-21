using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>One role of an organisation's own API (contract 1.42, docs/00 D112).</summary>
public sealed record ApiRoleDefinition(string Value, string DisplayName, string? Description);

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.42 (docs/00 D112, docs/13 row 9f): replaces the roles the tenant's own application defines for its API (<c>api://{clientId}</c>).
    /// At most 50; value 1–64 characters, a letter first, then letters, digits, <c>.</c>, <c>_</c>, <c>-</c> (422 <c>api_role_invalid</c>), unique
    /// (422 <c>api_role_duplicate</c>). A role left out loses its assignments. Product applications and other tenants' applications: 404.
    /// </summary>
    Task<ClientApplication> SetApiRolesAsync(Guid tenantId, Guid applicationId, IReadOnlyList<ApiRoleDefinition> roles, Actor actor, CancellationToken ct);

    /// <summary>
    /// Gives one of those roles to a member of the tenant or a group of it (exactly one: 422 <c>member_invalid</c>; unknown role: 422
    /// <c>api_role_unknown</c>; given already: 409 <c>api_role_assignment_exists</c>).
    /// </summary>
    Task<ApiRoleAssignment> AssignApiRoleAsync(Guid tenantId, Guid applicationId, string role, Guid? userId, Guid? groupId, Actor actor, CancellationToken ct);

    /// <summary>Takes a role back (404 <c>api_role_assignment_not_found</c>).</summary>
    Task RemoveApiRoleAssignmentAsync(Guid tenantId, Guid applicationId, Guid assignmentId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxApiRoles = 50;

    private static readonly Regex ApiRoleValue = new("^[A-Za-z][A-Za-z0-9._-]{0,63}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public async Task<ClientApplication> SetApiRolesAsync(Guid tenantId, Guid applicationId, IReadOnlyList<ApiRoleDefinition> roles, Actor actor,
        CancellationToken ct)
    {
        if (roles.Count > MaxApiRoles)
        {
            throw new ValidationFailedException([new FieldError("roles", "api_roles_too_many")]);
        }

        var clean = new List<ApiRoleDefinition>();
        foreach (var r in roles)
        {
            var value = r.Value?.Trim() ?? "";
            var name = r.DisplayName?.Trim() ?? "";
            var description = string.IsNullOrWhiteSpace(r.Description) ? null : r.Description.Trim();
            if (!ApiRoleValue.IsMatch(value) || name.Length is 0 or > 100 || description?.Length > 500)
            {
                throw new ValidationFailedException([new FieldError("roles", "api_role_invalid")]);
            }

            if (clean.Any(c => string.Equals(c.Value, value, StringComparison.OrdinalIgnoreCase)))
            {
                throw new ValidationFailedException([new FieldError("roles", "api_role_duplicate")]);
            }

            clean.Add(new ApiRoleDefinition(value, name, description));
        }

        var app = await OwnTenantAppAsync(tenantId, applicationId, ct);
        return await InTransactionAsync(async () =>
        {
            var before = app.ApiRoles;
            app.ApiRoles = JsonSerializer.Serialize(clean.Select(c => new { value = c.Value, displayName = c.DisplayName, description = c.Description }));
            var kept = clean.Select(c => c.Value).ToList();
            var dropped = await db.ApiRoleAssignments.IgnoreQueryFilters()
                .Where(a => a.ApplicationId == applicationId && a.DeletedAt == null && !kept.Contains(a.Role))
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.api_roles_changed", "application", applicationId, new { roles = JsonDocument.Parse(before).RootElement },
                new { roles = clean.Select(c => c.Value), assignmentsRemoved = dropped }), ct);
            return app;
        }, ct);
    }

    public async Task<ApiRoleAssignment> AssignApiRoleAsync(Guid tenantId, Guid applicationId, string role, Guid? userId, Guid? groupId, Actor actor,
        CancellationToken ct)
    {
        if ((userId is null) == (groupId is null))
        {
            throw new ValidationFailedException([new FieldError("member", "member_invalid")]);
        }

        var app = await OwnTenantAppAsync(tenantId, applicationId, ct);
        var defined = OAuth.TabApis.RolesOf(app).FirstOrDefault(r => string.Equals(r.Value, role, StringComparison.Ordinal))
                      ?? throw new ValidationFailedException([new FieldError("role", "api_role_unknown")]);
        if (userId is { } u)
        {
            await FindUserAsync(tenantId, u, ct);
        }
        else
        {
            await FindGroupAsync(tenantId, groupId!.Value, ct);
        }

        return await InTransactionAsync(async () =>
        {
            var row = new ApiRoleAssignment { TenantId = tenantId, ApplicationId = applicationId, Role = defined.Value, UserId = userId, GroupId = groupId };
            db.ApiRoleAssignments.Add(row);
            await SaveUniqueAsync(ct, ("ux_api_role_assignments_user", "api_role_assignment_exists"), ("ux_api_role_assignments_group", "api_role_assignment_exists"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.api_role_assigned", "application", applicationId, null,
                new { role = defined.Value, userId, groupId, app.ClientId }), ct);
            return row;
        }, ct);
    }

    public async Task RemoveApiRoleAssignmentAsync(Guid tenantId, Guid applicationId, Guid assignmentId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = await db.ApiRoleAssignments.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId &&
                          a.ApplicationId == applicationId && a.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("api_role_assignment_not_found");
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.api_role_unassigned", "application", applicationId,
                new { row.Role, row.UserId, row.GroupId }, null), ct);
            return true;
        }, ct);

    private async Task<ClientApplication> OwnTenantAppAsync(Guid tenantId, Guid applicationId, CancellationToken ct) =>
        await db.ClientApplications.IgnoreQueryFilters()
            .FirstOrDefaultAsync(a => a.Id == applicationId && a.TenantId == tenantId && a.DeletedAt == null && !a.FirstParty && !a.ConformanceTestClient, ct)
        ?? throw AppException.NotFound("application_not_found");
}
