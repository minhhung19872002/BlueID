using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D102 (docs/13 row 18d): who may activate which admin role, and how.</summary>
public sealed record RoleEligibilityDto(Guid Id, string Role, Guid UserId, string? UserPrincipalName, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? ExpiresAt);

public sealed record ListRoleEligibilities : IRequest<IReadOnlyList<RoleEligibilityDto>>;

public sealed record AddRoleEligibility(Guid UserId, string Role, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? ExpiresAt) : IRequest<RoleEligibilityDto>;

public sealed record RemoveRoleEligibility(Guid Id) : IRequest<Unit>;

public sealed record RoleActivationSettingsDto(int MaxHours, bool RequireMfa, bool RequireJustification);

public sealed record GetRoleActivationSettings : IRequest<RoleActivationSettingsDto>;

public sealed record SetRoleActivationSettings(int MaxHours, bool RequireMfa, bool RequireJustification) : IRequest<RoleActivationSettingsDto>;

/// <summary>The signed-in person's eligible roles, each with its live activation if any.</summary>
public sealed record MyRoleDto(Guid EligibilityId, string Role, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? EligibleUntil, Guid? ActivationId,
    DateTimeOffset? ActiveUntil);

public sealed record MyRolesDto(IReadOnlyList<MyRoleDto> Eligible, IReadOnlyList<string> Permanent, RoleActivationSettingsDto Settings);

public sealed record GetMyRoles : IRequest<MyRolesDto>;

public sealed record ActivateMyRole(Guid EligibilityId, int Hours, string? Justification) : IRequest<MyRoleDto>;

public sealed record DeactivateMyRole(Guid ActivationId) : IRequest<Unit>;

public sealed class RoleActivationHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, TimeProvider clock)
    : IRequestHandler<ListRoleEligibilities, IReadOnlyList<RoleEligibilityDto>>, IRequestHandler<AddRoleEligibility, RoleEligibilityDto>,
      IRequestHandler<RemoveRoleEligibility, Unit>, IRequestHandler<GetRoleActivationSettings, RoleActivationSettingsDto>,
      IRequestHandler<SetRoleActivationSettings, RoleActivationSettingsDto>, IRequestHandler<GetMyRoles, MyRolesDto>, IRequestHandler<ActivateMyRole, MyRoleDto>,
      IRequestHandler<DeactivateMyRole, Unit>
{
    public async Task<IReadOnlyList<RoleEligibilityDto>> Handle(ListRoleEligibilities r, CancellationToken ct) =>
        await (from e in db.AdminRoleEligibilities.AsNoTracking()
               join u in db.Users.AsNoTracking() on e.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               where e.TenantId == me.TenantId
               orderby e.RoleCode, e.Id
               select new RoleEligibilityDto(e.Id, e.RoleCode, e.UserId, u != null ? u.UserPrincipalName : null, e.Scope, e.ScopeId, e.ExpiresAt)).ToListAsync(ct);

    public async Task<RoleEligibilityDto> Handle(AddRoleEligibility r, CancellationToken ct)
    {
        var e = await writer.AddRoleEligibilityAsync(me.TenantId, r.UserId, r.Role, r.Scope, r.OrgUnitId, r.ExpiresAt, me.Actor, ct);
        var upn = await db.Users.AsNoTracking().Where(u => u.Id == e.UserId).Select(u => u.UserPrincipalName).FirstOrDefaultAsync(ct);
        return new RoleEligibilityDto(e.Id, e.RoleCode, e.UserId, upn, e.Scope, e.ScopeId, e.ExpiresAt);
    }

    public async Task<Unit> Handle(RemoveRoleEligibility r, CancellationToken ct)
    {
        await writer.RemoveRoleEligibilityAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<RoleActivationSettingsDto> Handle(GetRoleActivationSettings r, CancellationToken ct) => await SettingsAsync(ct);

    public async Task<RoleActivationSettingsDto> Handle(SetRoleActivationSettings r, CancellationToken ct)
    {
        await writer.SetRoleActivationSettingsAsync(me.TenantId, r.MaxHours, r.RequireMfa, r.RequireJustification, me.Actor, ct);
        return await SettingsAsync(ct);
    }

    public async Task<MyRolesDto> Handle(GetMyRoles r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var eligible = await db.AdminRoleEligibilities.AsNoTracking().Where(e => e.TenantId == me.TenantId && e.UserId == me.UserId && (e.ExpiresAt == null || e.ExpiresAt > now))
            .OrderBy(e => e.RoleCode).ToListAsync(ct);
        var held = await db.AdminRoleAssignments.AsNoTracking().Where(a => a.TenantId == me.TenantId && a.UserId == me.UserId && (a.ExpiresAt == null || a.ExpiresAt > now))
            .ToListAsync(ct);
        var mine = eligible.Select(e =>
        {
            var live = held.FirstOrDefault(a => a.EligibilityId == e.Id);
            return new MyRoleDto(e.Id, e.RoleCode, e.Scope, e.ScopeId, e.ExpiresAt, live?.Id, live?.ExpiresAt);
        }).ToList();
        return new MyRolesDto(mine, held.Where(a => a.ExpiresAt == null).Select(a => a.RoleCode).Distinct().Order().ToList(), await SettingsAsync(ct));
    }

    public async Task<MyRoleDto> Handle(ActivateMyRole r, CancellationToken ct)
    {
        var amr = await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.Id == me.SessionId).Select(s => s.Amr).FirstOrDefaultAsync(ct) ?? "[]";
        var row = await writer.ActivateRoleAsync(me.TenantId, me.UserId, r.EligibilityId, r.Hours, r.Justification,
            JsonSerializer.Deserialize<string[]>(amr) ?? [], me.Actor, ct);
        var e = await db.AdminRoleEligibilities.AsNoTracking().FirstAsync(x => x.Id == r.EligibilityId, ct);
        return new MyRoleDto(e.Id, e.RoleCode, e.Scope, e.ScopeId, e.ExpiresAt, row.Id, row.ExpiresAt);
    }

    public async Task<Unit> Handle(DeactivateMyRole r, CancellationToken ct)
    {
        await writer.DeactivateRoleAsync(me.TenantId, me.UserId, r.ActivationId, me.Actor, ct);
        return Unit.Value;
    }

    private async Task<RoleActivationSettingsDto> SettingsAsync(CancellationToken ct) =>
        await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.Id == me.TenantId)
            .Select(t => new RoleActivationSettingsDto(t.RoleActivationMaxHours, t.RoleActivationRequireMfa, t.RoleActivationRequireJustification)).FirstAsync(ct);
}
