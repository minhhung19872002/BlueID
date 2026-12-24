using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D102 (docs/13 row 18d): who may activate which admin role, and how.</summary>
public sealed record RoleEligibilityDto(Guid Id, string Role, Guid UserId, string? UserPrincipalName, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? ExpiresAt,
    bool ApprovalRequired = false);

public sealed record ListRoleEligibilities : IRequest<IReadOnlyList<RoleEligibilityDto>>;

public sealed record AddRoleEligibility(Guid UserId, string Role, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? ExpiresAt, bool ApprovalRequired = false)
    : IRequest<RoleEligibilityDto>;

/// <summary>Contract 1.63 (docs/00 D141).</summary>
public sealed record SetRoleEligibilityApproval(Guid Id, bool ApprovalRequired) : IRequest<RoleEligibilityDto>;

/// <summary>Contract 1.63: someone waits for an administrator to let them activate a role. Mine = the caller's own, which another one decides.</summary>
public sealed record RoleActivationRequestDto(Guid Id, string Role, AdminScope Scope, Guid? OrgUnitId, Guid UserId, string UserPrincipalName, string DisplayName, int Hours,
    string Justification, DateTimeOffset RequestedAt, bool Mine);

public sealed record ListRoleActivationRequests : IRequest<IReadOnlyList<RoleActivationRequestDto>>;

public sealed record DecideRoleActivation(Guid Id, bool Approve, string? Note) : IRequest<Unit>;

public sealed record RemoveRoleEligibility(Guid Id) : IRequest<Unit>;

public sealed record RoleActivationSettingsDto(int MaxHours, bool RequireMfa, bool RequireJustification);

public sealed record GetRoleActivationSettings : IRequest<RoleActivationSettingsDto>;

public sealed record SetRoleActivationSettings(int MaxHours, bool RequireMfa, bool RequireJustification) : IRequest<RoleActivationSettingsDto>;

/// <summary>The signed-in person's eligible roles, each with its live activation if any. Contract 1.63: whether it needs approval, and the request that waits.</summary>
public sealed record MyRoleDto(Guid EligibilityId, string Role, AdminScope Scope, Guid? OrgUnitId, DateTimeOffset? EligibleUntil, Guid? ActivationId,
    DateTimeOffset? ActiveUntil, bool ApprovalRequired = false, Guid? RequestId = null, DateTimeOffset? RequestedAt = null);

public sealed record MyRolesDto(IReadOnlyList<MyRoleDto> Eligible, IReadOnlyList<string> Permanent, RoleActivationSettingsDto Settings);

public sealed record GetMyRoles : IRequest<MyRolesDto>;

public sealed record ActivateMyRole(Guid EligibilityId, int Hours, string? Justification) : IRequest<MyRoleDto>;

public sealed record DeactivateMyRole(Guid ActivationId) : IRequest<Unit>;

public sealed record WithdrawMyRoleActivation(Guid RequestId) : IRequest<Unit>;

public sealed class RoleActivationHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, TimeProvider clock, RoleActivationRequests requests)
    : IRequestHandler<ListRoleEligibilities, IReadOnlyList<RoleEligibilityDto>>, IRequestHandler<AddRoleEligibility, RoleEligibilityDto>,
      IRequestHandler<RemoveRoleEligibility, Unit>, IRequestHandler<GetRoleActivationSettings, RoleActivationSettingsDto>,
      IRequestHandler<SetRoleActivationSettings, RoleActivationSettingsDto>, IRequestHandler<GetMyRoles, MyRolesDto>, IRequestHandler<ActivateMyRole, MyRoleDto>,
      IRequestHandler<DeactivateMyRole, Unit>, IRequestHandler<SetRoleEligibilityApproval, RoleEligibilityDto>,
      IRequestHandler<ListRoleActivationRequests, IReadOnlyList<RoleActivationRequestDto>>, IRequestHandler<DecideRoleActivation, Unit>,
      IRequestHandler<WithdrawMyRoleActivation, Unit>
{
    public async Task<IReadOnlyList<RoleEligibilityDto>> Handle(ListRoleEligibilities r, CancellationToken ct) =>
        await (from e in db.AdminRoleEligibilities.AsNoTracking()
               join u in db.Users.AsNoTracking() on e.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               where e.TenantId == me.TenantId
               orderby e.RoleCode, e.Id
               select new RoleEligibilityDto(e.Id, e.RoleCode, e.UserId, u != null ? u.UserPrincipalName : null, e.Scope, e.ScopeId, e.ExpiresAt, e.ApprovalRequired))
            .ToListAsync(ct);

    public async Task<RoleEligibilityDto> Handle(AddRoleEligibility r, CancellationToken ct)
    {
        var e = await writer.AddRoleEligibilityAsync(me.TenantId, r.UserId, r.Role, r.Scope, r.OrgUnitId, r.ExpiresAt, me.Actor, ct, r.ApprovalRequired);
        return await DtoAsync(e, ct);
    }

    public async Task<RoleEligibilityDto> Handle(SetRoleEligibilityApproval r, CancellationToken ct) =>
        await DtoAsync(await writer.SetRoleEligibilityApprovalAsync(me.TenantId, r.Id, r.ApprovalRequired, me.Actor, ct), ct);

    private async Task<RoleEligibilityDto> DtoAsync(AdminRoleEligibility e, CancellationToken ct)
    {
        var upn = await db.Users.AsNoTracking().Where(u => u.Id == e.UserId).Select(u => u.UserPrincipalName).FirstOrDefaultAsync(ct);
        return new RoleEligibilityDto(e.Id, e.RoleCode, e.UserId, upn, e.Scope, e.ScopeId, e.ExpiresAt, e.ApprovalRequired);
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
        var waiting = await RoleActivationRequests.Waiting(db, now).AsNoTracking().Where(x => x.UserId == me.UserId).ToDictionaryAsync(x => x.EligibilityId, ct);
        var mine = eligible.Select(e =>
        {
            var asked = waiting.GetValueOrDefault(e.Id);
            var live = held.FirstOrDefault(a => a.EligibilityId == e.Id);
            return new MyRoleDto(e.Id, e.RoleCode, e.Scope, e.ScopeId, e.ExpiresAt, live?.Id, live?.ExpiresAt, e.ApprovalRequired, asked?.Id, asked?.RequestedAt);
        }).ToList();
        return new MyRolesDto(mine, held.Where(a => a.ExpiresAt == null).Select(a => a.RoleCode).Distinct().Order().ToList(), await SettingsAsync(ct));
    }

    public async Task<MyRoleDto> Handle(ActivateMyRole r, CancellationToken ct)
    {
        var amr = await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.Id == me.SessionId).Select(s => s.Amr).FirstOrDefaultAsync(ct) ?? "[]";
        var approvers = await db.AdminRoleEligibilities.AsNoTracking().AnyAsync(x => x.Id == r.EligibilityId && x.UserId == me.UserId && x.ApprovalRequired, ct)
            ? await requests.ApproversAsync(me.TenantId, me.UserId, ct)
            : null;
        if (approvers is { Count: 0 })
        {
            // Better told now than a request that waits for nobody.
            throw AppException.Conflict("role_activation_no_approver");
        }

        var (row, asked) = await writer.ActivateRoleAsync(me.TenantId, me.UserId, r.EligibilityId, r.Hours, r.Justification,
            JsonSerializer.Deserialize<string[]>(amr) ?? [], me.Actor, ct);
        var e = await db.AdminRoleEligibilities.AsNoTracking().FirstAsync(x => x.Id == r.EligibilityId, ct);
        if (asked is not null)
        {
            await requests.NotifyApproversAsync(asked, await RoleNameAsync(e.RoleCode, ct), approvers ?? [], ct);
        }

        return new MyRoleDto(e.Id, e.RoleCode, e.Scope, e.ScopeId, e.ExpiresAt, row?.Id, row?.ExpiresAt, e.ApprovalRequired, asked?.Id, asked?.RequestedAt);
    }

    public async Task<IReadOnlyList<RoleActivationRequestDto>> Handle(ListRoleActivationRequests r, CancellationToken ct) =>
        await (from x in RoleActivationRequests.Waiting(db, clock.GetUtcNow())
               join e in db.AdminRoleEligibilities.IgnoreQueryFilters() on x.EligibilityId equals e.Id
               join u in db.Users.IgnoreQueryFilters() on x.UserId equals u.Id
               where x.TenantId == me.TenantId
               orderby x.RequestedAt, x.Id
               select new RoleActivationRequestDto(x.Id, e.RoleCode, e.Scope, e.ScopeId, u.Id, u.UserPrincipalName, u.DisplayName, x.Hours, x.Justification, x.RequestedAt,
                   u.Id == me.UserId)).AsNoTracking().Take(200).ToListAsync(ct);

    public async Task<Unit> Handle(DecideRoleActivation r, CancellationToken ct)
    {
        var (request, active) = await writer.DecideRoleActivationAsync(me.TenantId, r.Id, r.Approve, r.Note, me.Actor, ct);
        var role = await db.AdminRoleEligibilities.IgnoreQueryFilters().AsNoTracking().Where(e => e.Id == request.EligibilityId).Select(e => e.RoleCode).FirstAsync(ct);
        await requests.NotifyDecisionAsync(request, await RoleNameAsync(role, ct), active?.ExpiresAt, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(WithdrawMyRoleActivation r, CancellationToken ct)
    {
        await writer.WithdrawRoleActivationAsync(me.TenantId, me.UserId, r.RequestId, me.Actor, ct);
        return Unit.Value;
    }

    private async Task<string> RoleNameAsync(string code, CancellationToken ct) =>
        await db.AdminRoles.AsNoTracking().Where(x => x.Code == code && x.TenantId == me.TenantId).Select(x => x.Name).FirstOrDefaultAsync(ct) ?? code;

    public async Task<Unit> Handle(DeactivateMyRole r, CancellationToken ct)
    {
        await writer.DeactivateRoleAsync(me.TenantId, me.UserId, r.ActivationId, me.Actor, ct);
        return Unit.Value;
    }

    private async Task<RoleActivationSettingsDto> SettingsAsync(CancellationToken ct) =>
        await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.Id == me.TenantId)
            .Select(t => new RoleActivationSettingsDto(t.RoleActivationMaxHours, t.RoleActivationRequireMfa, t.RoleActivationRequireJustification)).FirstAsync(ct);
}
