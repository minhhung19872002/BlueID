using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Policies;

/// <summary>Contract 1.42 (docs/00 D113): a group new people join.</summary>
public sealed record SignUpGroupDto(Guid Id, string DisplayName);

/// <summary>Contract 1.42 (docs/00 D113, docs/13 row 15f): the tenant's self-service sign-up policy.</summary>
public sealed record SelfServiceSignUpPolicyDto(bool Enabled, IReadOnlyList<string> Domains, IReadOnlyList<SignUpGroupDto> Groups);

public sealed record GetSelfServiceSignUpPolicy : IRequest<SelfServiceSignUpPolicyDto>;

/// <summary>The whole policy is sent; left-out lists = none.</summary>
public sealed record SetSelfServiceSignUpPolicy(bool Enabled, IReadOnlyList<string>? Domains, IReadOnlyList<Guid>? GroupIds) : IRequest<SelfServiceSignUpPolicyDto>;

public sealed class SelfServiceSignUpPolicyHandlers(PolicyReader policies, IDirectoryWriter writer, PrivilegedGroups privileged, BlueIdDbContext db, ICurrentUser me) :
    IRequestHandler<GetSelfServiceSignUpPolicy, SelfServiceSignUpPolicyDto>, IRequestHandler<SetSelfServiceSignUpPolicy, SelfServiceSignUpPolicyDto>
{
    public async Task<SelfServiceSignUpPolicyDto> Handle(GetSelfServiceSignUpPolicy r, CancellationToken ct) =>
        await DtoAsync(await policies.SelfServiceSignUpAsync(me.TenantId, ct), ct);

    public async Task<SelfServiceSignUpPolicyDto> Handle(SetSelfServiceSignUpPolicy r, CancellationToken ct)
    {
        var groupIds = r.GroupIds ?? [];
        // A group that grants a product role or that a conditional access policy names is no place for people who made their own account.
        var errors = new List<FieldError>();
        for (var i = 0; i < groupIds.Count; i++)
        {
            if (await privileged.IsPrivilegedAsync(me.TenantId, groupIds[i], ct))
            {
                errors.Add(new FieldError($"groupIds[{i}]", "signup_group_privileged"));
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await DtoAsync(await writer.SetSelfServiceSignUpPolicyAsync(me.TenantId, r.Enabled, r.Domains ?? [], groupIds, me.Actor, ct), ct);
    }

    private async Task<SelfServiceSignUpPolicyDto> DtoAsync(SelfServiceSignUpPolicy p, CancellationToken ct)
    {
        var names = await db.Groups.IgnoreQueryFilters().AsNoTracking()
            .Where(g => g.TenantId == me.TenantId && p.GroupIds.Contains(g.Id) && g.DeletedAt == null)
            .ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        return new SelfServiceSignUpPolicyDto(p.Enabled, p.Domains,
            [.. p.GroupIds.Where(names.ContainsKey).Select(id => new SignUpGroupDto(id, names[id]))]);
    }
}
