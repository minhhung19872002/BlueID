using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;

namespace BlueID.Application.Features.Directory;

/// <summary>Contract 1.53 (B-45, docs/00 D131): links for members to take over a group without an owner.</summary>
public sealed record IssueOwnerClaims(Guid GroupId, OwnerClaimsBody Body) : IRequest<OwnerClaimLinks>;

public sealed record ViewMyOwnerClaim(string? Code) : IRequest<OwnerClaimView>;

public sealed record DecideMyOwnerClaim(string? Code, bool Accept) : IRequest<Unit>;

public sealed class OwnerClaimHandlers(OwnerClaims claims, ICurrentUser me, AdminReach reach) :
    IRequestHandler<IssueOwnerClaims, OwnerClaimLinks>, IRequestHandler<ViewMyOwnerClaim, OwnerClaimView>, IRequestHandler<DecideMyOwnerClaim, Unit>
{
    public async Task<OwnerClaimLinks> Handle(IssueOwnerClaims r, CancellationToken ct)
    {
        await reach.GroupAsync(Permissions.GroupsWrite, r.GroupId, ct);
        return await claims.IssueAsync(me.TenantId, r.GroupId, r.Body, await reach.UsersAsync(Permissions.UsersRead, ct), me.Actor, ct);
    }

    public Task<OwnerClaimView> Handle(ViewMyOwnerClaim r, CancellationToken ct) => claims.ViewAsync(me.TenantId, me.UserId, r.Code, ct);

    public async Task<Unit> Handle(DecideMyOwnerClaim r, CancellationToken ct)
    {
        await claims.DecideAsync(me.TenantId, me.UserId, r.Code, r.Accept, me.Actor, ct);
        return Unit.Value;
    }
}
