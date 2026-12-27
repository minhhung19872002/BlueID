using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;

namespace BlueID.Application.Features.Admin;

/// <summary>Contract 1.89 (B-61, docs/00 D171): may guests be added to collaboration groups and see their content at all.</summary>
public sealed record CollaborationGroupPolicyDto(bool GuestsMayAccess);

public sealed record GetCollaborationGroupPolicy : IRequest<CollaborationGroupPolicyDto>;

public sealed record SetCollaborationGroupPolicy(bool? GuestsMayAccess) : IRequest<CollaborationGroupPolicyDto>;

public sealed class CollaborationGroupHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetCollaborationGroupPolicy, CollaborationGroupPolicyDto>, IRequestHandler<SetCollaborationGroupPolicy, CollaborationGroupPolicyDto>
{
    public async Task<CollaborationGroupPolicyDto> Handle(GetCollaborationGroupPolicy r, CancellationToken ct) => new(!await CollaborationGuests.BlockedAsync(db, me.TenantId, ct));

    public async Task<CollaborationGroupPolicyDto> Handle(SetCollaborationGroupPolicy r, CancellationToken ct)
    {
        // Left out is no answer: never open or close the groups by mistake.
        var may = r.GuestsMayAccess ?? throw new ValidationFailedException([new FieldError("guestsMayAccess", "policy_value_invalid")]);
        await writer.SetCollaborationGuestsAsync(me.TenantId, may, me.Actor, ct);
        return new CollaborationGroupPolicyDto(may);
    }
}
