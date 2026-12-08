using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// Contract 1.33 (BlueAdmin B-28, docs/00 D73): requests people sent for an administrator's approval of an application.

public sealed record ConsentRequesterDto(Guid UserId, string? UserPrincipalName);

public sealed record ConsentRequestDto(Guid Id, Guid ApplicationId, string Application, string? Publisher, IReadOnlyList<string> Scopes, ConsentRequesterDto RequestedBy,
    string Reason, DateTimeOffset RequestedAt, string Status, DateTimeOffset? DecidedAt, Guid? DecidedBy, string? DecisionReason);

/// <summary>Newest first, at most 500; <c>status</c> PENDING, APPROVED or DENIED (left out = all).</summary>
public sealed record ListConsentRequests(string? Status) : IRequest<IReadOnlyList<ConsentRequestDto>>;

/// <summary>Approves the application for the whole organisation (as POST /consents, scopes joined); settles every covered pending request.</summary>
public sealed record ApproveConsentRequest(Guid Id) : IRequest<ConsentRequestDto>;

/// <summary>Denies the application: every pending request for it is denied with the reason.</summary>
public sealed record DenyConsentRequest(Guid Id, string? Reason) : IRequest<ConsentRequestDto>;

public sealed class ConsentRequestHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, ConsentRequests requests)
    : IRequestHandler<ListConsentRequests, IReadOnlyList<ConsentRequestDto>>, IRequestHandler<ApproveConsentRequest, ConsentRequestDto>,
      IRequestHandler<DenyConsentRequest, ConsentRequestDto>
{
    public async Task<IReadOnlyList<ConsentRequestDto>> Handle(ListConsentRequests r, CancellationToken ct)
    {
        ConsentRequestStatus? status = r.Status?.ToUpperInvariant() switch
        {
            null or "" => null,
            "PENDING" => ConsentRequestStatus.Pending,
            "APPROVED" => ConsentRequestStatus.Approved,
            "DENIED" => ConsentRequestStatus.Denied,
            _ => throw new ValidationFailedException([new FieldError("status", "status_invalid")]),
        };
        return await QueryAsync(status, null, ct);
    }

    public async Task<ConsentRequestDto> Handle(ApproveConsentRequest r, CancellationToken ct)
    {
        var settled = await writer.ApproveConsentRequestAsync(me.TenantId, r.Id, me.Actor, ct);
        await requests.NotifyDecisionAsync(settled, ct);
        return (await QueryAsync(null, r.Id, ct)).Single();
    }

    public async Task<ConsentRequestDto> Handle(DenyConsentRequest r, CancellationToken ct)
    {
        var settled = await writer.DenyConsentRequestAsync(me.TenantId, r.Id, r.Reason, me.Actor, ct);
        await requests.NotifyDecisionAsync(settled, ct);
        return (await QueryAsync(null, r.Id, ct)).Single();
    }

    private async Task<IReadOnlyList<ConsentRequestDto>> QueryAsync(ConsentRequestStatus? status, Guid? id, CancellationToken ct)
    {
        var rows = await (from c in db.ConsentRequests.IgnoreQueryFilters()
                          join a in db.ClientApplications.IgnoreQueryFilters() on c.ApplicationId equals a.Id
                          join u in db.Users.IgnoreQueryFilters() on c.RequestedBy equals u.Id into users
                          from u in users.DefaultIfEmpty()
                          where c.TenantId == me.TenantId && c.DeletedAt == null && (status == null || c.Status == status) && (id == null || c.Id == id)
                          orderby c.RequestedAt descending, c.Id
                          select new { c, App = a.Name, a.Publisher, Upn = u == null ? null : u.UserPrincipalName }).AsNoTracking().Take(500).ToListAsync(ct);
        return rows.Select(x => new ConsentRequestDto(x.c.Id, x.c.ApplicationId, x.App, x.Publisher, JsonSerializer.Deserialize<string[]>(x.c.Scopes) ?? [],
            new ConsentRequesterDto(x.c.RequestedBy, x.Upn), x.c.Reason, x.c.RequestedAt, Infrastructure.Persistence.EnumConversions.ToUpperName(x.c.Status),
            x.c.DecidedAt, x.c.DecidedBy, x.c.DecisionReason)).ToList();
    }
}
