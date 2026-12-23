using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Tenants;

// Contract 1.47 (BlueAdmin B-39, docs/00 D125): the organisation approves support sessions of platform operators.

public sealed record SupportAccessPolicyDto(bool ApprovalRequired);

public sealed record GetSupportAccessPolicy : IRequest<SupportAccessPolicyDto>;

public sealed record SetSupportAccessPolicy(bool ApprovalRequired) : IRequest<SupportAccessPolicyDto>;

/// <summary><c>status</c>: PENDING, APPROVED, DENIED, or EXPIRED once it ran out without being started; <c>startedAt</c> = the session was opened.</summary>
public sealed record SupportRequestDto(Guid Id, Guid UserId, string? UserPrincipalName, string OperatorName, string Reason, int Minutes, DateTimeOffset RequestedAt,
    DateTimeOffset ExpiresAt, string Status, DateTimeOffset? DecidedAt, Guid? DecidedBy, DateTimeOffset? StartedAt);

/// <summary>The organisation's requests, newest first, at most 200.</summary>
public sealed record ListSupportRequests : IRequest<IReadOnlyList<SupportRequestDto>>;

public sealed record DecideSupportRequest(Guid Id, bool Approve) : IRequest<SupportRequestDto>;

/// <summary>The same list for a platform operator.</summary>
public sealed record ListTenantSupportRequests(Guid TenantId) : IRequest<IReadOnlyList<SupportRequestDto>>;

public sealed record StartApprovedSupport(Guid TenantId, Guid RequestId) : IRequest<SupportSessionDto>;

public sealed class SupportApprovalHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, Mail.SecurityNotices notices, TimeProvider clock)
    : IRequestHandler<GetSupportAccessPolicy, SupportAccessPolicyDto>, IRequestHandler<SetSupportAccessPolicy, SupportAccessPolicyDto>,
      IRequestHandler<ListSupportRequests, IReadOnlyList<SupportRequestDto>>, IRequestHandler<DecideSupportRequest, SupportRequestDto>,
      IRequestHandler<ListTenantSupportRequests, IReadOnlyList<SupportRequestDto>>, IRequestHandler<StartApprovedSupport, SupportSessionDto>
{
    public async Task<SupportAccessPolicyDto> Handle(GetSupportAccessPolicy r, CancellationToken ct) =>
        new(await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == me.TenantId).Select(t => t.SupportApprovalRequired).FirstAsync(ct));

    public async Task<SupportAccessPolicyDto> Handle(SetSupportAccessPolicy r, CancellationToken ct) =>
        new(await writer.SetSupportApprovalAsync(me.TenantId, r.ApprovalRequired, me.Actor, ct));

    public Task<IReadOnlyList<SupportRequestDto>> Handle(ListSupportRequests r, CancellationToken ct) => QueryAsync(me.TenantId, null, ct);

    public async Task<SupportRequestDto> Handle(DecideSupportRequest r, CancellationToken ct)
    {
        var request = await writer.DecideSupportRequestAsync(me.TenantId, r.Id, r.Approve, me.Actor, ct);
        await notices.SupportDecidedAsync(request, ct);
        return (await QueryAsync(me.TenantId, r.Id, ct)).Single();
    }

    public async Task<IReadOnlyList<SupportRequestDto>> Handle(ListTenantSupportRequests r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        return await QueryAsync(r.TenantId, null, ct);
    }

    public async Task<SupportSessionDto> Handle(StartApprovedSupport r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var (grant, ticket) = await writer.StartApprovedSupportAsync(r.TenantId, r.RequestId, me.UserId, me.Actor, ct);
        await notices.SupportGrantedAsync(grant, ct);
        return new SupportSessionDto("/support/start?ticket=" + ticket, grant.EndsAt, grant.TicketExpiresAt, null);
    }

    private async Task<IReadOnlyList<SupportRequestDto>> QueryAsync(Guid tenantId, Guid? id, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await (from s in db.SupportRequests.IgnoreQueryFilters()
                          join u in db.Users.IgnoreQueryFilters() on s.UserId equals u.Id into users
                          from u in users.DefaultIfEmpty()
                          where s.TenantId == tenantId && s.DeletedAt == null && (id == null || s.Id == id)
                          orderby s.RequestedAt descending, s.Id
                          select new { s, Upn = u == null ? null : u.UserPrincipalName }).AsNoTracking().Take(200).ToListAsync(ct);
        return [.. rows.Select(x => Dto(x.s, x.Upn, now))];
    }

    public static SupportRequestDto Dto(SupportRequest s, string? upn, DateTimeOffset now) => new(s.Id, s.UserId, upn, s.OperatorName, s.Reason, s.Minutes, s.RequestedAt,
        s.ExpiresAt, s.Status != SupportRequestStatus.Denied && s.StartedAt is null && s.ExpiresAt <= now ? "EXPIRED" : EnumConversions.ToUpperName(s.Status),
        s.DecidedAt, s.DecidedBy, s.StartedAt);
}
