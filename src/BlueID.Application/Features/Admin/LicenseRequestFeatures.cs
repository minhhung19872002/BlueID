using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// Contract 1.46 (BlueAdmin B-38, docs/00 D124): people ask for a licence, administrators decide.

public sealed record LicenseRequestDto(Guid Id, Guid UserId, string UserPrincipalName, string DisplayName, string Sku, string Reason, DateTimeOffset RequestedAt,
    LicenseRequestStatus Status, DateTimeOffset? DecidedAt, Guid? DecidedBy, string? DecisionMessage);

/// <summary>Newest first, at most 500; <c>status</c> PENDING, APPROVED or DENIED (left out = all).</summary>
public sealed record ListLicenseRequests(string? Status) : IRequest<IReadOnlyList<LicenseRequestDto>>;

/// <summary>Approving assigns the licence at once; no seat left = 409 <c>license_seats_exhausted</c> and the request keeps waiting.</summary>
public sealed record DecideLicenseRequest(Guid Id, bool Approve, string? Message) : IRequest<LicenseRequestDto>;

public sealed record RequestableSkuDto(string Sku, string? Product);

public sealed record MyLicenseRequestDto(Guid Id, string Sku, string Reason, DateTimeOffset RequestedAt, LicenseRequestStatus Status, DateTimeOffset? DecidedAt,
    string? DecisionMessage);

/// <summary>What the person may ask for (live subscriptions, not held, nothing waiting) and their latest requests.</summary>
public sealed record MyLicenseRequestsDto(IReadOnlyList<RequestableSkuDto> Requestable, IReadOnlyList<MyLicenseRequestDto> Requests);

public sealed record GetMyLicenseRequests : IRequest<MyLicenseRequestsDto>;

public sealed record RequestMyLicense(string? Sku, string? Reason) : IRequest<MyLicenseRequestDto>;

public sealed class LicenseRequestHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, Licensing licensing, LicenseRequests requests, TimeProvider clock)
    : IRequestHandler<ListLicenseRequests, IReadOnlyList<LicenseRequestDto>>, IRequestHandler<DecideLicenseRequest, LicenseRequestDto>,
      IRequestHandler<GetMyLicenseRequests, MyLicenseRequestsDto>, IRequestHandler<RequestMyLicense, MyLicenseRequestDto>
{
    public Task<IReadOnlyList<LicenseRequestDto>> Handle(ListLicenseRequests r, CancellationToken ct) => QueryAsync(r.Status?.ToUpperInvariant() switch
    {
        null or "" => null,
        "PENDING" => LicenseRequestStatus.Pending,
        "APPROVED" => LicenseRequestStatus.Approved,
        "DENIED" => LicenseRequestStatus.Denied,
        _ => throw new ValidationFailedException([new FieldError("status", "status_invalid")]),
    }, null, ct);

    public async Task<LicenseRequestDto> Handle(DecideLicenseRequest r, CancellationToken ct)
    {
        var row = await writer.DecideLicenseRequestAsync(me.TenantId, r.Id, r.Approve, r.Message, me.Actor, ct);
        await requests.NotifyDecisionAsync(row, ct);
        return (await QueryAsync(null, r.Id, ct)).Single();
    }

    public async Task<MyLicenseRequestsDto> Handle(GetMyLicenseRequests r, CancellationToken ct)
    {
        var mine = await db.LicenseRequests.IgnoreQueryFilters().AsNoTracking().Where(x => x.UserId == me.UserId && x.TenantId == me.TenantId && x.DeletedAt == null)
            .OrderByDescending(x => x.RequestedAt).ThenBy(x => x.Id).Take(20).ToListAsync(ct);
        var member = await db.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == me.UserId && u.AccountType == AccountType.Member, ct);
        var requestable = new List<RequestableSkuDto>();
        if (member)
        {
            var now = clock.GetUtcNow();
            var held = (await licensing.EffectiveAsync([me.UserId], ct))[me.UserId];
            var waiting = await db.LicenseRequests.IgnoreQueryFilters().Where(x => x.UserId == me.UserId && x.Status == LicenseRequestStatus.Pending && x.DeletedAt == null)
                .Select(x => x.ProductSku).ToListAsync(ct);
            var owners = await licensing.SkuOwnersAsync(ct);
            var names = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().ToDictionaryAsync(x => x.Id, x => x.Name, ct);
            var live = await db.Subscriptions.IgnoreQueryFilters().AsNoTracking().Where(s => s.TenantId == me.TenantId && s.DeletedAt == null &&
                    s.Status == SubscriptionStatus.Active && s.Seats > 0 && s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now))
                .Select(s => s.ProductSku).Distinct().ToListAsync(ct);
            requestable.AddRange(live.Where(s => owners.ContainsKey(s) && !held.Contains(s) && !waiting.Contains(s)).Order(StringComparer.Ordinal)
                .Select(s => new RequestableSkuDto(s, names.GetValueOrDefault(owners[s]))));
        }

        return new MyLicenseRequestsDto(requestable, [.. mine.Select(Mine)]);
    }

    public async Task<MyLicenseRequestDto> Handle(RequestMyLicense r, CancellationToken ct)
    {
        var (row, created) = await writer.RequestLicenseAsync(me.TenantId, me.UserId, (r.Sku ?? "").Trim(), r.Reason, me.Actor, ct);
        if (created)
        {
            await requests.NotifyApproversAsync(row, ct);
        }

        return Mine(row);
    }

    private static MyLicenseRequestDto Mine(LicenseRequest x) => new(x.Id, x.ProductSku, x.Reason, x.RequestedAt, x.Status, x.DecidedAt, x.DecisionMessage);

    // Requests of deleted people are left out (they come back when the person is restored).
    private async Task<IReadOnlyList<LicenseRequestDto>> QueryAsync(LicenseRequestStatus? status, Guid? id, CancellationToken ct) =>
        await (from r in db.LicenseRequests.IgnoreQueryFilters()
               join u in db.Users.IgnoreQueryFilters() on r.UserId equals u.Id
               where r.TenantId == me.TenantId && r.DeletedAt == null && u.DeletedAt == null && (status == null || r.Status == status) && (id == null || r.Id == id)
               orderby r.RequestedAt descending, r.Id
               select new LicenseRequestDto(r.Id, r.UserId, u.UserPrincipalName, u.DisplayName, r.ProductSku, r.Reason, r.RequestedAt, r.Status, r.DecidedAt, r.DecidedBy,
                   r.DecisionMessage)).AsNoTracking().Take(500).ToListAsync(ct);
}
