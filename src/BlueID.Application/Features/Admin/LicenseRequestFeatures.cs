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

/// <summary>How to ask for licences outside BlueID (contract 1.57).</summary>
public sealed record OwnRequestProcessDto(string Message, string? Url);

/// <summary>
/// What the person may ask for (live subscriptions, not held, nothing waiting) and their latest requests. <c>ownProcess</c> (1.57): the organisation
/// takes requests elsewhere — then nothing is requestable here; null too when there is nothing the person could ask for.
/// </summary>
public sealed record MyLicenseRequestsDto(IReadOnlyList<RequestableSkuDto> Requestable, IReadOnlyList<MyLicenseRequestDto> Requests, OwnRequestProcessDto? OwnProcess = null);

/// <summary>Contract 1.57 (B-49, docs/00 D135): whether licence requests go through the organisation's own process.</summary>
public sealed record LicenseRequestPolicyDto(bool OwnProcess, string? Message, string? Url);

public sealed record GetLicenseRequestPolicy : IRequest<LicenseRequestPolicyDto>;

public sealed record SetLicenseRequestPolicy(bool OwnProcess, string? Message, string? Url) : IRequest<LicenseRequestPolicyDto>;

public sealed record GetMyLicenseRequests : IRequest<MyLicenseRequestsDto>;

public sealed record RequestMyLicense(string? Sku, string? Reason) : IRequest<MyLicenseRequestDto>;

public sealed class LicenseRequestHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, Licensing licensing, LicenseRequests requests, TimeProvider clock)
    : IRequestHandler<ListLicenseRequests, IReadOnlyList<LicenseRequestDto>>, IRequestHandler<DecideLicenseRequest, LicenseRequestDto>,
      IRequestHandler<GetMyLicenseRequests, MyLicenseRequestsDto>, IRequestHandler<RequestMyLicense, MyLicenseRequestDto>,
      IRequestHandler<GetLicenseRequestPolicy, LicenseRequestPolicyDto>, IRequestHandler<SetLicenseRequestPolicy, LicenseRequestPolicyDto>
{
    public async Task<LicenseRequestPolicyDto> Handle(GetLicenseRequestPolicy r, CancellationToken ct) =>
        await db.LicenseRequestPolicies.IgnoreQueryFilters().AsNoTracking().Where(p => p.TenantId == me.TenantId && p.DeletedAt == null)
            .Select(p => new LicenseRequestPolicyDto(p.OwnProcess, p.Message, p.Url)).FirstOrDefaultAsync(ct) ?? new LicenseRequestPolicyDto(false, null, null);

    public async Task<LicenseRequestPolicyDto> Handle(SetLicenseRequestPolicy r, CancellationToken ct)
    {
        var p = await writer.SetLicenseRequestPolicyAsync(me.TenantId, r.OwnProcess, r.Message, r.Url, me.Actor, ct);
        return new LicenseRequestPolicyDto(p.OwnProcess, p.Message, p.Url);
    }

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

        if (requestable.Count > 0 && await Handle(new GetLicenseRequestPolicy(), ct) is { OwnProcess: true } policy)
        {
            return new MyLicenseRequestsDto([], [.. mine.Select(Mine)], new OwnRequestProcessDto(policy.Message ?? "", policy.Url));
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
