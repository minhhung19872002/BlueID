using BlueID.Application.Access;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// Contract 1.87 (BlueAdmin B-58, docs/00 D170, docs/05 8.7): partner relationships, seen from the customer (partners) and from the partner (customers).

/// <summary>A person of the partner who may enter. <c>userId</c> only on the partner's own side; <c>lastSignInAt</c> = last time they entered.</summary>
public sealed record PartnerPersonDto(Guid? UserId, string DisplayName, string UserPrincipalName, IReadOnlyList<string> Roles, DateTimeOffset? LastSignInAt);

/// <summary>One of our partners. <c>status</c> ACTIVE, ENDED or EXPIRED; <c>endedBy</c> CUSTOMER, PARTNER or EXPIRY.</summary>
public sealed record PartnerDto(Guid Id, string Name, Guid PartnerTenantId, string PartnerName, string? PartnerDomain, PartnerRelationshipStatus Status,
    IReadOnlyList<string> Roles, int Days, IReadOnlyList<PartnerPersonDto> People, DateTimeOffset AcceptedAt, DateTimeOffset EndsAt, DateTimeOffset? EndedAt, PartnerEndedBy? EndedBy);

/// <summary>One of our customers; the same fields from the other side.</summary>
public sealed record CustomerDto(Guid Id, string Name, Guid CustomerTenantId, string CustomerName, string? CustomerDomain, PartnerRelationshipStatus Status,
    IReadOnlyList<string> Roles, int Days, IReadOnlyList<PartnerPersonDto> People, DateTimeOffset AcceptedAt, DateTimeOffset EndsAt, DateTimeOffset? EndedAt, PartnerEndedBy? EndedBy);

/// <summary>An invitation nobody accepted. <c>status</c> PENDING, EXPIRED, DECLINED or WITHDRAWN.</summary>
public sealed record CustomerInvitationDto(Guid Id, string Name, IReadOnlyList<string> Roles, int Days, string Status, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt);

/// <summary><c>code</c> is shown this once.</summary>
public sealed record CreatedCustomerInvitationDto(Guid Id, string Code, DateTimeOffset ExpiresAt);

/// <summary>What an invitation asks for, before accepting it.</summary>
public sealed record PartnerInvitationDto(string Name, string PartnerName, string? PartnerDomain, IReadOnlyList<string> Roles, int Days, DateTimeOffset ExpiresAt);

public sealed record ListPartners : IRequest<IReadOnlyList<PartnerDto>>;
public sealed record GetPartner(Guid Id) : IRequest<PartnerDto>;
public sealed record LookAtPartnerInvitation(string? Code) : IRequest<PartnerInvitationDto>;
public sealed record AcceptPartnerInvitation(string? Code, IReadOnlyList<string>? Roles) : IRequest<PartnerDto>;
public sealed record DeclinePartnerInvitation(string? Code) : IRequest<Unit>;
public sealed record RemovePartnerRole(Guid Id, string Role) : IRequest<PartnerDto>;
public sealed record EndPartner(Guid Id) : IRequest<PartnerDto>;

public sealed record ListCustomers : IRequest<IReadOnlyList<CustomerDto>>;
public sealed record GetCustomer(Guid Id) : IRequest<CustomerDto>;
public sealed record ListDelegableRoles : IRequest<IReadOnlyList<string>>;
public sealed record ListCustomerInvitations : IRequest<IReadOnlyList<CustomerInvitationDto>>;
public sealed record InviteCustomer(string? Name, IReadOnlyList<string>? Roles, int Days) : IRequest<CreatedCustomerInvitationDto>;
public sealed record WithdrawCustomerInvitation(Guid Id) : IRequest<Unit>;
public sealed record SetCustomerPeople(Guid Id, IReadOnlyList<PartnerPersonInput>? People) : IRequest<CustomerDto>;
public sealed record EndCustomer(Guid Id) : IRequest<CustomerDto>;

public sealed class PartnerHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, TimeProvider clock) :
    IRequestHandler<ListPartners, IReadOnlyList<PartnerDto>>, IRequestHandler<GetPartner, PartnerDto>, IRequestHandler<LookAtPartnerInvitation, PartnerInvitationDto>,
    IRequestHandler<AcceptPartnerInvitation, PartnerDto>, IRequestHandler<DeclinePartnerInvitation, Unit>, IRequestHandler<RemovePartnerRole, PartnerDto>,
    IRequestHandler<EndPartner, PartnerDto>, IRequestHandler<ListCustomers, IReadOnlyList<CustomerDto>>, IRequestHandler<GetCustomer, CustomerDto>,
    IRequestHandler<ListDelegableRoles, IReadOnlyList<string>>, IRequestHandler<ListCustomerInvitations, IReadOnlyList<CustomerInvitationDto>>,
    IRequestHandler<InviteCustomer, CreatedCustomerInvitationDto>, IRequestHandler<WithdrawCustomerInvitation, Unit>,
    IRequestHandler<SetCustomerPeople, CustomerDto>, IRequestHandler<EndCustomer, CustomerDto>
{
    private const int Shown = 500;

    public async Task<IReadOnlyList<PartnerDto>> Handle(ListPartners r, CancellationToken ct) =>
        await PartnersAsync(await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.CustomerTenantId == me.TenantId && x.DeletedAt == null).OrderByDescending(x => x.AcceptedAt).ThenBy(x => x.Id).Take(Shown).ToListAsync(ct), ct);

    public async Task<PartnerDto> Handle(GetPartner r, CancellationToken ct) =>
        (await PartnersAsync(await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.Id == r.Id && x.CustomerTenantId == me.TenantId && x.DeletedAt == null).ToListAsync(ct), ct)).FirstOrDefault()
        ?? throw AppException.NotFound("partner_relationship_not_found");

    public async Task<PartnerInvitationDto> Handle(LookAtPartnerInvitation r, CancellationToken ct)
    {
        var row = await writer.FindPartnerInvitationAsync(me.TenantId, r.Code, ct);
        var side = (await SidesAsync([row.TenantId], ct))[row.TenantId];
        return new PartnerInvitationDto(row.Name, side.Name, side.Domain, row.Roles, row.Days, row.CodeExpiresAt);
    }

    public async Task<PartnerDto> Handle(AcceptPartnerInvitation r, CancellationToken ct)
    {
        // Letting another organisation in needs more than a password.
        var amr = await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.Id == me.SessionId).FirstAsync(ct);
        if (!OAuth.TokenClaims.AmrOf(amr).Contains("mfa"))
        {
            throw new AppException(System.Net.HttpStatusCode.Forbidden, "partner_mfa_required");
        }

        var row = await writer.AcceptPartnerInvitationAsync(me.TenantId, r.Code, r.Roles, me.Actor, ct);
        return await Handle(new GetPartner(row.Id), ct);
    }

    public async Task<Unit> Handle(DeclinePartnerInvitation r, CancellationToken ct)
    {
        await writer.DeclinePartnerInvitationAsync(me.TenantId, r.Code, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<PartnerDto> Handle(RemovePartnerRole r, CancellationToken ct)
    {
        await writer.RemovePartnerRoleAsync(me.TenantId, r.Id, r.Role, me.Actor, ct);
        return await Handle(new GetPartner(r.Id), ct);
    }

    public async Task<PartnerDto> Handle(EndPartner r, CancellationToken ct)
    {
        await writer.EndPartnerRelationshipAsync(me.TenantId, r.Id, PartnerEndedBy.Customer, me.Actor, ct);
        return await Handle(new GetPartner(r.Id), ct);
    }

    public async Task<IReadOnlyList<CustomerDto>> Handle(ListCustomers r, CancellationToken ct) =>
        await CustomersAsync(await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.TenantId == me.TenantId && x.CustomerTenantId != null && x.DeletedAt == null).OrderByDescending(x => x.AcceptedAt).ThenBy(x => x.Id)
            .Take(Shown).ToListAsync(ct), ct);

    public async Task<CustomerDto> Handle(GetCustomer r, CancellationToken ct) =>
        (await CustomersAsync(await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.Id == r.Id && x.TenantId == me.TenantId && x.CustomerTenantId != null && x.DeletedAt == null).ToListAsync(ct), ct)).FirstOrDefault()
        ?? throw AppException.NotFound("partner_relationship_not_found");

    public Task<IReadOnlyList<string>> Handle(ListDelegableRoles r, CancellationToken ct) => Task.FromResult(PartnerAccess.DelegableRoles);

    public async Task<IReadOnlyList<CustomerInvitationDto>> Handle(ListCustomerInvitations r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return [.. (await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
                .Where(x => x.TenantId == me.TenantId && x.CustomerTenantId == null && x.DeletedAt == null).OrderByDescending(x => x.CreatedAt).ThenBy(x => x.Id)
                .Take(Shown).ToListAsync(ct))
            .Select(x => new CustomerInvitationDto(x.Id, x.Name, x.Roles, x.Days, x.Status switch
            {
                PartnerRelationshipStatus.Declined => "DECLINED",
                PartnerRelationshipStatus.Withdrawn => "WITHDRAWN",
                _ => x.CodeExpiresAt > now ? "PENDING" : "EXPIRED",
            }, x.CreatedAt, x.CodeExpiresAt))];
    }

    public async Task<CreatedCustomerInvitationDto> Handle(InviteCustomer r, CancellationToken ct)
    {
        var (row, code) = await writer.InvitePartnerCustomerAsync(me.TenantId, r.Name, r.Roles, r.Days, me.Actor, ct);
        return new CreatedCustomerInvitationDto(row.Id, code, row.CodeExpiresAt);
    }

    public async Task<Unit> Handle(WithdrawCustomerInvitation r, CancellationToken ct)
    {
        await writer.WithdrawPartnerInvitationAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<CustomerDto> Handle(SetCustomerPeople r, CancellationToken ct)
    {
        await writer.SetPartnerPeopleAsync(me.TenantId, r.Id, r.People, me.Actor, ct);
        return await Handle(new GetCustomer(r.Id), ct);
    }

    public async Task<CustomerDto> Handle(EndCustomer r, CancellationToken ct)
    {
        await writer.EndPartnerRelationshipAsync(me.TenantId, r.Id, PartnerEndedBy.Partner, me.Actor, ct);
        return await Handle(new GetCustomer(r.Id), ct);
    }

    private async Task<IReadOnlyList<PartnerDto>> PartnersAsync(IReadOnlyList<PartnerRelationship> rows, CancellationToken ct)
    {
        var sides = await SidesAsync([.. rows.Select(x => x.TenantId)], ct);
        var people = await PeopleAsync(rows, own: false, ct);
        return [.. rows.Select(x => new PartnerDto(x.Id, x.Name, x.TenantId, sides[x.TenantId].Name, sides[x.TenantId].Domain, StatusOf(x), x.Roles, x.Days, [.. people[x.Id]],
            x.AcceptedAt!.Value, x.EndsAt!.Value, x.EndedAt, x.EndedBy))];
    }

    private async Task<IReadOnlyList<CustomerDto>> CustomersAsync(IReadOnlyList<PartnerRelationship> rows, CancellationToken ct)
    {
        var sides = await SidesAsync([.. rows.Select(x => x.CustomerTenantId!.Value)], ct);
        var people = await PeopleAsync(rows, own: true, ct);
        return [.. rows.Select(x => new CustomerDto(x.Id, x.Name, x.CustomerTenantId!.Value, sides[x.CustomerTenantId.Value].Name, sides[x.CustomerTenantId.Value].Domain,
            StatusOf(x), x.Roles, x.Days, [.. people[x.Id]], x.AcceptedAt!.Value, x.EndsAt!.Value, x.EndedAt, x.EndedBy))];
    }

    /// <summary>Past its end it is over, also in the minute before the monitor says so.</summary>
    private PartnerRelationshipStatus StatusOf(PartnerRelationship x) =>
        x.Status == PartnerRelationshipStatus.Active && x.EndsAt <= clock.GetUtcNow() ? PartnerRelationshipStatus.Expired : x.Status;

    /// <summary>Name and a domain the organisation proved to own (never the platform's own subdomain, which proves nothing).</summary>
    private async Task<Dictionary<Guid, (string Name, string? Domain)>> SidesAsync(IReadOnlyList<Guid> tenants, CancellationToken ct)
    {
        var domains = (await db.Domains.IgnoreQueryFilters().AsNoTracking()
                .Where(d => tenants.Contains(d.TenantId) && d.VerifiedAt != null && !d.IsPlatform && d.DeletedAt == null)
                .OrderByDescending(d => d.IsDefault).ThenBy(d => d.Domain).Select(d => new { d.TenantId, d.Domain }).ToListAsync(ct)).ToLookup(d => d.TenantId, d => d.Domain);
        return await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => tenants.Contains(t.Id))
            .ToDictionaryAsync(t => t.Id, t => (t.Name, domains[t.Id].FirstOrDefault()), ct);
    }

    private async Task<ILookup<Guid, PartnerPersonDto>> PeopleAsync(IReadOnlyList<PartnerRelationship> rows, bool own, CancellationToken ct)
    {
        var ids = rows.Select(x => x.Id).ToList();
        return (await (from p in db.PartnerPeople.IgnoreQueryFilters()
                       join u in db.Users.IgnoreQueryFilters() on p.UserId equals u.Id
                       where ids.Contains(p.RelationshipId) && p.DeletedAt == null && u.DeletedAt == null
                       orderby u.DisplayName, u.Id
                       select new
                       {
                           p.RelationshipId, p.UserId, u.DisplayName, u.UserPrincipalName, p.Roles,
                           Last = db.Users.IgnoreQueryFilters().Where(a => a.Id == p.AccountId).Select(a => a.LastSignInAt).FirstOrDefault(),
                       }).ToListAsync(ct))
            .ToLookup(x => x.RelationshipId, x => new PartnerPersonDto(own ? x.UserId : null, x.DisplayName, x.UserPrincipalName, x.Roles, x.Last));
    }
}
