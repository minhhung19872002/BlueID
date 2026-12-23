using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Guests;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Guests;

public sealed record GuestDto(Guid Id, string? Mail, string DisplayName, string InvitationState, Guid? HomeTenantId, string? HomeTenantName,
    DateTimeOffset? ExpiresAt, DateTimeOffset? LastSignInAt, DateTimeOffset CreatedAt, bool EmailCodeGuest);

public sealed record ListGuests : IRequest<IReadOnlyList<GuestDto>>;

public sealed record InviteGuest(string Email, string? DisplayName, int ExpiresInDays = 180) : IRequest<GuestDto>;

/// <summary>Periodic review (PROMPT 6.4): keep the guest for another period.</summary>
public sealed record ReviewGuest(Guid Id, int ExpiresInDays) : IRequest<GuestDto>;

/// <summary>
/// Contract 1.26 (docs/00 D63): <c>externalAccess*</c>, <c>directConnect*</c> — on the default, false when never set; on a partner, null =
/// the default's value applies.
/// </summary>
public sealed record CrossTenantSettingsDto(bool InboundAllowed, bool InboundTrustMfa, bool OutboundAllowed, bool? ExternalAccessInbound = null,
    bool? ExternalAccessOutbound = null, bool? DirectConnectInbound = null, bool? DirectConnectOutbound = null)
{
    public static CrossTenantSettingsDto From(CrossTenantSettings s) => new(s.InboundAllowed, s.InboundTrustMfa, s.OutboundAllowed);

    public static CrossTenantSettingsDto From(CrossTenantSettings s, ExternalCollaboration e) => new(s.InboundAllowed, s.InboundTrustMfa, s.OutboundAllowed,
        e.ExternalAccessInbound, e.ExternalAccessOutbound, e.DirectConnectInbound, e.DirectConnectOutbound);
}

/// <summary>Contract 1.26 (docs/00 D61): <c>whoMayInvite</c> NOBODY | ADMINS | MEMBERS, <c>domainMode</c> ALL | ALLOW | BLOCK.</summary>
/// <remarks><c>ownersMayInvite</c> (contract 1.49, B-42): group owners invite guests into their own groups.</remarks>
public sealed record GuestInvitationPolicyDto(string WhoMayInvite, string DomainMode, IReadOnlyList<string> Domains, bool OwnersMayInvite);

public sealed record GetGuestInvitationPolicy : IRequest<GuestInvitationPolicyDto>;

/// <summary><c>ownersMayInvite</c> omitted = unchanged (clients written before contract 1.49).</summary>
public sealed record SetGuestInvitationPolicy(string? WhoMayInvite, string? DomainMode, IReadOnlyList<string>? Domains, bool? OwnersMayInvite = null)
    : IRequest<GuestInvitationPolicyDto>;

public sealed class GuestInvitationPolicyHandlers(ICurrentUser me, IDirectoryWriter writer, GuestInvitationRules rules)
    : IRequestHandler<GetGuestInvitationPolicy, GuestInvitationPolicyDto>, IRequestHandler<SetGuestInvitationPolicy, GuestInvitationPolicyDto>
{
    public async Task<GuestInvitationPolicyDto> Handle(GetGuestInvitationPolicy r, CancellationToken ct)
    {
        var s = await rules.SettingsAsync(me.TenantId, ct);
        return new GuestInvitationPolicyDto(EnumConversions.ToUpperName(s.WhoMayInvite), EnumConversions.ToUpperName(s.DomainMode), s.Domains, s.OwnersMayInvite);
    }

    public async Task<GuestInvitationPolicyDto> Handle(SetGuestInvitationPolicy r, CancellationToken ct)
    {
        var who = r.WhoMayInvite switch
        {
            "NOBODY" => GuestInviters.Nobody,
            "ADMINS" => GuestInviters.Admins,
            "MEMBERS" => GuestInviters.Members,
            _ => throw new ValidationFailedException([new FieldError("whoMayInvite", "policy_value_invalid")]),
        };
        var mode = (r.DomainMode ?? "ALL") switch
        {
            "ALL" => GuestDomainMode.All,
            "ALLOW" => GuestDomainMode.Allow,
            "BLOCK" => GuestDomainMode.Block,
            _ => throw new ValidationFailedException([new FieldError("domainMode", "policy_value_invalid")]),
        };
        await writer.SetGuestInvitationPolicyAsync(me.TenantId, who, mode, GuestInvitationRules.CleanDomains(r.Domains), me.Actor, ct, r.OwnersMayInvite);
        return await Handle(new GetGuestInvitationPolicy(), ct);
    }
}

public sealed record PartnerSettingsDto(Guid TenantId, string Name, CrossTenantSettingsDto Settings);

public sealed record CrossTenantDto(CrossTenantSettingsDto Default, IReadOnlyList<PartnerSettingsDto> Partners);

public sealed record GetCrossTenant : IRequest<CrossTenantDto>;

/// <summary>PartnerTenantId null = the default for every other organisation.</summary>
/// <summary>
/// PartnerTenantId null = the default. PartnerDomain (contract 1.14) names a partner by one of its verified domains instead of its id —
/// what a tenant administrator knows; it reveals no more than home realm discovery already does.
/// </summary>
public sealed record SetCrossTenant(Guid? PartnerTenantId, bool InboundAllowed, bool InboundTrustMfa, bool OutboundAllowed, string? PartnerDomain = null,
    bool? ExternalAccessInbound = null, bool? ExternalAccessOutbound = null, bool? DirectConnectInbound = null, bool? DirectConnectOutbound = null)
    : IRequest<CrossTenantDto>;

public sealed record RemoveCrossTenant(Guid PartnerTenantId) : IRequest<CrossTenantDto>;

public sealed class GuestHandlers(BlueIdDbContext db, ICurrentUser me, Invitations invitations, IDirectoryWriter writer, TimeProvider clock,
    Security.AdminReach reach)
    : IRequestHandler<ListGuests, IReadOnlyList<GuestDto>>, IRequestHandler<InviteGuest, GuestDto>, IRequestHandler<ReviewGuest, GuestDto>
{
    /// <summary>Guests belong to no org unit: their list and their expiry are for tenant-wide administrators only (BUG-096).</summary>
    private async Task EnsureTenantWideAsync(string permission, CancellationToken ct)
    {
        if (!await reach.TenantWideAsync(permission, ct))
        {
            throw AppException.Forbidden();
        }
    }

    public async Task<IReadOnlyList<GuestDto>> Handle(ListGuests r, CancellationToken ct)
    {
        await EnsureTenantWideAsync(Security.Permissions.UsersRead, ct);
        return await ListAsync(ct);
    }

    private async Task<IReadOnlyList<GuestDto>> ListAsync(CancellationToken ct) =>
        await (from u in db.Users.IgnoreQueryFilters()
               join t in db.Tenants.IgnoreQueryFilters() on u.HomeTenantId equals t.Id into home
               from t in home.DefaultIfEmpty()
               where u.TenantId == me.TenantId && u.AccountType == AccountType.Guest && u.DeletedAt == null
               orderby u.GuestExpiresAt
               select new GuestDto(u.Id, u.Mail, u.DisplayName, u.InvitationState ?? GuestStates.Pending, u.HomeTenantId, t == null ? null : t.Name, u.GuestExpiresAt,
                   u.LastSignInAt, u.CreatedAt, u.HomeUserId == null && u.InvitationState == GuestStates.Accepted)).ToListAsync(ct);

    public async Task<GuestDto> Handle(InviteGuest r, CancellationToken ct)
    {
        var guest = await invitations.InviteAsync(me.TenantId, r.Email, r.DisplayName, r.ExpiresInDays, me.Actor, ct);
        return (await ListAsync(ct)).Single(g => g.Id == guest.Id);
    }

    public async Task<GuestDto> Handle(ReviewGuest r, CancellationToken ct)
    {
        if (r.ExpiresInDays is < 1 or > 730)
        {
            throw new ValidationFailedException([new FieldError("expiresInDays", "guest_expiry_invalid")]);
        }

        await EnsureTenantWideAsync(Security.Permissions.UsersWrite, ct);
        await writer.ExtendGuestAsync(me.TenantId, r.Id, clock.GetUtcNow().AddDays(r.ExpiresInDays), me.Actor, ct);
        return (await ListAsync(ct)).Single(g => g.Id == r.Id);
    }
}

public sealed class CrossTenantHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetCrossTenant, CrossTenantDto>, IRequestHandler<SetCrossTenant, CrossTenantDto>, IRequestHandler<RemoveCrossTenant, CrossTenantDto>
{
    public async Task<CrossTenantDto> Handle(GetCrossTenant r, CancellationToken ct)
    {
        var rows = await (from p in db.CrossTenantPolicies.IgnoreQueryFilters()
                          join t in db.Tenants.IgnoreQueryFilters() on p.PartnerTenantId equals t.Id into partner
                          from t in partner.DefaultIfEmpty()
                          where p.TenantId == me.TenantId && p.DeletedAt == null
                          select new { Row = p, Name = t == null ? null : t.Name }).AsNoTracking().ToListAsync(ct);
        var defaults = rows.FirstOrDefault(x => x.Row.PartnerTenantId is null)?.Row;
        var defaultExternal = (defaults is null ? ExternalCollaboration.Unset : GuestAccess.ParseExternal(defaults)).Over(new ExternalCollaboration(false, false, false, false));
        return new CrossTenantDto(
            CrossTenantSettingsDto.From(defaults is null ? CrossTenantSettings.Default : GuestAccess.Parse(defaults), defaultExternal),
            rows.Where(x => x.Row.PartnerTenantId is not null).OrderBy(x => x.Name)
                .Select(x => new PartnerSettingsDto(x.Row.PartnerTenantId!.Value, x.Name ?? "",
                    CrossTenantSettingsDto.From(GuestAccess.Parse(x.Row), GuestAccess.ParseExternal(x.Row)))).ToList());
    }

    public async Task<CrossTenantDto> Handle(SetCrossTenant r, CancellationToken ct)
    {
        var partner = r.PartnerTenantId;
        if (partner is null && !string.IsNullOrWhiteSpace(r.PartnerDomain))
        {
            var domain = r.PartnerDomain.Trim().TrimStart('@').ToLowerInvariant();
            partner = await db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null)
                .Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct) ?? throw AppException.NotFound("partner_not_found");
            if (partner == me.TenantId)
            {
                throw new ValidationFailedException([new FieldError("partnerDomain", "partner_is_self")]);
            }
        }

        await writer.SetCrossTenantPolicyAsync(me.TenantId, partner, new CrossTenantSettings(r.InboundAllowed, r.InboundTrustMfa, r.OutboundAllowed), me.Actor, ct,
            new ExternalCollaboration(r.ExternalAccessInbound, r.ExternalAccessOutbound, r.DirectConnectInbound, r.DirectConnectOutbound));
        return await Handle(new GetCrossTenant(), ct);
    }

    public async Task<CrossTenantDto> Handle(RemoveCrossTenant r, CancellationToken ct)
    {
        await writer.RemoveCrossTenantPolicyAsync(me.TenantId, r.PartnerTenantId, me.Actor, ct);
        return await Handle(new GetCrossTenant(), ct);
    }
}
