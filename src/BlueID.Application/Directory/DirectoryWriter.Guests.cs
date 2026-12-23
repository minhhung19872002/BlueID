using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Guests;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>An invitation just created: the guest and the one-time token of its link (only its hash is stored).</summary>
public sealed record GuestInvitation(User Guest, string Token);

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Invites <paramref name="email"/> as a guest (PROMPT 6.4): a guest user in this tenant (sign-in name
    /// <c>local_domain#ext#@default-domain</c>, no address of its own), pending until the link is redeemed.
    /// </summary>
    Task<GuestInvitation> InviteGuestAsync(Guid tenantId, string email, string? displayName, DateTimeOffset expiresAt, Actor actor, CancellationToken ct);

    /// <summary>Redeems an invitation: with the person's home account (<paramref name="homeUserId"/>) or as an e-mail code guest (null).</summary>
    Task AcceptInvitationAsync(Guid tenantId, Guid guestId, Guid? homeUserId, Actor actor, CancellationToken ct);

    /// <summary>Periodic review: keeps the guest until <paramref name="until"/>.</summary>
    Task ExtendGuestAsync(Guid tenantId, Guid guestId, DateTimeOffset until, Actor actor, CancellationToken ct);

    /// <summary>
    /// Guest settings, and (contract 1.26) external collaboration: a null field of <paramref name="external"/> keeps what the row holds (on a
    /// new partner row: takes the default row's).
    /// </summary>
    Task<CrossTenantPolicy> SetCrossTenantPolicyAsync(Guid tenantId, Guid? partnerTenantId, CrossTenantSettings settings, Actor actor, CancellationToken ct,
        ExternalCollaboration? external = null);

    Task RemoveCrossTenantPolicyAsync(Guid tenantId, Guid partnerTenantId, Actor actor, CancellationToken ct);

    /// <summary>
    /// Contract 1.26 (docs/00 D61): who may invite guests and which domains; domains already cleaned. <paramref name="ownersMayInvite"/>
    /// (contract 1.49): null keeps what the tenant has.
    /// </summary>
    Task SetGuestInvitationPolicyAsync(Guid tenantId, GuestInviters whoMayInvite, GuestDomainMode mode, List<string> domains, Actor actor, CancellationToken ct,
        bool? ownersMayInvite = null);
}

public sealed partial class DirectoryWriter
{
    public static readonly TimeSpan InvitationValidFor = TimeSpan.FromDays(30);
    private static readonly string[] AcceptedChange = ["invitationState", "homeTenantId"];
    private static readonly string[] ExpiryChange = ["guestExpiresAt"];

    public async Task<GuestInvitation> InviteGuestAsync(Guid tenantId, string email, string? displayName, DateTimeOffset expiresAt, Actor actor, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(email ?? "", out var address))
        {
            throw new ValidationFailedException([new FieldError("email", "email_invalid")]);
        }

        var now = clock.GetUtcNow();
        if (expiresAt <= now || expiresAt > now.AddYears(2))
        {
            throw new ValidationFailedException([new FieldError("expiresAt", "guest_expiry_invalid")]);
        }

        // Someone of this tenant is a member already, not a guest.
        var owner = await db.UserAddresses.IgnoreQueryFilters().Where(a => a.Address == address && a.DeletedAt == null && a.UserId != null)
            .Join(db.Users.IgnoreQueryFilters(), a => a.UserId, u => u.Id, (a, u) => u.TenantId).FirstOrDefaultAsync(ct);
        if (owner == tenantId)
        {
            throw AppException.Conflict("guest_is_member");
        }

        var defaultDomain = await db.Domains.IgnoreQueryFilters().Where(d => d.TenantId == tenantId && d.IsDefault && d.VerifiedAt != null && d.DeletedAt == null)
                                .Select(d => d.Domain).FirstOrDefaultAsync(ct)
                            ?? throw AppException.Unprocessable("domain_not_verified");
        var at = address.LastIndexOf('@');
        var upn = address[..at] + "_" + address[(at + 1)..] + "#ext#@" + defaultDomain;
        var name = Identifiers.CleanText(displayName ?? "") is { Length: > 0 and <= 256 } n ? n : address;
        var guest = new User
        {
            TenantId = tenantId,
            UserPrincipalName = upn,
            UpnSkeleton = Confusables.Skeleton(upn),
            DisplayName = name,
            DisplayNameSkeleton = Confusables.Skeleton(name),
            Mail = address,
            AccountType = AccountType.Guest,
            InvitationState = GuestStates.Pending,
            GuestExpiresAt = expiresAt,
        };
        var token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        return await InTransactionAsync(async () =>
        {
            db.Users.Add(guest);
            await SaveUniqueAsync(ct, ("ux_users_upn", "guest_already_invited"), ("ux_users_guest_mail", "guest_already_invited"));
            db.EmailTokens.Add(new EmailToken
            {
                TenantId = tenantId,
                UserId = guest.Id,
                Purpose = EmailTokenPurpose.Invite,
                TokenHash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token)),
                SentTo = address,
                ExpiresAt = now + InvitationValidFor,
            });
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", guest.Id, "created",
                new { upn, mail = address, displayName = name, accountType = "guest", source = "local" }, ct, "user.created");
            await audit.WriteAsync(Audit(actor, tenantId, "user.guest_invited", "user", guest.Id, null, new { mail = address, expiresAt }), ct);
            return new GuestInvitation(guest, token);
        }, ct);
    }

    public async Task AcceptInvitationAsync(Guid tenantId, Guid guestId, Guid? homeUserId, Actor actor, CancellationToken ct)
    {
        var guest = await FindUserAsync(tenantId, guestId, ct);
        if (guest.AccountType != AccountType.Guest || guest.InvitationState != GuestStates.Pending)
        {
            throw AppException.Conflict("invitation_already_redeemed");
        }

        Guid? homeTenantId = null;
        if (homeUserId is { } hid)
        {
            homeTenantId = await db.Users.IgnoreQueryFilters().Where(u => u.Id == hid && u.DeletedAt == null && u.AccountType == AccountType.Member)
                               .Select(u => (Guid?)u.TenantId).FirstOrDefaultAsync(ct)
                           ?? throw AppException.NotFound("user_not_found");
            if (homeTenantId == tenantId)
            {
                throw AppException.Conflict("guest_is_member");
            }
        }

        await InTransactionAsync(async () =>
        {
            guest.HomeUserId = homeUserId;
            guest.HomeTenantId = homeTenantId;
            guest.InvitationState = GuestStates.Accepted;
            await SaveUniqueAsync(ct, ("ux_users_guest_home", "guest_already_invited"));
            await db.EmailTokens.IgnoreQueryFilters().Where(t => t.UserId == guestId && t.Purpose == EmailTokenPurpose.Invite && t.UsedAt == null)
                .ExecuteUpdateAsync(t => t.SetProperty(x => x.UsedAt, clock.GetUtcNow()), ct);
            await ChangeAsync(tenantId, "user", guestId, "updated", new { changed = AcceptedChange }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.guest_accepted", "user", guestId, null, new { homeTenantId, emailCode = homeUserId is null }), ct);
            return true;
        }, ct);
    }

    public async Task ExtendGuestAsync(Guid tenantId, Guid guestId, DateTimeOffset until, Actor actor, CancellationToken ct)
    {
        var guest = await FindUserAsync(tenantId, guestId, ct);
        var now = clock.GetUtcNow();
        if (guest.AccountType != AccountType.Guest)
        {
            throw AppException.NotFound("user_not_found");
        }

        if (until <= now || until > now.AddYears(2))
        {
            throw new ValidationFailedException([new FieldError("expiresAt", "guest_expiry_invalid")]);
        }

        await InTransactionAsync(async () =>
        {
            var before = guest.GuestExpiresAt;
            guest.GuestExpiresAt = until;
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", guestId, "updated", new { changed = ExpiryChange }, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.guest_reviewed", "user", guestId, new { expiresAt = before }, new { expiresAt = until }), ct);
            return true;
        }, ct);
    }

    public async Task<CrossTenantPolicy> SetCrossTenantPolicyAsync(Guid tenantId, Guid? partnerTenantId, CrossTenantSettings settings, Actor actor, CancellationToken ct,
        ExternalCollaboration? external = null)
    {
        if (partnerTenantId is { } pid && (pid == tenantId || !await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == pid && t.DeletedAt == null, ct)))
        {
            throw new ValidationFailedException([new FieldError("partnerTenantId", "tenant_not_found")]);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.CrossTenantPolicies.IgnoreQueryFilters()
                .FirstOrDefaultAsync(p => p.TenantId == tenantId && p.PartnerTenantId == partnerTenantId && p.DeletedAt == null, ct);
            var before = row is null ? null : new { row.Inbound, row.Outbound };
            if (row is null)
            {
                row = new CrossTenantPolicy { TenantId = tenantId, PartnerTenantId = partnerTenantId };
                db.CrossTenantPolicies.Add(row);
            }

            // Contract 1.26: the external collaboration keys live next to the guest ones; a guest-only change keeps them.
            var ext = (external ?? ExternalCollaboration.Unset).Over(GuestAccess.ParseExternal(row));
            var inbound = new Dictionary<string, bool> { ["allowed"] = settings.InboundAllowed, ["trustMfa"] = settings.InboundTrustMfa };
            var outbound = new Dictionary<string, bool> { ["allowed"] = settings.OutboundAllowed };
            if (ext.ExternalAccessInbound is { } eai) inbound["externalAccess"] = eai;
            if (ext.DirectConnectInbound is { } dci) inbound["directConnect"] = dci;
            if (ext.ExternalAccessOutbound is { } eao) outbound["externalAccess"] = eao;
            if (ext.DirectConnectOutbound is { } dco) outbound["directConnect"] = dco;
            row.Inbound = JsonSerializer.Serialize(inbound);
            row.Outbound = JsonSerializer.Serialize(outbound);
            await SaveUniqueAsync(ct, ("ux_cross_tenant_partner", "conflict"));
            await CrossTenantChangedAsync(tenantId, partnerTenantId, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.cross_tenant_changed", "cross_tenant", row.Id, before, new { partnerTenantId, settings, external = ext }), ct);
            return row;
        }, ct);
    }

    public async Task RemoveCrossTenantPolicyAsync(Guid tenantId, Guid partnerTenantId, Actor actor, CancellationToken ct)
    {
        var row = await db.CrossTenantPolicies.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(p => p.TenantId == tenantId && p.PartnerTenantId == partnerTenantId && p.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("cross_tenant_policy_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await CrossTenantChangedAsync(tenantId, partnerTenantId, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.cross_tenant_removed", "cross_tenant", row.Id, new { row.Inbound, row.Outbound }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetGuestInvitationPolicyAsync(Guid tenantId, GuestInviters whoMayInvite, GuestDomainMode mode, List<string> domains, Actor actor, CancellationToken ct,
        bool? ownersMayInvite = null)
    {
        if (mode != GuestDomainMode.All && domains.Count == 0)
        {
            throw new ValidationFailedException([new FieldError("domains", "policy_value_invalid")]);
        }

        await InTransactionAsync(async () =>
        {
            var row = await db.GuestInvitationPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            var before = row is null ? null : new { row.WhoMayInvite, row.OwnersMayInvite, row.DomainMode, row.Domains };
            if (row is null)
            {
                row = new GuestInvitationPolicy { TenantId = tenantId };
                db.GuestInvitationPolicies.Add(row);
            }

            row.WhoMayInvite = whoMayInvite;
            row.OwnersMayInvite = ownersMayInvite ?? row.OwnersMayInvite;
            row.DomainMode = mode;
            row.Domains = mode == GuestDomainMode.All ? [] : domains;
            await SaveUniqueAsync(ct, ("ux_guest_invitation_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.guest_invitations_changed", "guest_invitation_policy", row.Id, before,
                new { row.WhoMayInvite, row.OwnersMayInvite, row.DomainMode, row.Domains }), ct);
            return true;
        }, ct);
    }

    /// <summary>
    /// Contract 1.26 (docs/05 7.2): products re-read what pairs involving this tenant (and the partner, when one is named) allow — guests,
    /// external access, direct connect. Null partner = the default row, every partner may be affected.
    /// </summary>
    private Task CrossTenantChangedAsync(Guid tenantId, Guid? partnerTenantId, CancellationToken ct) =>
        ChangeAsync(tenantId, "tenant", tenantId, "cross_tenant_changed", new { partnerTenantId }, ct, "tenant.cross_tenant_changed");
}
