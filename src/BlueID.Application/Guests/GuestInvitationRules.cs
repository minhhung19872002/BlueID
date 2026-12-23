using BlueID.Application.Common;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Guests;

/// <summary>The guest invitation policy of a tenant as applied (contract 1.26, docs/00 D61). No row = the defaults.</summary>
public sealed record GuestInvitationSettings(GuestInviters WhoMayInvite, GuestDomainMode DomainMode, IReadOnlyList<string> Domains, bool OwnersMayInvite = false)
{
    public static readonly GuestInvitationSettings Default = new(GuestInviters.Admins, GuestDomainMode.All, []);
}

/// <summary>
/// Who may invite guests and which addresses (contract 1.26, BlueChat R1, docs/00 D61). The administrator API and products' invitations on a
/// person's behalf both pass here; products' invitations also pass the cross-tenant settings of both organisations at once.
/// </summary>
public sealed class GuestInvitationRules(BlueIdDbContext db, PermissionService permissions, GuestAccess guests)
{
    /// <summary>At most this many invitations a tenant sends in an hour through products (each is a mail to an address someone typed).</summary>
    public const int ProductInvitationsPerHour = 200;

    public async Task<GuestInvitationSettings> SettingsAsync(Guid tenantId, CancellationToken ct) =>
        await db.GuestInvitationPolicies.IgnoreQueryFilters().AsNoTracking().Where(p => p.TenantId == tenantId && p.DeletedAt == null)
            .Select(p => new GuestInvitationSettings(p.WhoMayInvite, p.DomainMode, p.Domains, p.OwnersMayInvite)).FirstOrDefaultAsync(ct)
        ?? GuestInvitationSettings.Default;

    /// <summary>The administrator API (the permission was checked by the endpoint): only "nobody" and the domain rule apply.</summary>
    public async Task EnsureAdminMayInviteAsync(Guid tenantId, string address, CancellationToken ct)
    {
        var settings = await SettingsAsync(tenantId, ct);
        if (settings.WhoMayInvite == GuestInviters.Nobody)
        {
            throw AppException.Forbidden("guest_invitations_disabled");
        }

        EnsureDomain(settings, address);
    }

    /// <summary>
    /// A person invites through a product: allowed by the tenant (administrators = the guest invitation permission tenant-wide; members =
    /// any member), the address's domain allowed, and when the address is a BlueID account elsewhere, both organisations' cross-tenant
    /// settings let that person in as a guest. <paramref name="intoOwnGroup"/>: the caller checked that the person owns the group the guest
    /// is invited into, so the tenant's owner option (contract 1.49) is enough.
    /// </summary>
    public async Task EnsurePersonMayInviteAsync(Guid tenantId, Guid inviterId, string address, bool intoOwnGroup, CancellationToken ct)
    {
        var settings = await SettingsAsync(tenantId, ct);
        if (!await MayInviteAsync(settings, tenantId, inviterId, intoOwnGroup, ct))
        {
            throw AppException.Forbidden(settings.WhoMayInvite == GuestInviters.Nobody ? "guest_invitations_disabled" : "guest_invitation_not_allowed");
        }

        EnsureDomain(settings, address);
        var home = await db.UserAddresses.IgnoreQueryFilters().Where(a => a.Address == address && a.DeletedAt == null && a.UserId != null)
            .Join(db.Users.IgnoreQueryFilters().Where(u => u.DeletedAt == null && u.AccountType == AccountType.Member), a => a.UserId, u => u.Id, (a, u) => (Guid?)u.TenantId)
            .FirstOrDefaultAsync(ct);
        if (home is { } homeTenant && homeTenant != tenantId && !await guests.AllowedAsync(tenantId, homeTenant, ct))
        {
            throw AppException.Forbidden("cross_tenant_blocked");
        }
    }

    /// <summary>Contract 1.49: whether the person may invite guests into a group they own (the address is checked when they do).</summary>
    public async Task<bool> OwnerMayInviteAsync(Guid tenantId, Guid ownerId, CancellationToken ct) =>
        await MayInviteAsync(await SettingsAsync(tenantId, ct), tenantId, ownerId, true, ct);

    private async Task<bool> MayInviteAsync(GuestInvitationSettings settings, Guid tenantId, Guid inviterId, bool intoOwnGroup, CancellationToken ct)
    {
        var inviter = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == inviterId && u.TenantId == tenantId && u.DeletedAt == null)
            .Select(u => (AccountType?)u.AccountType).FirstOrDefaultAsync(ct);
        return inviter == AccountType.Member && settings.WhoMayInvite switch
        {
            GuestInviters.Members => true,
            GuestInviters.Admins => (intoOwnGroup && settings.OwnersMayInvite) ||
                                    (await permissions.TenantWideAsync(inviterId, ct)).Contains(Permissions.GuestsInvite),
            _ => false,
        };
    }

    private static void EnsureDomain(GuestInvitationSettings settings, string address)
    {
        if (settings.DomainMode == GuestDomainMode.All)
        {
            return;
        }

        var domain = Identifiers.DomainOf(address);
        var listed = settings.Domains.Any(d => domain == d || domain.EndsWith("." + d, StringComparison.Ordinal));
        if (listed != (settings.DomainMode == GuestDomainMode.Allow))
        {
            throw AppException.Forbidden("guest_domain_not_allowed");
        }
    }

    /// <summary>Validated, lower-case ASCII domains (≤ 500), or a field error.</summary>
    public static List<string> CleanDomains(IReadOnlyList<string>? domains)
    {
        var clean = new List<string>();
        foreach (var d in domains ?? [])
        {
            if (!Identifiers.TryNormalizeDomain((d ?? "").Trim().TrimStart('@'), out var n))
            {
                throw new ValidationFailedException([new FieldError("domains", "domain_invalid")]);
            }

            if (!clean.Contains(n, StringComparer.Ordinal))
            {
                clean.Add(n);
            }
        }

        return clean.Count > 500 ? throw new ValidationFailedException([new FieldError("domains", "policy_value_invalid")]) : clean;
    }
}
