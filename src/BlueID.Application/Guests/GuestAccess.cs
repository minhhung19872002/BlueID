using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Guests;

/// <summary>Cross-tenant access settings as one tenant applies them to one partner (docs/05 12.x, PROMPT 6.4).</summary>
public sealed record CrossTenantSettings(bool InboundAllowed, bool InboundTrustMfa, bool OutboundAllowed)
{
    /// <summary>
    /// Without a row: guests may come in and go out (B2B collaboration is the point of inviting), but the home tenant's
    /// MFA is not trusted — the safer default (docs/00 D21).
    /// </summary>
    public static readonly CrossTenantSettings Default = new(true, false, true);
}

public static class GuestStates
{
    public const string Pending = "PENDING_ACCEPTANCE";
    public const string Accepted = "ACCEPTED";
}

/// <summary>
/// The rules of guest access (PROMPT 6.4, docs/00 D21), read on every sign-in and session check: invitation accepted,
/// not expired, for account guests a home account and home tenant still active, and both tenants' cross-tenant
/// settings allowing it.
/// </summary>
public sealed class GuestAccess(BlueIdDbContext db, TimeProvider clock)
{
    /// <summary>The settings <paramref name="tenantId"/> applies to <paramref name="partnerTenantId"/>: the partner row, else the default row, else built-in.</summary>
    public async Task<CrossTenantSettings> SettingsAsync(Guid tenantId, Guid? partnerTenantId, CancellationToken ct)
    {
        var rows = await db.CrossTenantPolicies.IgnoreQueryFilters().AsNoTracking()
            .Where(p => p.TenantId == tenantId && p.DeletedAt == null && (p.PartnerTenantId == null || p.PartnerTenantId == partnerTenantId)).ToListAsync(ct);
        var row = rows.FirstOrDefault(p => p.PartnerTenantId is not null && p.PartnerTenantId == partnerTenantId) ?? rows.FirstOrDefault(p => p.PartnerTenantId is null);
        return row is null ? CrossTenantSettings.Default : Parse(row);
    }

    public static CrossTenantSettings Parse(CrossTenantPolicy row)
    {
        using var inbound = JsonDocument.Parse(row.Inbound);
        using var outbound = JsonDocument.Parse(row.Outbound);
        bool Flag(JsonDocument d, string name, bool fallback) =>
            d.RootElement.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : fallback;
        return new CrossTenantSettings(Flag(inbound, "allowed", true), Flag(inbound, "trustMfa", false), Flag(outbound, "allowed", true));
    }

    /// <summary>Null when the guest may work in its tenant now; otherwise a reason code.</summary>
    public async Task<string?> CheckAsync(User guest, CancellationToken ct)
    {
        if (guest.AccountType != AccountType.Guest)
        {
            return null;
        }

        if (guest.InvitationState != GuestStates.Accepted)
        {
            return "guest_pending";
        }

        if (guest.GuestExpiresAt is { } until && until <= clock.GetUtcNow())
        {
            return "guest_expired";
        }

        if (guest.HomeUserId is not { } homeId)
        {
            return null;
        }

        var home = await (from u in db.Users.IgnoreQueryFilters()
                          join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                          where u.Id == homeId
                          select new { u.Status, u.DeletedAt, u.TenantId, TenantStatus = t.Status }).AsNoTracking().FirstOrDefaultAsync(ct);
        if (home is null || home.DeletedAt is not null || home.Status != UserStatus.Active || home.TenantStatus is not (TenantStatus.Active or TenantStatus.Trial))
        {
            return "home_account_inactive";
        }

        return await AllowedAsync(guest.TenantId, home.TenantId, ct) ? null : "cross_tenant_blocked";
    }

    /// <summary>Both sides agree: the resource tenant lets the home tenant's people in, the home tenant lets them out.</summary>
    public async Task<bool> AllowedAsync(Guid resourceTenantId, Guid homeTenantId, CancellationToken ct) =>
        (await SettingsAsync(resourceTenantId, homeTenantId, ct)).InboundAllowed && (await SettingsAsync(homeTenantId, resourceTenantId, ct)).OutboundAllowed;

    /// <summary>
    /// The methods a guest session carries: the home session's when the resource tenant trusts the home tenant's MFA,
    /// otherwise only the first factor (the resource tenant then asks for its own second step if its policy wants one).
    /// </summary>
    public static IReadOnlyList<string> GuestAmr(IReadOnlyList<string> homeAmr, bool trustMfa)
    {
        if (trustMfa)
        {
            return homeAmr;
        }

        var first = homeAmr.Contains("pwd") ? "pwd" : homeAmr.Contains("hwk") ? "hwk" : homeAmr.FirstOrDefault() ?? "pwd";
        return first == "hwk" ? ["hwk", "user"] : [first];
    }
}
