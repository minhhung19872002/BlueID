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

/// <summary>
/// Contract 1.26 (BlueChat R6, docs/00 D63): collaboration with people of another organisation who stay in their own account — external
/// access (chats, calls) and direct connect (shared channels), each inbound and outbound. On a partner row null = the default row's value;
/// on the default row null = off.
/// </summary>
public sealed record ExternalCollaboration(bool? ExternalAccessInbound, bool? ExternalAccessOutbound, bool? DirectConnectInbound, bool? DirectConnectOutbound)
{
    public static readonly ExternalCollaboration Unset = new(null, null, null, null);

    /// <summary>Fields this one leaves null take <paramref name="fallback"/>'s.</summary>
    public ExternalCollaboration Over(ExternalCollaboration fallback) => new(ExternalAccessInbound ?? fallback.ExternalAccessInbound,
        ExternalAccessOutbound ?? fallback.ExternalAccessOutbound, DirectConnectInbound ?? fallback.DirectConnectInbound, DirectConnectOutbound ?? fallback.DirectConnectOutbound);
}

/// <summary>
/// What two organisations allow together (both sides must): <c>Outbound</c> = people of the asking tenant may work with the partner's people,
/// <c>Inbound</c> = the partner's people may work with the asking tenant's people.
/// </summary>
public sealed record ExternalAccessDecision(bool ExternalAccessOutbound, bool ExternalAccessInbound, bool DirectConnectOutbound, bool DirectConnectInbound)
{
    public static readonly ExternalAccessDecision None = new(false, false, false, false);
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

    public static ExternalCollaboration ParseExternal(CrossTenantPolicy row)
    {
        using var inbound = JsonDocument.Parse(row.Inbound);
        using var outbound = JsonDocument.Parse(row.Outbound);
        static bool? Flag(JsonDocument d, string name) =>
            d.RootElement.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
        return new ExternalCollaboration(Flag(inbound, "externalAccess"), Flag(outbound, "externalAccess"), Flag(inbound, "directConnect"), Flag(outbound, "directConnect"));
    }

    /// <summary>The external collaboration <paramref name="tenantId"/> applies to <paramref name="partnerTenantId"/>, every field resolved (off when nobody set it).</summary>
    public async Task<ExternalCollaboration> ExternalSettingsAsync(Guid tenantId, Guid partnerTenantId, CancellationToken ct)
    {
        var rows = await db.CrossTenantPolicies.IgnoreQueryFilters().AsNoTracking()
            .Where(p => p.TenantId == tenantId && p.DeletedAt == null && (p.PartnerTenantId == null || p.PartnerTenantId == partnerTenantId)).ToListAsync(ct);
        var partner = rows.FirstOrDefault(p => p.PartnerTenantId == partnerTenantId) is { } pr ? ParseExternal(pr) : ExternalCollaboration.Unset;
        var fallback = rows.FirstOrDefault(p => p.PartnerTenantId is null) is { } dr ? ParseExternal(dr) : ExternalCollaboration.Unset;
        return partner.Over(fallback).Over(new ExternalCollaboration(false, false, false, false));
    }

    /// <summary>
    /// Contract 1.26: what <paramref name="tenantId"/> and <paramref name="partnerTenantId"/> allow together. Nothing for the same tenant, or a
    /// partner (or tenant) that is not active.
    /// </summary>
    public async Task<ExternalAccessDecision> ExternalDecisionAsync(Guid tenantId, Guid partnerTenantId, CancellationToken ct)
    {
        if (tenantId == partnerTenantId || await db.Tenants.IgnoreQueryFilters().CountAsync(t => (t.Id == tenantId || t.Id == partnerTenantId) && t.DeletedAt == null &&
                (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial), ct) != 2)
        {
            return ExternalAccessDecision.None;
        }

        var mine = await ExternalSettingsAsync(tenantId, partnerTenantId, ct);
        var theirs = await ExternalSettingsAsync(partnerTenantId, tenantId, ct);
        return new ExternalAccessDecision(
            mine.ExternalAccessOutbound!.Value && theirs.ExternalAccessInbound!.Value,
            mine.ExternalAccessInbound!.Value && theirs.ExternalAccessOutbound!.Value,
            mine.DirectConnectOutbound!.Value && theirs.DirectConnectInbound!.Value,
            mine.DirectConnectInbound!.Value && theirs.DirectConnectOutbound!.Value);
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
