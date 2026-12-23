using System.Security.Claims;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Application.Auth;

/// <summary>
/// Contract 1.56 (docs/00 D134, BlueDrive R16): whether a session's browser runs on a device of the organisation. The organisation puts certificates
/// of its own device CA on its machines; the browser proves it holds one on the certauth host, once per session. Not device management: BlueID
/// knows neither the machine nor its state. Tokens say <c>managed_device</c> true or false; no claim = not known.
/// </summary>
public sealed class ManagedDevices(BlueIdDbContext db, CertificateSignIn certificates, TimeProvider clock)
{
    public const string Claim = "managed_device";
    /// <summary>Private claim of codes and refresh tokens: the application runs on the device of the session's browser (never set by the device flow).</summary>
    public const string SameDevice = "bid_sd";
    public static readonly TimeSpan ManagedFor = TimeSpan.FromDays(7);
    public static readonly TimeSpan UnmanagedFor = TimeSpan.FromHours(24);
    public static readonly TimeSpan UnknownFor = TimeSpan.FromHours(1);

    /// <summary>Where to send the browser before the request goes on; null = nothing to ask.</summary>
    public async Task<string?> CheckUrlAsync(Session session, string returnUrl, CancellationToken ct) =>
        certificates.Configured && session.SupportGrantId is null && !(session.DeviceCheckedUntil > clock.GetUtcNow()) && await AskedAsync(session.TenantId, ct)
            ? certificates.DeviceCheckUrl(new CertificateSignIn.DeviceTicket(session.Id, session.TenantId, returnUrl))
            : null;

    public Task RecordAsync(CertificateSignIn.DeviceCode c, CancellationToken ct) =>
        db.Sessions.IgnoreQueryFilters().Where(s => s.Id == c.SessionId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DeviceManaged, c.Managed)
            .SetProperty(x => x.DeviceCheckedUntil, c.Until).SetProperty(x => x.DeviceAuthorityId, c.RootId), ct);

    /// <summary>What is known now: a check switched off, a removed CA or an old answer makes it not known.</summary>
    public async Task<bool?> OfAsync(Session session, CancellationToken ct)
    {
        if (session.DeviceManaged is not { } managed || !(session.DeviceCheckedUntil > clock.GetUtcNow()) || !await AskedAsync(session.TenantId, ct))
        {
            return null;
        }

        return !managed || await db.CertificateAuthorities.IgnoreQueryFilters().AnyAsync(c => c.Id == session.DeviceAuthorityId && c.DeletedAt == null, ct) ? managed : null;
    }

    /// <summary>For the application that signs in with the session's own browser: the claim, and the mark that lets refreshes keep giving it.</summary>
    public async Task ApplyAsync(ClaimsPrincipal principal, Session session, CancellationToken ct)
    {
        principal.SetClaim(SameDevice, "1");
        Set(principal, await OfAsync(session, ct));
    }

    /// <summary>An exchanged token says what the subject token said: the session alone does not tell which device the caller is on.</summary>
    public static void Copy(ClaimsPrincipal subject, ClaimsPrincipal principal) =>
        Set(principal, bool.TryParse(subject.GetClaim(Claim), out var managed) ? managed : null);

    private static void Set(ClaimsPrincipal principal, bool? managed)
    {
        if (managed is { } m)
        {
            ((ClaimsIdentity)principal.Identity!).AddClaim(new System.Security.Claims.Claim(Claim, m ? "true" : "false", ClaimValueTypes.Boolean)
                .SetDestinations(OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken));
        }
    }

    private Task<bool> AskedAsync(Guid tenantId, CancellationToken ct) =>
        db.CertificateAuthPolicies.IgnoreQueryFilters().AnyAsync(p => p.TenantId == tenantId && p.DeletedAt == null && p.CheckDevices, ct);
}
