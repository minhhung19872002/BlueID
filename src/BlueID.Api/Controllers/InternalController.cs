using System.Net;
using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Api.Controllers;

/// <summary>
/// /internal/v1 (docs/05 10): only for registered products — a first-party application acting as itself
/// (client credentials) that belongs to a resource. Answers concern that product only.
/// </summary>
[ApiController]
[Route("internal/v1")]
[EnableRateLimiting(InternalLimits.PerClient)]
public sealed class InternalController(BlueIdDbContext db, AppPasswords appPasswords, IDirectoryWriter writer) : ControllerBase
{
    private DirectoryCaller Caller => (DirectoryCaller)HttpContext.Items[DirectoryCaller.ItemKey]!;

    [HttpPost("app-passwords/verify")]
    [RequireScope("internal.app_passwords.verify")]
    public async Task<IActionResult> VerifyAppPassword([FromBody] VerifyBody body, CancellationToken ct)
    {
        var product = await ProductAsync(ct);
        var r = await appPasswords.VerifyAsync(body.Username ?? "", body.Password ?? "", body.ClientIp, product.ResourceId!.Value, ct, product.ClientId);
        return Ok(ApiResponses.Ok(r.Valid
            ? (object)new { valid = true, sub = r.Sub, tid = r.Tid, appPasswordId = r.AppPasswordId }
            : new { valid = false, reason = r.Reason }));
    }

    [HttpGet("users/by-address")]
    [RequireScope("internal.users.lookup")]
    public async Task<IActionResult> ByAddress([FromQuery] string address, CancellationToken ct)
    {
        await ProductAsync(ct);
        if (!Identifiers.TryNormalizeAddress(address ?? "", out var a))
        {
            return Error(HttpStatusCode.NotFound, "address_not_found");
        }

        // Addresses are unique in the whole system (PROMPT 6.3): the mail server finds the one owner.
        var row = await db.UserAddresses.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Address == a && x.DeletedAt == null, ct);
        if (row?.GroupId is { } groupId)
        {
            var g = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == groupId && x.DeletedAt == null, ct);
            return g is null ? Error(HttpStatusCode.NotFound, "address_not_found")
                : Ok(ApiResponses.Ok(new { groupId, tid = g.TenantId, primary = g.Mail, isAlias = false }));
        }

        var user = row?.UserId is { } uid
            ? await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == uid && x.DeletedAt == null, ct)
            : null;
        return user is null ? Error(HttpStatusCode.NotFound, "address_not_found")
            : Ok(ApiResponses.Ok(new { sub = user.Id, tid = user.TenantId, status = user.Status, primary = user.Mail, isAlias = row!.Type == AddressType.Alias }));
    }

    [HttpGet("sessions/{sid:guid}")]
    [RequireScope("internal.sessions.read")]
    public async Task<IActionResult> Session(Guid sid, CancellationToken ct)
    {
        await ProductAsync(ct);
        var s = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == sid, ct);
        if (s is null)
        {
            return Error(HttpStatusCode.NotFound, "session_not_found");
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == s.UserId, ct);
        var active = s.RevokedAt is null && s.DeletedAt is null && s.ExpiresAt > DateTimeOffset.UtcNow && user is { DeletedAt: null, Status: UserStatus.Active };
        return Ok(ApiResponses.Ok(new { active, sub = s.UserId, tid = s.TenantId, revokedAt = s.RevokedAt, revokeReason = s.RevokeReason }));
    }

    /// <summary>A product keeps the person's data for legal reasons: a purge then keeps a minimal record (docs/00 D18).</summary>
    [HttpPut("users/{sub:guid}/legal-hold")]
    [RequireScope("internal.users.legal_hold")]
    public async Task<IActionResult> LegalHold(Guid sub, [FromBody] LegalHoldBody body, CancellationToken ct)
    {
        var product = await ProductAsync(ct);
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == sub, ct) ?? throw AppException.NotFound("user_not_found");
        await writer.SetLegalHoldAsync(user.TenantId, sub, product.ResourceId!.Value, body.Until, new Actor(product.Id, product.ClientId, null, null, "app"), ct);
        return NoContent();
    }

    private async Task<ClientApplication> ProductAsync(CancellationToken ct)
    {
        var app = Caller.ApplicationId is { } id
            ? await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == id && a.DeletedAt == null, ct)
            : null;
        return app is { FirstParty: true, ResourceId: not null } ? app : throw AppException.Forbidden();
    }

    private ObjectResult Error(HttpStatusCode status, string code) => new(ApiResponses.Error(HttpContext, code)) { StatusCode = (int)status };

    public sealed record VerifyBody(string? Username, string? Password, string? ClientIp, string? Protocol);

    public sealed record LegalHoldBody(DateTimeOffset? Until);
}

public static class InternalLimits
{
    public const string PerClient = "internal-per-client";
}
