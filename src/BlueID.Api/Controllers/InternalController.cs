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
                : Ok(ApiResponses.Ok(new { groupId, tid = g.TenantId, primary = g.Mail, isAlias = row.Type == AddressType.Alias }));
        }

        var user = row?.UserId is { } uid
            ? await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == uid && x.DeletedAt == null, ct)
            : null;
        return user is null ? Error(HttpStatusCode.NotFound, "address_not_found")
            : Ok(ApiResponses.Ok(new
            {
                sub = user.Id, tid = user.TenantId, status = user.Status, primary = user.Mail, isAlias = row!.Type == AddressType.Alias,
                // Contract 1.19: a shared mailbox, room or equipment says so (people: MEMBER/GUEST, resource null).
                accountType = user.AccountType,
                resource = user.ResourceKind is { } kind ? new { kind, capacity = user.Capacity, location = user.Location } : null,
            }));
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

    /// <summary>
    /// Contract 1.82 (docs/00 D165): the mail server took a mail of BlueID and its receiver returned it later. Known by its Message-ID, which only those
    /// who carried the mail have seen. Reporting it again changes nothing.
    /// </summary>
    [HttpPost("mail/returns")]
    [RequireScope("internal.mail.returns")]
    public async Task<IActionResult> MailReturned([FromBody] MailReturnBody body, [FromServices] BlueID.Application.Mail.MailReturns returns, CancellationToken ct)
    {
        await ProductAsync(ct);
        return await returns.RecordAsync(body.MessageId ?? "", body.Recipient ?? "", body.Status, body.Reason, body.OccurredAt, ct) ? NoContent() : Error(HttpStatusCode.NotFound, "mail_not_found");
    }

    /// <summary>
    /// Contract 1.19 (R5, R7): the tenants the calling product serves — active or trial, with a live subscription of one of its SKUs —
    /// with those subscriptions (seats, dates, trial). Ordered by id, cursor = the last id of the previous page. Contract 1.23 (B-06 c):
    /// the admin center serves every active or trial tenant and sees every live subscription. Contract 1.70: <c>includeSuspended=true</c> adds the
    /// suspended ones that hold or held a subscription, so a product that missed events can tell "suspended" from "not mine".
    /// </summary>
    [HttpGet("tenants")]
    [RequireScope("internal.tenants.read")]
    public async Task<IActionResult> Tenants([FromServices] BlueID.Infrastructure.Configuration.BidSettings settings, [FromQuery] Guid? cursor,
        [FromQuery] int top = 200, [FromQuery] bool includeSuspended = false, CancellationToken ct = default)
    {
        var product = await ProductAsync(ct);
        var adminCenter = await BlueID.Application.OAuth.AdminCenter.IsApplicationAsync(db, product, settings.AdminCenterResource, ct);
        var skus = adminCenter
            ? (await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.LicenseSkus).ToListAsync(ct))
                .SelectMany(j => System.Text.Json.JsonSerializer.Deserialize<string[]>(j) ?? []).Distinct(StringComparer.Ordinal).ToList()
            : await BlueID.Application.OAuth.ProductTenants.SkusAsync(db, product.ResourceId!.Value, ct);
        var now = DateTimeOffset.UtcNow;
        top = Math.Clamp(top, 1, 1000);
        var served = adminCenter ? BlueID.Application.OAuth.ProductTenants.Active(db) : BlueID.Application.OAuth.ProductTenants.Served(db, skus, now);
        if (includeSuspended)
        {
            var suspended = BlueID.Application.OAuth.ProductTenants.Suspended(db, adminCenter ? null : skus).Select(t => t.Id);
            var live = served.Select(t => t.Id);
            served = db.Tenants.IgnoreQueryFilters().Where(t => live.Contains(t.Id) || suspended.Contains(t.Id));
        }

        var page = await served.AsNoTracking()
            .Where(t => cursor == null || t.Id.CompareTo(cursor.Value) > 0).OrderBy(t => t.Id).Take(top + 1)
            .Select(t => new { t.Id, t.Name, t.Status, t.DefaultLocale, t.DefaultTimeZone, t.DataRegion, t.Slug }).ToListAsync(ct);
        var ids = page.Take(top).Select(t => t.Id).ToList();
        // Contract 1.80: links made of a former short name still find the organisation.
        var slugs = (await db.TenantSlugs.IgnoreQueryFilters().AsNoTracking().Where(s => ids.Contains(s.TenantId)).OrderBy(s => s.CreatedAt)
            .Select(s => new { s.TenantId, s.Slug }).ToListAsync(ct)).ToLookup(s => s.TenantId, s => s.Slug);
        var subscriptions = (await db.Subscriptions.IgnoreQueryFilters().AsNoTracking()
                .Where(s => ids.Contains(s.TenantId) && skus.Contains(s.ProductSku) && s.DeletedAt == null && s.Status == SubscriptionStatus.Active &&
                            s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now))
                .Select(s => new { s.TenantId, s.ProductSku, s.Seats, s.ValidFrom, s.ValidTo, s.IsTrial, s.Limits }).ToListAsync(ct))
            .ToLookup(s => s.TenantId);
        // Defaults of the SKU's own product (the admin center sees SKUs of every product).
        var defaultsBySku = (await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null && (adminCenter || r.Id == product.ResourceId))
                .Select(r => new { r.LicenseSkus, r.SkuLimits }).ToListAsync(ct))
            .SelectMany(r => (System.Text.Json.JsonSerializer.Deserialize<string[]>(r.LicenseSkus) ?? []).Select(sku => (sku, r.SkuLimits)))
            .GroupBy(x => x.sku, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().SkuLimits, StringComparer.Ordinal);
        var items = page.Take(top).Select(t => new
        {
            id = t.Id, name = t.Name, status = t.Status, defaultLocale = t.DefaultLocale, defaultTimeZone = t.DefaultTimeZone, dataRegion = t.DataRegion,
            slug = t.Slug, formerSlugs = slugs[t.Id].Where(s => s != t.Slug),
            subscriptions = subscriptions[t.Id].OrderBy(s => s.ProductSku, StringComparer.Ordinal)
                .Select(s => new
                {
                    sku = s.ProductSku, seats = s.Seats, validFrom = s.ValidFrom, validTo = s.ValidTo, trial = s.IsTrial,
                    // Contract 1.20: the SKU's limits for this tenant (defaults of the product, overridden by the subscription).
                    limits = Application.Directory.SkuLimits.Effective(defaultsBySku.GetValueOrDefault(s.ProductSku), s.ProductSku, s.Limits),
                }),
        });
        return Ok(ApiResponses.Ok(new { items, nextCursor = page.Count > top ? page[top - 1].Id.ToString("D") : null }));
    }

    private async Task<ClientApplication> ProductAsync(CancellationToken ct)
    {
        var app = Caller.ApplicationId is { } id
            ? await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == id && a.DeletedAt == null, ct)
            : null;
        // A product's confidential application only: its public (desktop, mobile) clients never act as the product (contract 1.19).
        return app is { FirstParty: true, ResourceId: not null, Kind: ApplicationKind.Confidential } ? app : throw AppException.Forbidden();
    }

    private ObjectResult Error(HttpStatusCode status, string code) => new(ApiResponses.Error(HttpContext, code)) { StatusCode = (int)status };

    public sealed record VerifyBody(string? Username, string? Password, string? ClientIp, string? Protocol);

    public sealed record MailReturnBody(string? MessageId, string? Recipient, string? Status, string? Reason, DateTimeOffset? OccurredAt);

    public sealed record LegalHoldBody(DateTimeOffset? Until);
}

public static class InternalLimits
{
    public const string PerClient = "internal-per-client";
}
