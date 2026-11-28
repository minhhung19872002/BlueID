using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Controllers;

/// <summary>
/// Branding assets of the sign-in pages (PROMPT 6.8): the logo and the accent stylesheet of a tenant. Public on purpose
/// (the sign-in page shows them before anyone is signed in); they carry nothing but what the organisation chose to show.
/// </summary>
[AllowAnonymous]
public sealed class BrandingController(BlueIdDbContext db) : Controller
{
    [HttpGet("~/branding/{tenantId:guid}/logo")]
    public async Task<IActionResult> Logo(Guid tenantId, CancellationToken ct)
    {
        var logo = await db.TenantLogos.IgnoreQueryFilters().AsNoTracking()
            .Where(l => l.TenantId == tenantId && l.DeletedAt == null).Select(l => new { l.Id, l.Content, l.ContentType }).FirstOrDefaultAsync(ct);
        if (logo is null)
        {
            return NotFound();
        }

        var etag = "\"" + logo.Id.ToString("N") + "\"";
        Response.Headers.ETag = etag;
        Response.Headers.CacheControl = "public, max-age=300";
        return Request.Headers.IfNoneMatch == etag ? StatusCode(StatusCodes.Status304NotModified) : File(logo.Content, logo.ContentType);
    }

    [HttpGet("~/branding/{tenantId:guid}/theme.css")]
    public async Task<IActionResult> Theme(Guid tenantId, CancellationToken ct)
    {
        var json = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.Id == tenantId && t.DeletedAt == null).Select(t => t.Branding).FirstOrDefaultAsync(ct);
        if (json is null || TenantBranding.Parse(json).AccentColor is not { } accent)
        {
            return NotFound();
        }

        Response.Headers.CacheControl = "public, max-age=300";
        return Content(BrandingLookup.ThemeCss(accent), "text/css; charset=utf-8");
    }
}
