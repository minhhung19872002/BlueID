using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Services;

/// <summary>What the sign-in pages show for a tenant (PROMPT 6.8 branding).</summary>
public sealed record BrandView(Guid TenantId, string TenantName, TenantBranding Branding)
{
    public const string ViewDataKey = "Brand";

    /// <summary>The name and message in the page's language (docs/00 D89), else the default texts, else the tenant's name.</summary>
    public BrandingText Text => Branding.TextFor(System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName) is var t
        ? t with { DisplayName = t.DisplayName ?? TenantName } : new BrandingText(TenantName, null);

    public string Name => Text.DisplayName!;
}

/// <summary>
/// Finds the branding of the organisation a sign-in belongs to: by the domain of the name typed (or of login_hint).
/// Only verified domains count, so nobody can dress a sign-in page with another organisation's name.
/// </summary>
public sealed class BrandingLookup(BlueIdDbContext db)
{
    public async Task<BrandView?> ForNameAsync(string? userName, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(userName) || !Identifiers.TryNormalizeAddress(userName, out var address))
        {
            return null;
        }

        var row = await (from d in db.Domains.IgnoreQueryFilters()
                         join t in db.Tenants.IgnoreQueryFilters() on d.TenantId equals t.Id
                         where d.Domain == Identifiers.DomainOf(address) && d.VerifiedAt != null && d.DeletedAt == null && t.DeletedAt == null
                         select new { t.Id, t.Name, t.Branding }).AsNoTracking().FirstOrDefaultAsync(ct);
        if (row is null)
        {
            return null;
        }

        var b = TenantBranding.Parse(row.Branding);
        return b.IsNone ? null : new BrandView(row.Id, row.Name, b);
    }

    /// <summary>
    /// The stylesheet of an accent colour (contrast ≥ 4.5 with white is checked when it is saved). Light scheme only: the
    /// dark scheme keeps BlueID's colours, whose contrast on the dark card is known.
    /// </summary>
    /// <summary>The tenant's accent colour and background picture; empty when the tenant has neither.</summary>
    public static string ThemeCss(Guid tenantId, TenantBranding b)
    {
        var css = new System.Text.StringBuilder();
        if (b.AccentColor is { } accent)
        {
            css.Append($"@media not (prefers-color-scheme: dark){{:root{{--bid-primary:{accent};--bid-primary-text:#ffffff}}}}");
        }

        if (b.HasBackground)
        {
            // Served by BlueID itself (CSP img-src 'self'); the card keeps its own background, so text stays readable.
            css.Append($"body{{background:#1f2937 url(/branding/{tenantId:D}/background?v={b.BackgroundVersion}) center/cover no-repeat fixed}}");
            // Text outside the card (language and legal links) sits on a plate, not on the picture (WCAG 1.4.3); the plate takes the
            // page's own surface colour so it stays readable in the dark scheme too.
            css.Append(".foot{background:var(--bid-surface);border-radius:8px;padding:6px 14px}");
        }

        return css.ToString();
    }

    /// <summary>Changes whenever the stylesheet would (the link's cache-busting value).</summary>
    public static string ThemeVersion(TenantBranding b) => $"{b.AccentColor}-{b.BackgroundVersion}-{b.HasBackground}";
}
