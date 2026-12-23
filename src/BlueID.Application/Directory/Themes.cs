using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.51 (B-43): what a product shows a person — the theme of one of their groups, or the organisation's branding (<c>themeId</c>
/// null). The logo addresses are public pictures; <c>logoDarkUrl</c> null = use <c>logoUrl</c> on dark backgrounds too.
/// </summary>
public sealed record PersonTheme(Guid? ThemeId, string Name, string? AccentColor, string? LogoUrl, string? LogoDarkUrl);

/// <summary>The theme of a person (docs/00 D129).</summary>
public sealed class Themes(BlueIdDbContext db, GroupGraph graph, BidSettings settings)
{
    public async Task<PersonTheme> ForUserAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.Id == tenantId).Select(t => new { t.Name, t.Branding }).FirstAsync(ct);
        var branding = TenantBranding.Parse(tenant.Branding);
        var home = settings.Issuer.TrimEnd('/') + "/branding/" + tenantId.ToString("D");
        var logo = branding.HasLogo ? $"{home}/logo?v={branding.LogoVersion}" : null;
        var dark = branding.HasDarkLogo ? $"{home}/logo-dark?v={branding.DarkLogoVersion}" : null;

        var themes = await db.TenantThemes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == tenantId && x.DeletedAt == null)
            .OrderBy(x => x.Position).ThenBy(x => x.Id).ToListAsync(ct);
        var mine = themes.Count == 0 ? [] : (await graph.GroupsOfUserAsync(userId, ct)).ToHashSet();
        if (themes.FirstOrDefault(x => x.GroupIds.Exists(mine.Contains)) is not { } theme)
        {
            return new PersonTheme(null, branding.DisplayName ?? tenant.Name, branding.AccentColor, logo, dark);
        }

        // A theme with a logo of its own never mixes with the organisation's dark one: that would be another mark.
        var own = $"{home}/themes/{theme.Id:D}";
        return new PersonTheme(theme.Id, branding.DisplayName ?? tenant.Name, theme.AccentColor,
            theme.HasLogo ? $"{own}/logo?v={theme.LogoVersion}" : logo,
            theme.HasDarkLogo ? $"{own}/logo-dark?v={theme.LogoVersion}" : theme.HasLogo ? null : dark);
    }
}
