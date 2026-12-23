using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.51 (B-43, docs/00 D129): a theme for the people of some groups; null id = a new one, last in the order.</summary>
    Task<TenantTheme> SaveThemeAsync(Guid tenantId, Guid? id, string? name, string? accentColor, IReadOnlyList<Guid>? groupIds, Actor actor, CancellationToken ct);

    Task DeleteThemeAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>Which theme wins for someone in groups of several: every theme of the tenant, first to last.</summary>
    Task OrderThemesAsync(Guid tenantId, IReadOnlyList<Guid> ids, Actor actor, CancellationToken ct);

    /// <summary>The theme's logo (or the one for dark backgrounds), PNG like the organisation's; null = the organisation's.</summary>
    Task<TenantTheme> SetThemeLogoAsync(Guid tenantId, Guid id, byte[]? png, bool dark, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxThemes = 5;
    public const int MaxThemeGroups = 20;

    public async Task<TenantTheme> SaveThemeAsync(Guid tenantId, Guid? id, string? name, string? accentColor, IReadOnlyList<Guid>? groupIds, Actor actor, CancellationToken ct)
    {
        var tenant = await ThemeTenantAsync(tenantId, ct);
        var errors = new List<FieldError>();
        var text = Identifiers.CleanText(name ?? "");
        if (text.Length is 0 or > 64)
        {
            errors.Add(new FieldError("name", "theme_name_invalid"));
        }

        var colour = Accent(accentColor ?? "", errors);
        var groups = (groupIds ?? []).Distinct().ToList();
        if (groups.Count is 0 or > MaxThemeGroups ||
            await db.Groups.IgnoreQueryFilters().CountAsync(g => groups.Contains(g.Id) && g.TenantId == tenantId && g.DeletedAt == null, ct) != groups.Count)
        {
            errors.Add(new FieldError("groupIds", "theme_groups_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            var themes = await ThemesAsync(tenantId, ct);
            var theme = id is { } known ? themes.FirstOrDefault(x => x.Id == known) ?? throw AppException.NotFound("theme_not_found") : null;
            var before = theme is null ? null : new { theme.Name, theme.AccentColor, theme.GroupIds };
            if (theme is null)
            {
                if (themes.Count >= MaxThemes)
                {
                    throw AppException.Conflict("theme_limit");
                }

                theme = new TenantTheme { TenantId = tenantId, Position = themes.Count == 0 ? 0 : themes.Max(x => x.Position) + 1 };
                db.TenantThemes.Add(theme);
            }

            (theme.Name, theme.AccentColor, theme.GroupIds) = (text, colour, groups);
            await SaveUniqueAsync(ct, ("ux_themes_name", "theme_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "tenant.theme_created" : "tenant.theme_changed", "theme", theme.Id, before,
                new { theme.Name, theme.AccentColor, theme.GroupIds }), ct);
            return theme;
        }, ct);
    }

    public async Task DeleteThemeAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var tenant = await ThemeTenantAsync(tenantId, ct);
        await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            var theme = (await ThemesAsync(tenantId, ct)).FirstOrDefault(x => x.Id == id) ?? throw AppException.NotFound("theme_not_found");
            theme.DeletedAt = clock.GetUtcNow();
            await db.TenantLogos.IgnoreQueryFilters().Where(l => l.TenantId == tenantId && l.ThemeId == id && l.DeletedAt == null)
                .ExecuteUpdateAsync(l => l.SetProperty(x => x.DeletedAt, theme.DeletedAt), ct);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.theme_deleted", "theme", id, new { theme.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task OrderThemesAsync(Guid tenantId, IReadOnlyList<Guid> ids, Actor actor, CancellationToken ct)
    {
        var tenant = await ThemeTenantAsync(tenantId, ct);
        await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            var themes = await ThemesAsync(tenantId, ct);
            if (ids.Count != themes.Count || !ids.ToHashSet().SetEquals(themes.Select(x => x.Id)))
            {
                throw new ValidationFailedException([new FieldError("ids", "theme_order_invalid")]);
            }

            foreach (var theme in themes)
            {
                theme.Position = ids.ToList().IndexOf(theme.Id);
            }

            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.themes_ordered", "tenant", tenantId, null, new { ids }), ct);
            return true;
        }, ct);
    }

    public async Task<TenantTheme> SetThemeLogoAsync(Guid tenantId, Guid id, byte[]? png, bool dark, Actor actor, CancellationToken ct)
    {
        EnsureLogo(png);
        var tenant = await ThemeTenantAsync(tenantId, ct);
        return await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            var theme = (await ThemesAsync(tenantId, ct)).FirstOrDefault(x => x.Id == id) ?? throw AppException.NotFound("theme_not_found");
            await ReplaceLogoAsync(tenantId, dark ? "theme_logo_dark" : "theme_logo", id, png, ct);
            theme.LogoVersion++;
            theme.HasLogo = dark ? theme.HasLogo : png is not null;
            theme.HasDarkLogo = dark ? png is not null : theme.HasDarkLogo;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, png is null ? "tenant.theme_logo_removed" : "tenant.theme_logo_set", "theme", id, null, new { bytes = png?.Length, dark }), ct);
            return theme;
        }, ct);
    }

    private async Task<Tenant> ThemeTenantAsync(Guid tenantId, CancellationToken ct) =>
        await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");

    private Task<List<TenantTheme>> ThemesAsync(Guid tenantId, CancellationToken ct) =>
        db.TenantThemes.IgnoreQueryFilters().Where(x => x.TenantId == tenantId && x.DeletedAt == null).OrderBy(x => x.Position).ThenBy(x => x.Id).ToListAsync(ct);
}
