using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// A tenant's branding (PROMPT 6.8): the name and message on its sign-in pages, an accent colour, and whether it has a
/// logo. LogoVersion changes with every new logo (cache-busting, ETag).
/// </summary>
public sealed record TenantBranding(string? DisplayName, string? AccentColor, string? SignInMessage, int LogoVersion = 0, bool HasLogo = false)
{
    public static readonly TenantBranding None = new(null, null, null);

    public static TenantBranding Parse(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<TenantBranding>(json, JsonOptions) ?? None;
        }
        catch (JsonException)
        {
            return None;
        }
    }

    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    /// <summary>WCAG contrast of a #rrggbb colour against white: links and white button text must stay readable (≥ 4.5).</summary>
    public static double ContrastWithWhite(string hex)
    {
        double Channel(int i)
        {
            var c = int.Parse(hex.AsSpan(1 + (2 * i), 2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture) / 255.0;
            return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
        }

        return 1.05 / ((0.2126 * Channel(0)) + (0.7152 * Channel(1)) + (0.0722 * Channel(2)) + 0.05);
    }
}

public partial interface IDirectoryWriter
{
    Task<TenantBranding> SetBrandingAsync(Guid tenantId, string? displayName, string? accentColor, string? signInMessage, Actor actor, CancellationToken ct);

    /// <summary>A PNG logo (16–1024 px a side, at most 256 KB), or null to remove it.</summary>
    Task<TenantBranding> SetLogoAsync(Guid tenantId, byte[]? png, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int LogoMaxBytes = 256 * 1024;

    public async Task<TenantBranding> SetBrandingAsync(Guid tenantId, string? displayName, string? accentColor, string? signInMessage, Actor actor, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        var errors = new List<FieldError>();
        var name = Blank(displayName) ? null : Identifiers.CleanText(displayName!);
        if (name is { Length: > 100 })
        {
            errors.Add(new FieldError("displayName", "branding_name_invalid"));
        }

        var colour = Blank(accentColor) ? null : accentColor!.Trim().ToLowerInvariant();
        if (colour is not null && !Regex.IsMatch(colour, "^#[0-9a-f]{6}$", RegexOptions.None, TimeSpan.FromMilliseconds(100)))
        {
            errors.Add(new FieldError("accentColor", "branding_color_invalid"));
        }
        else if (colour is not null && TenantBranding.ContrastWithWhite(colour) < 4.5)
        {
            // Too light for white text and for links on the white card (WCAG 2.2 1.4.3).
            errors.Add(new FieldError("accentColor", "branding_color_contrast"));
        }

        var message = Blank(signInMessage) ? null : Identifiers.CleanText(signInMessage!);
        if (message is { Length: > 500 })
        {
            errors.Add(new FieldError("signInMessage", "branding_message_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var before = TenantBranding.Parse(tenant.Branding);
            var after = before with { DisplayName = name, AccentColor = colour, SignInMessage = message };
            tenant.Branding = JsonSerializer.Serialize(after, TenantBranding.JsonOptions);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.branding_changed", "tenant", tenantId, before, after), ct);
            return after;
        }, ct);
    }

    public async Task<TenantBranding> SetLogoAsync(Guid tenantId, byte[]? png, Actor actor, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        if (png is not null)
        {
            // The server never decodes images: it only reads the PNG header for the type and size (docs/00 D18).
            var probe = ImageProbe.Probe(png);
            if (png.Length > LogoMaxBytes || probe is not { ContentType: "image/png" } p || p.Width is < 16 or > 1024 || p.Height is < 16 or > 1024)
            {
                throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
            }
        }

        return await InTransactionAsync(async () =>
        {
            await db.TenantLogos.IgnoreQueryFilters().Where(l => l.TenantId == tenantId && l.DeletedAt == null)
                .ExecuteUpdateAsync(l => l.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            if (png is not null)
            {
                db.TenantLogos.Add(new TenantLogo { TenantId = tenantId, Content = png });
            }

            var before = TenantBranding.Parse(tenant.Branding);
            var after = before with { LogoVersion = before.LogoVersion + 1, HasLogo = png is not null };
            tenant.Branding = JsonSerializer.Serialize(after, TenantBranding.JsonOptions);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, png is null ? "tenant.logo_removed" : "tenant.logo_set", "tenant", tenantId, null, new { bytes = png?.Length }), ct);
            return after;
        }, ct);
    }

    private static bool Blank(string? s) => string.IsNullOrWhiteSpace(s);
}
