using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// A tenant's branding (PROMPT 6.1, 6.8): the name and message on its sign-in pages, an accent colour, whether it has a logo and a
/// background picture, and links to its terms of use and privacy notice. The versions change with every new picture (cache-busting).
/// </summary>
public sealed record TenantBranding(string? DisplayName, string? AccentColor, string? SignInMessage, int LogoVersion = 0, bool HasLogo = false,
    string? TermsUrl = null, string? PrivacyUrl = null, int BackgroundVersion = 0, bool HasBackground = false,
    IReadOnlyDictionary<string, BrandingText>? Localized = null, int DarkLogoVersion = 0, bool HasDarkLogo = false)
{
    public static readonly TenantBranding None = new(null, null, null);

    /// <summary>Contract 1.40 (docs/00 D89): the name and message for a page language, falling back to the default texts field by field.</summary>
    public BrandingText TextFor(string? language)
    {
        var own = language is not null && Localized is not null && Localized.TryGetValue(language, out var t) ? t : null;
        return new BrandingText(own?.DisplayName ?? DisplayName, own?.SignInMessage ?? SignInMessage);
    }

    /// <summary>Equality by value, including the per-language texts (records compare dictionaries by reference).</summary>
    public bool IsNone => DisplayName is null && AccentColor is null && SignInMessage is null && !HasLogo && TermsUrl is null && PrivacyUrl is null && !HasBackground &&
                          !HasDarkLogo &&
                          Localized is not { Count: > 0 };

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

/// <summary>A tenant's sign-in page texts in one language (contract 1.40, docs/00 D89); null = the default text.</summary>
public sealed record BrandingText(string? DisplayName, string? SignInMessage);

public partial interface IDirectoryWriter
{
    /// <param name="localized">Per page language (BlueID's languages only); null = keep the current ones, empty = none.</param>
    Task<TenantBranding> SetBrandingAsync(Guid tenantId, string? displayName, string? accentColor, string? signInMessage, Actor actor, CancellationToken ct,
        string? termsUrl = null, string? privacyUrl = null, IReadOnlyDictionary<string, BrandingText>? localized = null);

    /// <summary>The sign-in pages' background: PNG or JPEG, 320–4096 px a side, at most 1 MB; null removes it.</summary>
    Task<TenantBranding> SetBackgroundAsync(Guid tenantId, byte[]? image, Actor actor, CancellationToken ct);

    /// <summary>A PNG logo (16–1024 px a side, at most 256 KB), or null to remove it.</summary>
    /// <param name="dark">Contract 1.51: the logo for dark backgrounds.</param>
    Task<TenantBranding> SetLogoAsync(Guid tenantId, byte[]? png, Actor actor, CancellationToken ct, bool dark = false);
}

public sealed partial class DirectoryWriter
{
    public const int LogoMaxBytes = 256 * 1024;

    public const int BackgroundMaxBytes = 1024 * 1024;

    public async Task<TenantBranding> SetBrandingAsync(Guid tenantId, string? displayName, string? accentColor, string? signInMessage, Actor actor, CancellationToken ct,
        string? termsUrl = null, string? privacyUrl = null, IReadOnlyDictionary<string, BrandingText>? localized = null)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        var errors = new List<FieldError>();
        var name = Blank(displayName) ? null : Identifiers.CleanText(displayName!);
        if (name is { Length: > 100 })
        {
            errors.Add(new FieldError("displayName", "branding_name_invalid"));
        }

        var colour = Blank(accentColor) ? null : Accent(accentColor!, errors);

        var message = Blank(signInMessage) ? null : Identifiers.CleanText(signInMessage!);
        if (message is { Length: > 500 })
        {
            errors.Add(new FieldError("signInMessage", "branding_message_invalid"));
        }

        // Links shown under the sign-in form: https only, absolute, no credentials in them.
        string? Link(string? url, string field)
        {
            if (Blank(url))
            {
                return null;
            }

            var trimmed = url!.Trim();
            if (trimmed.Length > 2048 || !Uri.TryCreate(trimmed, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(u.UserInfo))
            {
                errors.Add(new FieldError(field, "branding_link_invalid"));
                return null;
            }

            return u.AbsoluteUri;
        }

        var terms = Link(termsUrl, "termsUrl");
        var privacy = Link(privacyUrl, "privacyUrl");
        Dictionary<string, BrandingText>? texts = null;
        if (localized is not null)
        {
            texts = new Dictionary<string, BrandingText>(StringComparer.Ordinal);
            foreach (var (language, text) in localized)
            {
                if (!Infrastructure.Localization.JsonStringLocalizerFactory.Languages.Contains(language, StringComparer.Ordinal))
                {
                    errors.Add(new FieldError("localized", "branding_language_invalid"));
                    continue;
                }

                var n = Blank(text?.DisplayName) ? null : Identifiers.CleanText(text!.DisplayName!);
                var m = Blank(text?.SignInMessage) ? null : Identifiers.CleanText(text!.SignInMessage!);
                if (n is { Length: > 100 })
                {
                    errors.Add(new FieldError("localized." + language + ".displayName", "branding_name_invalid"));
                }

                if (m is { Length: > 500 })
                {
                    errors.Add(new FieldError("localized." + language + ".signInMessage", "branding_message_invalid"));
                }

                if (n is not null || m is not null)
                {
                    texts[language] = new BrandingText(n, m);
                }
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            var before = TenantBranding.Parse(tenant.Branding);
            var after = before with
            {
                DisplayName = name, AccentColor = colour, SignInMessage = message, TermsUrl = terms, PrivacyUrl = privacy,
                Localized = texts is null ? before.Localized : texts.Count == 0 ? null : texts,
            };
            tenant.Branding = JsonSerializer.Serialize(after, TenantBranding.JsonOptions);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.branding_changed", "tenant", tenantId, before, after), ct);
            return after;
        }, ct);
    }

    private static string Accent(string value, List<FieldError> errors)
    {
        var colour = value.Trim().ToLowerInvariant();
        if (!Regex.IsMatch(colour, "^#[0-9a-f]{6}$", RegexOptions.None, TimeSpan.FromMilliseconds(100)))
        {
            errors.Add(new FieldError("accentColor", "branding_color_invalid"));
        }
        else if (TenantBranding.ContrastWithWhite(colour) < 4.5)
        {
            // Too light for white text and for links on the white card (WCAG 2.2 1.4.3).
            errors.Add(new FieldError("accentColor", "branding_color_contrast"));
        }

        return colour;
    }

    /// <summary>The server never decodes images: it only reads the PNG header for the type and size (docs/00 D18).</summary>
    private static void EnsureLogo(byte[]? png)
    {
        if (png is not null && (png.Length > LogoMaxBytes || ImageProbe.Probe(png) is not { ContentType: "image/png" } p ||
                                p.Width is < 16 or > 1024 || p.Height is < 16 or > 1024))
        {
            throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
        }
    }

    /// <summary>One picture per purpose (and theme): the one before it goes.</summary>
    private async Task ReplaceLogoAsync(Guid tenantId, string purpose, Guid? themeId, byte[]? png, CancellationToken ct)
    {
        await db.TenantLogos.IgnoreQueryFilters().Where(l => l.TenantId == tenantId && l.Purpose == purpose && l.ThemeId == themeId && l.DeletedAt == null)
            .ExecuteUpdateAsync(l => l.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
        if (png is not null)
        {
            db.TenantLogos.Add(new TenantLogo { TenantId = tenantId, Purpose = purpose, ThemeId = themeId, Content = png });
        }
    }

    /// <summary>
    /// Branding is one jsonb value written by three operations (texts, logo, background): each rewrites it under a per-tenant lock from a
    /// fresh read, so concurrent changes do not undo each other (BUG-070).
    /// </summary>
    private async Task LockBrandingAsync(Tenant tenant, CancellationToken ct)
    {
        await db.Database.SqlQuery<int>($"SELECT 1 AS value FROM (SELECT pg_advisory_xact_lock(hashtextextended({"branding:" + tenant.Id.ToString("N")}, 0))) x")
            .ToListAsync(ct);
        await db.Entry(tenant).ReloadAsync(ct);
    }

    public async Task<TenantBranding> SetLogoAsync(Guid tenantId, byte[]? png, Actor actor, CancellationToken ct, bool dark = false)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        EnsureLogo(png);
        return await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            await ReplaceLogoAsync(tenantId, dark ? "logo_dark" : "logo", null, png, ct);
            var before = TenantBranding.Parse(tenant.Branding);
            var after = dark ? before with { DarkLogoVersion = before.DarkLogoVersion + 1, HasDarkLogo = png is not null }
                : before with { LogoVersion = before.LogoVersion + 1, HasLogo = png is not null };
            tenant.Branding = JsonSerializer.Serialize(after, TenantBranding.JsonOptions);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, png is null ? "tenant.logo_removed" : "tenant.logo_set", "tenant", tenantId, null, new { bytes = png?.Length, dark }), ct);
            return after;
        }, ct);
    }

    public async Task<TenantBranding> SetBackgroundAsync(Guid tenantId, byte[]? image, Actor actor, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        string? type = null;
        if (image is not null)
        {
            // Header only, never decoded (docs/00 D18).
            var probe = ImageProbe.Probe(image);
            if (image.Length > BackgroundMaxBytes || probe is not { } p || p.ContentType is not ("image/png" or "image/jpeg") ||
                p.Width is < 320 or > 4096 || p.Height is < 320 or > 4096)
            {
                throw new ValidationFailedException([new FieldError("background", "branding_background_invalid")]);
            }

            type = p.ContentType;
        }

        return await InTransactionAsync(async () =>
        {
            await LockBrandingAsync(tenant, ct);
            await db.TenantLogos.IgnoreQueryFilters().Where(l => l.TenantId == tenantId && l.Purpose == "background" && l.DeletedAt == null)
                .ExecuteUpdateAsync(l => l.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            if (image is not null)
            {
                db.TenantLogos.Add(new TenantLogo { TenantId = tenantId, Purpose = "background", ContentType = type!, Content = image });
            }

            var before = TenantBranding.Parse(tenant.Branding);
            var after = before with { BackgroundVersion = before.BackgroundVersion + 1, HasBackground = image is not null };
            tenant.Branding = JsonSerializer.Serialize(after, TenantBranding.JsonOptions);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, image is null ? "tenant.background_removed" : "tenant.background_set", "tenant", tenantId, null,
                new { bytes = image?.Length }), ct);
            return after;
        }, ct);
    }

    private static bool Blank(string? s) => string.IsNullOrWhiteSpace(s);
}
