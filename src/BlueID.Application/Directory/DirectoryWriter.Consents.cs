using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Withdraws a consent (a person's, or the administrator's for the whole tenant when it has no user): the
    /// application must ask again, and every product hears app.consent_revoked (docs/05 7.2).
    /// </summary>
    Task<Consent> RevokeConsentAsync(Guid tenantId, Guid consentId, Actor actor, CancellationToken ct);

    /// <summary>Administrator consent for the whole tenant (PROMPT 6.5): people of the tenant are not asked for these scopes.</summary>
    Task<Consent> GrantTenantConsentAsync(Guid tenantId, Guid applicationId, IReadOnlyList<string> scopes, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<Consent> RevokeConsentAsync(Guid tenantId, Guid consentId, Actor actor, CancellationToken ct)
    {
        var row = await db.Consents.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == consentId && c.TenantId == tenantId && c.RevokedAt == null && c.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("consent_not_found");
        var clientId = await db.ClientApplications.IgnoreQueryFilters().Where(a => a.Id == row.ApplicationId).Select(a => a.ClientId).FirstAsync(ct);
        return await InTransactionAsync(async () =>
        {
            row.RevokedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            var scopes = JsonSerializer.Deserialize<string[]>(row.Scopes) ?? [];
            if (row.UserId is { } userId)
            {
                await ChangeAsync(tenantId, "user", userId, "consent_revoked", new { clientId, scopes }, ct, "app.consent_revoked");
            }
            else
            {
                await ChangeAsync(tenantId, "tenant", tenantId, "consent_revoked", new { clientId, scopes }, ct, "app.consent_revoked");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "app.consent_revoked", "consent", row.Id, new { clientId, scopes, row.UserId }, null), ct);
            return row;
        }, ct);
    }

    public async Task<Consent> GrantTenantConsentAsync(Guid tenantId, Guid applicationId, IReadOnlyList<string> scopes, Actor actor, CancellationToken ct)
    {
        if (!await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == applicationId && a.DeletedAt == null && (a.TenantId == tenantId || a.MultiTenant), ct))
        {
            throw AppException.NotFound("application_not_found");
        }

        var wanted = scopes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (wanted.Count == 0)
        {
            throw new ValidationFailedException([new FieldError("scopes", "scopes_required")]);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.Consents.IgnoreQueryFilters()
                .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.ApplicationId == applicationId && c.UserId == null && c.RevokedAt == null && c.DeletedAt == null, ct);
            var before = row?.Scopes;
            if (row is null)
            {
                row = new Consent { TenantId = tenantId, ApplicationId = applicationId };
                db.Consents.Add(row);
            }

            row.Scopes = JsonSerializer.Serialize(wanted);
            row.GrantedAt = clock.GetUtcNow();
            await SaveUniqueAsync(ct, ("ux_consents_live", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.tenant_consent_granted", "consent", row.Id, before, new { applicationId, scopes = wanted }), ct);
            return row;
        }, ct);
    }
}

public partial interface IDirectoryWriter
{
    /// <summary>The tenant's name, default language and time zone (PROMPT 6.8 tenant settings); null leaves a value as it is.</summary>
    Task<Tenant> UpdateTenantAsync(Guid tenantId, string? name, string? defaultLocale, string? defaultTimeZone, Actor actor, CancellationToken ct,
        bool? usersMayConsent = null, TenantProfile? profile = null, bool? consentLowRiskOnly = null);

    /// <summary>docs/00 D97 (docs/13 row 11d): replaces the tenant's low-risk permissions (existing delegated scopes, never admin-only ones).</summary>
    Task<IReadOnlyList<string>> SetLowRiskPermissionsAsync(Guid tenantId, IReadOnlyList<string> scopes, Actor actor, CancellationToken ct);
}

/// <summary>
/// Contract 1.23 (B-03): the organisation's profile. Given as a whole (PATCH /admin/v1/tenant { profile }); a null field is left empty.
/// Country = ISO 3166-1 alpha-2.
/// </summary>
public sealed record TenantProfile(string? Street = null, string? City = null, string? Region = null, string? PostalCode = null, string? Country = null,
    string? Phone = null, string? TechnicalContactName = null, string? TechnicalContactEmail = null, HelpdeskContact? Helpdesk = null)
{
    private static readonly System.Text.Json.JsonSerializerOptions Json = new(System.Text.Json.JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public static TenantProfile Read(string json) => System.Text.Json.JsonSerializer.Deserialize<TenantProfile>(json, Json) ?? new TenantProfile();

    public string Write() => System.Text.Json.JsonSerializer.Serialize(this, Json);
}

/// <summary>
/// Contract 1.30 (B-25, docs/00 D69): the organisation's support contact products show instead of the vendor's. All optional; url absolute https.
/// </summary>
public sealed record HelpdeskContact(string? Title = null, string? Phone = null, string? Email = null, string? Url = null)
{
    public bool IsEmpty => Title is null && Phone is null && Email is null && Url is null;
}

public sealed partial class DirectoryWriter
{
    public async Task<Tenant> UpdateTenantAsync(Guid tenantId, string? name, string? defaultLocale, string? defaultTimeZone, Actor actor, CancellationToken ct,
        bool? usersMayConsent = null, TenantProfile? profile = null, bool? consentLowRiskOnly = null)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        var errors = new List<FieldError>();
        var cleanName = name is null ? null : Infrastructure.Text.Identifiers.CleanText(name);
        if (cleanName is { Length: 0 or > 200 })
        {
            errors.Add(new FieldError("name", "tenant_name_invalid"));
        }

        if (defaultLocale is not null && !Locales.IsValid(defaultLocale))
        {
            errors.Add(new FieldError("defaultLocale", "locale_invalid"));
        }

        if (defaultTimeZone is not null && !TimeZones.IsValid(defaultTimeZone))
        {
            errors.Add(new FieldError("defaultTimeZone", "time_zone_invalid"));
        }

        var cleanProfile = profile is null ? null : CleanProfile(profile, errors);
        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var before = new { tenant.Name, tenant.DefaultLocale, tenant.DefaultTimeZone, tenant.UsersMayConsent, tenant.ConsentLowRiskOnly, Profile = TenantProfile.Read(tenant.Profile) };
            if (cleanProfile is not null && profile!.Helpdesk is null)
            {
                // Contract 1.30: a profile without helpdesk keeps the stored one (clients before 1.30 do not know it); {} clears it.
                cleanProfile = cleanProfile with { Helpdesk = TenantProfile.Read(tenant.Profile).Helpdesk };
            }

            tenant.Profile = cleanProfile?.Write() ?? tenant.Profile;
            tenant.Name = cleanName ?? tenant.Name;
            tenant.DefaultLocale = defaultLocale ?? tenant.DefaultLocale;
            tenant.DefaultTimeZone = defaultTimeZone ?? tenant.DefaultTimeZone;
            tenant.UsersMayConsent = usersMayConsent ?? tenant.UsersMayConsent;
            tenant.ConsentLowRiskOnly = consentLowRiskOnly ?? tenant.ConsentLowRiskOnly;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.settings_changed", "tenant", tenantId, before,
                new { tenant.Name, tenant.DefaultLocale, tenant.DefaultTimeZone, tenant.UsersMayConsent, tenant.ConsentLowRiskOnly, Profile = TenantProfile.Read(tenant.Profile) }), ct);
            return tenant;
        }, ct);
    }

    private static TenantProfile CleanProfile(TenantProfile p, List<FieldError> errors)
    {
        string? Text(string? value, string field, int max)
        {
            var clean = value is null ? null : Infrastructure.Text.Identifiers.CleanText(value);
            if (clean is { Length: > 0 } && clean.Length > max)
            {
                errors.Add(new FieldError("profile." + field, "profile_field_too_long"));
            }

            return string.IsNullOrEmpty(clean) ? null : clean;
        }

        var country = Text(p.Country, "country", 2)?.ToUpperInvariant();
        if (country is not null && !System.Text.RegularExpressions.Regex.IsMatch(country, "^[A-Z]{2}$"))
        {
            errors.Add(new FieldError("profile.country", "country_invalid"));
        }

        var phone = Text(p.Phone, "phone", 32);
        if (phone is not null && !System.Text.RegularExpressions.Regex.IsMatch(phone, @"^\+?[0-9 ().-]{4,32}$"))
        {
            errors.Add(new FieldError("profile.phone", "phone_invalid"));
        }

        var email = Text(p.TechnicalContactEmail, "technicalContactEmail", 254);
        if (email is not null && !System.Text.RegularExpressions.Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
        {
            errors.Add(new FieldError("profile.technicalContactEmail", "email_invalid"));
        }

        HelpdeskContact? helpdesk = null;
        if (p.Helpdesk is { } h)
        {
            var hPhone = Text(h.Phone, "helpdesk.phone", 32);
            if (hPhone is not null && !System.Text.RegularExpressions.Regex.IsMatch(hPhone, @"^\+?[0-9 ().-]{4,32}$"))
            {
                errors.Add(new FieldError("profile.helpdesk.phone", "phone_invalid"));
            }

            var hEmail = Text(h.Email, "helpdesk.email", 254);
            if (hEmail is not null && !System.Text.RegularExpressions.Regex.IsMatch(hEmail, @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
            {
                errors.Add(new FieldError("profile.helpdesk.email", "email_invalid"));
            }

            var hUrl = Text(h.Url, "helpdesk.url", 500);
            if (hUrl is not null && !(Uri.TryCreate(hUrl, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps && !string.IsNullOrEmpty(u.Host)))
            {
                errors.Add(new FieldError("profile.helpdesk.url", "profile_url_invalid"));
            }

            helpdesk = new HelpdeskContact(Text(h.Title, "helpdesk.title", 100), hPhone, hEmail, hUrl);
            helpdesk = helpdesk.IsEmpty ? null : helpdesk;
        }

        return new TenantProfile(Text(p.Street, "street", 200), Text(p.City, "city", 100), Text(p.Region, "region", 100), Text(p.PostalCode, "postalCode", 20),
            country, phone, Text(p.TechnicalContactName, "technicalContactName", 200), email, helpdesk);
    }

    public async Task<IReadOnlyList<string>> SetLowRiskPermissionsAsync(Guid tenantId, IReadOnlyList<string> scopes, Actor actor, CancellationToken ct)
    {
        var wanted = (scopes ?? []).Select(s => s?.Trim() ?? "").Distinct(StringComparer.Ordinal).ToList();
        if (wanted.Count > 500)
        {
            throw new ValidationFailedException([new FieldError("scopes", "permission_unknown")]);
        }

        // Only delegated scopes that exist and that people may consent to at all (never admin-only or product-only ones).
        var known = (await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.Scopes).ToListAsync(ct))
            .SelectMany(j => JsonSerializer.Deserialize<ClassifiedScope[]>(j, ClassifiedScopeJson) ?? [])
            .Where(x => !x.AdminConsentRequired).Select(x => x.Value).ToHashSet(StringComparer.Ordinal);
        var unknown = wanted.Where(s => !known.Contains(s) || OAuth.AdminConsentScopes.ProductOnly(s)).ToList();
        if (unknown.Count > 0)
        {
            throw new ValidationFailedException(unknown.Select(u => new FieldError("scopes", "permission_unknown", new Dictionary<string, object?> { ["value"] = u })).ToList());
        }

        return await InTransactionAsync(async () =>
        {
            var before = await db.PermissionClassifications.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.DeletedAt == null)
                .Select(c => c.Scope).OrderBy(c => c).ToListAsync(ct);
            await db.PermissionClassifications.IgnoreQueryFilters().Where(c => c.TenantId == tenantId).ExecuteDeleteAsync(ct);
            foreach (var s in wanted)
            {
                db.PermissionClassifications.Add(new PermissionClassification { TenantId = tenantId, Scope = s });
            }

            await db.SaveChangesAsync(ct);
            var after = wanted.Order(StringComparer.Ordinal).ToList();
            await audit.WriteAsync(Audit(actor, tenantId, "policy.permission_classifications_changed", "tenant", tenantId, new { low = before }, new { low = after }), ct);
            return (IReadOnlyList<string>)after;
        }, ct);
    }

    private sealed record ClassifiedScope(string Value, bool AdminConsentRequired);

    private static readonly JsonSerializerOptions ClassifiedScopeJson = new() { PropertyNameCaseInsensitive = true };
}
