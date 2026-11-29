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
        bool? usersMayConsent = null);
}

public sealed partial class DirectoryWriter
{
    public async Task<Tenant> UpdateTenantAsync(Guid tenantId, string? name, string? defaultLocale, string? defaultTimeZone, Actor actor, CancellationToken ct,
        bool? usersMayConsent = null)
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

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var before = new { tenant.Name, tenant.DefaultLocale, tenant.DefaultTimeZone, tenant.UsersMayConsent };
            tenant.Name = cleanName ?? tenant.Name;
            tenant.DefaultLocale = defaultLocale ?? tenant.DefaultLocale;
            tenant.DefaultTimeZone = defaultTimeZone ?? tenant.DefaultTimeZone;
            tenant.UsersMayConsent = usersMayConsent ?? tenant.UsersMayConsent;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.settings_changed", "tenant", tenantId, before,
                new { tenant.Name, tenant.DefaultLocale, tenant.DefaultTimeZone, tenant.UsersMayConsent }), ct);
            return tenant;
        }, ct);
    }
}
