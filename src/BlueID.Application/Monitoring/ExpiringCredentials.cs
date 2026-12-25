using BlueID.Application.Features.Admin;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>Secrets and certificates of a tenant that end soon or have ended: the report and the reminders read the same list.</summary>
public static class ExpiringCredentials
{
    public static async Task<IReadOnlyList<ExpiringSecretDto>> ListAsync(BlueIdDbContext db, OwnCertificate own, Guid tenantId, DateTimeOffset now, TimeSpan within,
        CancellationToken ct)
    {
        var until = now + within;
        var secrets = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == tenantId && a.DeletedAt == null && a.SecretExpiresAt != null && a.SecretExpiresAt <= until)
            .Select(a => new ExpiringSecretDto(a.Id, a.ClientId, a.Name, a.SecretExpiresAt!.Value, a.SecretExpiresAt <= now, "client_secret")).ToListAsync(ct);
        // The certificate BlueID signs the tenant's SAML responses with (the active one: the old one stays only for rollover).
        var saml = await db.SamlCertificates.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.DeletedAt == null && c.Active && c.NotAfter <= until)
            .Select(c => new ExpiringSecretDto(c.Id, c.Thumbprint, "SAML", c.NotAfter, c.NotAfter <= now, "saml_signing_certificate")).ToListAsync(ct);
        // Certificates the tenant's applications authenticate with (docs/00 D81): an expired one is refused like an expired secret.
        var appCertificates = await (from c in db.AppCertificates.IgnoreQueryFilters().AsNoTracking()
                                     join a in db.ClientApplications.IgnoreQueryFilters().AsNoTracking() on c.ApplicationId equals a.Id
                                     where c.TenantId == tenantId && c.DeletedAt == null && a.DeletedAt == null && c.NotAfter <= until
                                     select new ExpiringSecretDto(a.Id, c.Thumbprint, a.Name, c.NotAfter, c.NotAfter <= now, "client_certificate")).ToListAsync(ct);
        secrets.AddRange(appCertificates);
        // Certificates others registered with BlueID (base64 DER): an expired one breaks sign-in or single logout with that party.
        var registered = new List<ExpiringSecretDto>();
        void Add(Guid id, string name, string? der, string kind)
        {
            if (der is null)
            {
                return;
            }

            try
            {
                using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(der));
                var end = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                if (end <= until)
                {
                    registered.Add(new ExpiringSecretDto(id, cert.Thumbprint, name, end, end <= now, kind));
                }
            }
            catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
            {
                // A certificate that does not parse is refused when it is saved; nothing to report here.
            }
        }

        // Customer IdPs' signing certificates: an expired one breaks federated sign-in for the whole domain.
        foreach (var p in await db.IdentityProviders.IgnoreQueryFilters().AsNoTracking()
                     .Where(x => x.TenantId == tenantId && x.DeletedAt == null && x.Enabled && x.Type == IdentityProviderType.Saml).ToListAsync(ct))
        {
            foreach (var der in BlueID.Application.Federation.FederatedSignIn.Saml(p).SigningCertificates)
            {
                Add(p.Id, p.Name, der, "idp_signing_certificate");
            }
        }

        // SAML applications' own certificates (docs/00 D51, BUG-135): signing (their requests stop being accepted) and encryption
        // (assertions to them can no longer be encrypted).
        foreach (var app in await db.SamlApplications.IgnoreQueryFilters().AsNoTracking()
                     .Where(x => x.TenantId == tenantId && x.DeletedAt == null && x.Enabled && (x.SigningCertificate != null || x.EncryptionCertificate != null))
                     .Select(x => new { x.Id, x.Name, x.SigningCertificate, x.EncryptionCertificate }).ToListAsync(ct))
        {
            Add(app.Id, app.Name, app.SigningCertificate, "saml_app_signing_certificate");
            Add(app.Id, app.Name, app.EncryptionCertificate, "saml_app_encryption_certificate");
        }

        // The organisation's own authorities for certificate sign-in and devices (contract 1.72): an expired one ends sign-in for everyone it issued to.
        secrets.AddRange(await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.DeletedAt == null && c.NotAfter <= until)
            .Select(c => new ExpiringSecretDto(c.Id, c.Thumbprint, c.Name, c.NotAfter, c.NotAfter <= now, "certificate_authority")).ToListAsync(ct));

        // BlueID's own HTTPS certificate (contract 1.75) is the business of the operators.
        if (await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == tenantId && t.Type == TenantType.Platform, ct) && await own.DueAsync(ct) is { } tls && tls.ExpiresAt <= until)
        {
            secrets.Add(tls);
        }

        return [.. secrets.Concat(saml).Concat(registered).OrderBy(x => x.ExpiresAt).ThenBy(x => x.ApplicationId)];
    }
}

/// <summary>
/// Contract 1.72 (docs/00 D154, BUG-186): 30, 7 and 1 days before a credential ends, the people who can renew it get a mail — one mail per person and
/// run, naming everything that is due. Every hour, on every node with background work: the unique row of a reminder and its mails are one transaction,
/// so each is sent once.
/// </summary>
public sealed class CredentialExpiryMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<CredentialExpiryMonitor> log) : BackgroundService
{
    public static readonly int[] NoticeDays = [30, 7, 1];

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        List<Guid> tenants;
        await using (var scope = scopes.CreateAsyncScope())
        {
            tenants = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters()
                .Where(t => t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial)).Select(t => t.Id).ToListAsync(ct);
        }

        var mails = 0;
        foreach (var tenant in tenants)
        {
            try
            {
                mails += await TenantAsync(tenant, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // One organisation never keeps the others waiting; it is looked at again next hour.
                log.LogError(e, "Reminders of expiring credentials of tenant {TenantId} failed", tenant);
            }
        }

        return mails;
    }

    private async Task<int> TenantAsync(Guid tenantId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        var ending = (await ExpiringCredentials.ListAsync(db, scope.ServiceProvider.GetRequiredService<OwnCertificate>(), tenantId, now, TimeSpan.FromDays(NoticeDays[0]), ct)).Where(c => c.ExpiresAt > now).ToList();
        if (ending.Count == 0)
        {
            return 0;
        }

        // An application that already has a newer certificate has been renewed.
        var later = now.AddDays(NoticeDays[0]);
        var renewed = await db.AppCertificates.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.DeletedAt == null && c.NotAfter > later)
            .Select(c => c.ApplicationId).ToListAsync(ct);
        var disabled = await db.ClientApplications.IgnoreQueryFilters().Where(a => a.TenantId == tenantId && !a.Enabled).Select(a => a.Id).ToListAsync(ct);
        ending.RemoveAll(c => (c.Kind == "client_certificate" && renewed.Contains(c.ApplicationId)) || disabled.Contains(c.ApplicationId));

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var due = new List<ExpiringSecretDto>();
        foreach (var c in ending)
        {
            var days = NoticeDays.Last(d => c.ExpiresAt <= now.AddDays(d));
            var key = $"{c.Kind}:{c.ApplicationId:D}:{c.ClientId}";
            if (await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.expiry_notices (tenant_id, credential, expires_at, days, created_at) VALUES ({tenantId}, {key}, {c.ExpiresAt}, {days}, {now})
                ON CONFLICT DO NOTHING
                """, ct) == 1)
            {
                due.Add(c);
            }
        }

        var mails = due.Count == 0 ? 0 : await scope.ServiceProvider.GetRequiredService<Mail.SecurityNotices>().CredentialsExpiringAsync(tenantId, due, ct);
        await tx.CommitAsync(ct);
        return mails;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try
            {
                var mails = await RunOnceAsync(stoppingToken);
                if (mails > 0)
                {
                    log.LogInformation("{Mails} reminders of expiring credentials queued", mails);
                }
                Monitoring.JobHealth.Ran("CREDENTIAL_EXPIRY");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("CREDENTIAL_EXPIRY", ex);
                log.LogWarning(ex, "Reminders of expiring credentials failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
