using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Directory;
using BlueID.Application.Monitoring;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Mail;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.72 (docs/00 D154, BUG-186): people hear of secrets and certificates before they end, once per step.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract172Tests(StackFixture stack)
{
    [Fact]
    public async Task Administrators_and_owners_are_reminded_once_per_step_and_again_after_a_renewal()
    {
        var domain = "cred" + Guid.NewGuid().ToString("N")[..8] + ".test";
        string admin = "admin@" + domain, eligible = "eligible@" + domain, owner = "owner@" + domain, other = "other@" + domain;
        Guid tenantId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Credentials Org", domain[..12], TenantType.Customer, "en", "UTC", Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenantId, domain, verified: true, isDefault: true, Actor.System, default);
            foreach (var upn in new[] { admin, eligible, owner, other })
            {
                await w.CreateUserAsync(tenantId, new NewUser(upn, "Person " + upn[..5], Password: StackFixture.UserPassword), Actor.System, default);
            }

            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var ids = await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId).ToDictionaryAsync(u => u.UserPrincipalName, u => u.Id);
            await w.AssignAdminRoleAsync(tenantId, ids[admin], AdminRoles.GlobalAdmin, Actor.System, default);
            db.AdminRoleEligibilities.Add(new AdminRoleEligibility { TenantId = tenantId, UserId = ids[eligible], RoleCode = AdminRoles.AppAdmin });
            await db.SaveChangesAsync();
        }

        var cookie = await stack.CookieOfAsync(admin);
        var mine = await CreateAppAsync(cookie, "Payroll robot");
        var notMine = await CreateAppAsync(cookie, "Door robot");
        var off = await CreateAppAsync(cookie, "Retired robot");
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var ownerId = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == owner).Select(u => u.Id).SingleAsync();
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AddAppOwnerAsync(tenantId, mine, ownerId, Actor.System, default);
        }

        await EndsInAsync(mine, 20);
        await EndsInAsync(notMine, 20);
        await EndsInAsync(off, 20);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters().Where(a => a.Id == off)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.Enabled, false));
        }

        // Two nodes at the same moment: each person still gets one mail.
        await Task.WhenAll(RunAsync(), RunAsync());
        var toAdmin = (await RemindersAsync(admin)).Should().ContainSingle().Subject;
        toAdmin.Subject.Should().Contain("2 secrets or certificates").And.Contain("Credentials Org");
        toAdmin.Body.Should().Contain("Application secret: Payroll robot").And.Contain("Door robot").And.NotContain("Retired robot").And.Contain("/portal/admin/reports");
        (await RemindersAsync(eligible)).Should().ContainSingle("the role can be activated when needed").Which.Body.Should().NotContain("/admin/reports", "that role does not open reports");
        (await RemindersAsync(owner)).Should().ContainSingle().Which.Body.Should().Contain("Payroll robot").And.NotContain("Door robot", "owners hear of their own application");
        (await RemindersAsync(other)).Should().BeEmpty();

        await RunAsync();
        (await RemindersAsync(admin)).Should().HaveCount(1, "the 30-day reminder went out already");

        await using (var scope = stack.WebScope())
        {
            // Time passes: what was announced for 20 days ahead is now 5 days ahead.
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.ClientApplications.IgnoreQueryFilters().Where(a => a.Id == mine).ExecuteUpdateAsync(s => s.SetProperty(a => a.SecretExpiresAt, a => a.SecretExpiresAt!.Value.AddDays(-15)));
            await db.ExpiryNotices.Where(n => n.TenantId == tenantId).ExecuteUpdateAsync(s => s.SetProperty(n => n.ExpiresAt, n => n.ExpiresAt.AddDays(-15)));
        }

        await RunAsync();
        (await RemindersAsync(owner)).Should().HaveCount(2, "the 7-day reminder is a new step");
        await RunAsync();
        (await RemindersAsync(owner)).Should().HaveCount(2);

        await EndsInAsync(mine, 300);
        await RunAsync();
        (await RemindersAsync(owner)).Should().HaveCount(2, "a renewed secret is quiet");
        await EndsInAsync(mine, 29);
        await RunAsync();
        (await RemindersAsync(owner)).Should().HaveCount(3, "the new secret has its own reminders");

        await EndsInAsync(mine, -1);
        await RunAsync();
        (await RemindersAsync(owner)).Should().HaveCount(3, "what has ended is in the report, not in the mail");
    }

    [Fact]
    public async Task An_authority_for_certificate_sign_in_is_in_the_report_and_in_the_mail()
    {
        var domain = "crca" + Guid.NewGuid().ToString("N")[..8] + ".test";
        var admin = "admin@" + domain;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Ending Root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(5));
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Authority Org", domain[..12], TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, verified: true, isDefault: true, Actor.System, default);
            var user = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, user.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            await w.AddCertificateAuthorityAsync(tenant.Id, "Smart cards", root.ExportCertificatePem(), null, Actor.System, default);
        }

        var (status, report) = await stack.ApiAsync(await stack.CookieOfAsync(admin), HttpMethod.Get, "/admin/v1/reports/expiring-secrets");
        status.Should().Be(HttpStatusCode.OK, report.ToString());
        var row = report.GetProperty("data").EnumerateArray().Should().ContainSingle().Subject;
        (row.GetProperty("kind").GetString(), row.GetProperty("name").GetString(), row.GetProperty("expired").GetBoolean()).Should().Be(("certificate_authority", "Smart cards", false));

        await RunAsync();
        (await RemindersAsync(admin)).Should().ContainSingle().Which.Body.Should().Contain("Certificate authority (sign-in, devices): Smart cards");
    }

    private Task<int> RunAsync() => stack.Web.Services.GetRequiredService<CredentialExpiryMonitor>().RunOnceAsync(default);

    private async Task<List<OutgoingMail>> RemindersAsync(string address) =>
        [.. (await stack.MailToAsync(address)).Where(m => m.Subject.Contains("secrets or certificates", StringComparison.Ordinal))];

    private async Task<Guid> CreateAppAsync(string cookie, string name)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name, kind = "confidential", redirectUris = new[] { "https://robot.example/cb" }, scopes = new[] { "openid" } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
    }

    private async Task EndsInAsync(Guid app, int days)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters().Where(a => a.Id == app)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.SecretExpiresAt, DateTimeOffset.UtcNow.AddDays(days)));
    }
}
