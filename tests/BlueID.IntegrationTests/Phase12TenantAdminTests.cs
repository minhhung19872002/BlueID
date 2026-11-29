using System.Net;
using System.Text.RegularExpressions;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Tenant administration by platform operators (docs/00 D38–D41): the wizard, the detail page, support sign-in, the end of a tenant.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12TenantAdminTests(StackFixture stack)
{
    /// <summary>A platform operator of its own (the seeded platform administrator must change its password first).</summary>
    internal static async Task<(string Cookie, string Upn)> OperatorAsync(StackFixture stack)
    {
        var upn = "op-" + Guid.NewGuid().ToString("N")[..8] + "@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var platform = await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Type == TenantType.Platform);
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Platform Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(platform.Id, op.Id, BlueID.Application.Security.AdminRoles.PlatformAdmin, Actor.System, default);
        }

        return (await stack.CookieOfAsync(upn), upn);
    }

    [Fact]
    public async Task The_wizard_creates_a_tenant_whose_first_administrator_chooses_a_password_from_the_mail_and_signs_in()
    {
        var (op, _) = await OperatorAsync(stack);
        var slug = "wiz" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var contact = "owner." + slug + "@contact.example";
        object Body(string? region = null, string? contactMail = null) => new
        {
            name = "Wizard Org", slug, domain, defaultLocale = "vi", defaultTimeZone = "Asia/Ho_Chi_Minh", dataRegion = region,
            adminUserPrincipalName = "admin@" + slug + ".platform.test", adminDisplayName = "Quản Trị Viên", adminContactEmail = contactMail, domainVerified = false,
        };

        // Refusals first: a region this deployment does not serve, no password and nowhere to send the invitation.
        var (badRegion, badRegionBody) = await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", Body("mars-1", contact));
        badRegion.Should().Be(HttpStatusCode.BadRequest);
        badRegionBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("data_region_unsupported");
        var (noContact, noContactBody) = await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", Body());
        noContact.Should().Be(HttpStatusCode.BadRequest);
        noContactBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("tenant_admin_contact_required");

        var (created, body) = await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", Body("default", contact));
        created.Should().Be(HttpStatusCode.Created, body.ToString());
        var data = body.GetProperty("data");
        data.GetProperty("dataRegion").GetString().Should().Be("default");
        data.GetProperty("invitationSentTo").GetString().Should().Be(contact);
        var txt = data.GetProperty("domainVerification");
        txt.GetProperty("verified").GetBoolean().Should().BeFalse("the wizard leaves the proof to DNS");
        txt.GetProperty("txtName").GetString().Should().Be(domain);
        txt.GetProperty("txtValue").GetString().Should().StartWith("blueid-verify=");
        // The initial domain under the platform's domain is verified at once: the first administrator signs in there.
        data.GetProperty("domains").EnumerateArray().Select(d => d.GetString()).Should().BeEquivalentTo([domain, slug + ".platform.test"]);

        // The invitation reaches the contact address; the link sets the first password under the tenant's policy.
        var mail = (await stack.MailToAsync(contact)).Single();
        mail.Body.Should().Contain("admin@" + slug + ".platform.test");
        var link = Regex.Match(mail.Body, @"http://id\.test(/password/reset\?token=[A-Za-z0-9_-]+)").Groups[1].Value;
        link.Should().NotBeEmpty();
        using var b = new Browser(stack);
        await b.GetAsync(link + "&ui_locales=en");
        var token = b.Hidden("token");
        const string chosen = "Copper-Lantern-Harbour-29";
        await b.PostAsync("/password/reset?handler=Password&ui_locales=en", ("token", token), ("NewPassword", chosen), ("ConfirmPassword", chosen));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);

        // The first administrator signs in and administers the new tenant.
        var signIn = await stack.SignInAsync("admin@" + slug + ".platform.test", chosen);
        signIn.Cookie.Should().NotBeNull(signIn.Body);
        var (me, meBody) = await stack.ApiAsync(signIn.Cookie!, HttpMethod.Get, "/admin/v1/tenant");
        me.Should().Be(HttpStatusCode.OK, meBody.ToString());
        meBody.GetProperty("data").GetProperty("name").GetString().Should().Be("Wizard Org");
    }
}
