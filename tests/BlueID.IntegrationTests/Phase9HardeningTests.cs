using System.Net;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Tests.Shared;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of inbound federation (2026-11-30, BUG-083..085).</summary>
public sealed partial class Phase9Tests
{
    [Fact]
    public async Task Neither_a_passkey_nor_an_app_password_signs_in_a_person_of_a_federated_domain()
    {
        var tenant = await TenantAsync();
        var local = "passkey." + Guid.NewGuid().ToString("N")[..6];
        User user;
        await using (var scope = stack.WebScope())
        {
            user = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(tenant,
                new NewUser(local + "@" + AdminDomain, "Passkey Person", Password: StackFixture.UserPassword), Actor.System, default);
        }

        // Enrolled while the domain still used BlueID credentials: a passkey and an app password.
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        using var key = new SoftAuthenticator();
        var (_, opt) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys/options");
        var (cd, att) = key.Register("id.test", "http://id.test", SoftAuthenticator.ChallengeOf(opt.GetProperty("data").GetProperty("publicKey")));
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys", new
        {
            state = opt.GetProperty("data").GetProperty("state").GetString(), credential = JsonDocument.Parse(key.RegistrationJson(cd, att)).RootElement, name = "Laptop",
        })).Status.Should().Be(HttpStatusCode.OK);
        string appPassword;
        Guid resource;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            resource = await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.Id).FirstAsync();
            appPassword = (await scope.ServiceProvider.GetRequiredService<AppPasswords>().CreateAsync(user, resource, "Mail client", Actor.System, default)).Password;
            // The person's name moves into the domain the organisation's IdP serves.
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RenameUserAsync(tenant, user.Id, local + "@" + SamlDomain, Actor.System, default);
        }

        using var b = new Browser(stack);
        await b.GetAsync("/login?ui_locales=en");
        var o = await b.GetJsonAsync("/login?handler=PasskeyOptions");
        var (acd, aad, sig) = key.Assert("id.test", "http://id.test", SoftAuthenticator.ChallengeOf(o.GetProperty("publicKey")));
        await b.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o.GetProperty("state").GetString()),
            ("Credential", key.AssertionJson(acd, aad, sig, user.Id.ToByteArray(bigEndian: true))));
        b.Session.Should().BeNull("only the IdP signs in a federated domain, where the organisation switches people off (BUG-083)");

        await using var check = stack.WebScope();
        var result = await check.ServiceProvider.GetRequiredService<AppPasswords>().VerifyAsync(local + "@" + SamlDomain, appPassword, "203.0.113.9", resource, default);
        result.Valid.Should().BeFalse();
        result.Reason.Should().Be("federated_domain");
    }

    [Fact]
    public async Task A_linked_identity_signs_in_only_while_its_domain_still_goes_to_that_provider()
    {
        var tenant = await TenantAsync();
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var local = "moved." + Guid.NewGuid().ToString("N")[..6];
        var user = await w.CreateUserAsync(tenant, new NewUser(local + "@" + SamlDomain, "Moved Person"), Actor.System, default);
        await w.LinkFederatedIdentityAsync(tenant, _saml, "moved-subject-" + local, user.Id, Actor.System, default);
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var provider = await db.IdentityProviders.IgnoreQueryFilters().AsNoTracking().SingleAsync(p => p.Id == _saml);
        var fed = scope.ServiceProvider.GetRequiredService<FederatedSignIn>();
        var identity = new ExternalIdentity("moved-subject-" + local, _ => null, false);
        (await fed.ResolveAsync(provider, identity, default)).Id.Should().Be(user.Id);

        // Renamed into a domain this provider does not serve: the old link no longer speaks for the person (BUG-084).
        await w.RenameUserAsync(tenant, user.Id, local + "@" + AdminDomain, Actor.System, default);
        var again = () => fed.ResolveAsync(provider, identity, default);
        (await again.Should().ThrowAsync<FederationException>()).Which.Code.Should().Be("federated_domain_mismatch");
    }

    [Fact]
    public async Task A_person_of_a_federated_domain_gets_no_password_reset_mail()
    {
        var tenant = await TenantAsync();
        var local = "reset." + Guid.NewGuid().ToString("N")[..6];
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.CreateUserAsync(tenant, new NewUser(local + "@" + SamlDomain, "Reset Person"), Actor.System, default);
            await w.CreateUserAsync(tenant, new NewUser(local + "@" + AdminDomain, "Control Person", Password: StackFixture.UserPassword), Actor.System, default);
            var reset = scope.ServiceProvider.GetRequiredService<PasswordResetService>();
            // BUG-093: the password lives at the organisation's IdP; a BlueID password would wait for the IdP to be switched off.
            await reset.RequestAsync(local + "@" + SamlDomain, default);
            await reset.RequestAsync(local + "@" + AdminDomain, default);
        }

        (await stack.MailToAsync(local + "@" + SamlDomain)).Should().BeEmpty();
        (await stack.MailToAsync(local + "@" + AdminDomain)).Should().NotBeEmpty("control: a domain that keeps BlueID passwords gets the mail");
    }
}
