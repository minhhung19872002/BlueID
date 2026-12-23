using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.58 (docs/05 8.7, docs/00 D136, docs/13 row 13h): reports of application use and authentication methods.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract158Tests(StackFixture stack)
{
    private const string Usage = "/admin/v1/reports/application-usage";
    private const string Methods = "/admin/v1/reports/authentication-methods";

    [Fact]
    public async Task Opening_an_application_shows_in_its_use_once_per_person_and_own_unused_ones_are_listed()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        (await UsageAsync(admin)).Should().NotContain(a => a.GetProperty("clientId").GetString() == "t-spa");

        var ann = await PersonAsync(t, "ann");
        var bob = await PersonAsync(t, "bob");
        foreach (var person in new[] { ann, ann, bob })
        {
            // Without a refresh: opening the application is enough.
            (await oauth.SignInAndGetTokensAsync(await stack.CookieOfAsync(person.UserPrincipalName))).AccessToken.Should().NotBeNull();
        }

        var spa = (await UsageAsync(admin)).Single(a => a.GetProperty("clientId").GetString() == "t-spa");
        spa.GetProperty("people").GetInt32().Should().Be(2);
        spa.GetProperty("kind").GetString().Should().Be("oidc");
        spa.GetProperty("name").GetString().Should().NotBeNullOrEmpty();
        spa.GetProperty("lastUsedAt").ValueKind.Should().Be(JsonValueKind.String);
        spa.GetProperty("lastOwnUseAt").ValueKind.Should().Be(JsonValueKind.Null);

        // The person's own list keeps only the places they signed in.
        (await stack.ApiAsync(await stack.CookieOfAsync(ann.UserPrincipalName), HttpMethod.Get, "/me/v1/sign-ins?top=50")).Body.GetProperty("data").EnumerateArray()
            .Should().OnlyContain(r => r.GetProperty("application").ValueKind == JsonValueKind.Null);

        // Another organisation sees none of it, a member may not ask, and an old use falls out of the period.
        var other = await TenantAsync();
        (await UsageAsync(await stack.CookieOfAsync(other.Admin))).Should().NotContain(a => a.GetProperty("clientId").GetString() == "t-spa");
        (await stack.ApiAsync(await stack.CookieOfAsync(ann.UserPrincipalName), HttpMethod.Get, Usage)).Status.Should().Be(HttpStatusCode.Forbidden);
        await new DirectoryWorld(stack).DbAsync(async db => await db.Database.ExecuteSqlAsync(
            $"UPDATE auth.sign_in_logs SET occurred_at = occurred_at - interval '40 days' WHERE tenant_id = {t.Id} AND client_id = 't-spa'"));
        (await UsageAsync(admin)).Should().NotContain(a => a.GetProperty("clientId").GetString() == "t-spa");
        (await UsageAsync(admin, 90)).Should().Contain(a => a.GetProperty("clientId").GetString() == "t-spa");

        var (status, app) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", new { name = "Forgotten tool", kind = "public", redirectUris = new[] { "https://tool.example.com/cb" }, scopes = new[] { "openid" } });
        status.Should().Be(HttpStatusCode.Created, app.ToString());
        var idle = (await UsageAsync(admin)).Single(a => a.GetProperty("name").GetString() == "Forgotten tool");
        idle.GetProperty("people").GetInt32().Should().Be(0);
        idle.GetProperty("lastUsedAt").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task Members_are_counted_by_the_confirmed_methods_they_hold()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        var now = DateTimeOffset.UtcNow;
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            db.MfaMethods.AddRange(
                new MfaMethod { TenantId = t.Id, UserId = ann.Id, Type = MfaMethodType.Webauthn, IsPasskey = true, Name = "a", ConfirmedAt = now, LastUsedAt = now, CredentialId = Guid.NewGuid().ToByteArray() },
                new MfaMethod { TenantId = t.Id, UserId = ann.Id, Type = MfaMethodType.Webauthn, IsPasskey = true, Name = "b", ConfirmedAt = now, CredentialId = Guid.NewGuid().ToByteArray() },
                new MfaMethod { TenantId = t.Id, UserId = ann.Id, Type = MfaMethodType.Totp, Name = "c", ConfirmedAt = now, LastUsedAt = now.AddDays(-60) },
                new MfaMethod { TenantId = t.Id, UserId = bob.Id, Type = MfaMethodType.Totp, Name = "unfinished" },
                new MfaMethod { TenantId = t.Id, UserId = bob.Id, Type = MfaMethodType.RecoveryCodes, Name = "codes", ConfirmedAt = now });
            return await db.SaveChangesAsync();
        });

        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Get, Methods);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var report = body.GetProperty("data");
        var members = report.GetProperty("members").GetInt32();
        members.Should().Be(3);
        report.GetProperty("phishingResistant").GetInt32().Should().Be(1);
        report.GetProperty("none").GetInt32().Should().Be(2, "recovery codes and an unfinished enrolment are no second method");
        var rows = report.GetProperty("methods").EnumerateArray().ToDictionary(m => m.GetProperty("method").GetString()!, m => (m.GetProperty("people").GetInt32(), m.GetProperty("usedRecently").GetInt32()));
        rows.Should().BeEquivalentTo(new Dictionary<string, (int, int)>
        {
            ["PASSKEY"] = (1, 1), ["SECURITY_KEY"] = (0, 0), ["TOTP"] = (1, 0), ["EMAIL_OTP"] = (0, 0), ["RECOVERY_CODES"] = (1, 0),
        });
    }

    private async Task<List<JsonElement>> UsageAsync(string cookie, int days = 30)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, $"{Usage}?days={days}");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data").EnumerateArray().Select(e => e.Clone()).ToList();
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c158-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new TestTenant(tenant.Id, domain, admin);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
