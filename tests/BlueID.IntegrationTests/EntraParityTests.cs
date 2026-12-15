using System.Net;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Rows of the Microsoft Entra ID comparison (docs/13) that BlueID closed after the comparison.</summary>
[Collection(StackCollection.Name)]
public sealed class EntraParityTests(StackFixture stack)
{
    private async Task<BlueID.Domain.User> PersonAsync(string local)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var tenant = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@bluemail.test").Select(u => u.TenantId).SingleAsync();
        return await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>().CreateUserAsync(tenant,
            new BlueID.Application.Directory.NewUser($"{local}.{Guid.NewGuid().ToString("N")[..6]}@bluemail.test", "Parity " + local, Password: StackFixture.UserPassword),
            BlueID.Application.Directory.Actor.System, default);
    }

    [Fact]
    public async Task This_wasnt_me_ends_the_other_sessions_and_tells_the_administrators()
    {
        // docs/13 row 2c (Entra My Sign-ins "This wasn't me").
        var person = await PersonAsync("notme");
        var stranger = await PersonAsync("notme.other");
        var thief = await stack.CookieOfAsync(person.UserPrincipalName);
        var owner = await stack.CookieOfAsync(person.UserPrincipalName);
        var (_, list) = await stack.ApiAsync(owner, HttpMethod.Get, "/me/v1/sign-ins?top=5");
        var signIn = list.GetProperty("data")[0].GetProperty("id").GetInt64();

        // Someone else's sign-in is not mine to report.
        var otherCookie = await stack.CookieOfAsync(stranger.UserPrincipalName);
        (await stack.ApiAsync(otherCookie, HttpMethod.Post, $"/me/v1/sign-ins/{signIn}/report")).Status.Should().Be(HttpStatusCode.NotFound);

        var (status, body) = await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/sign-ins/{signIn}/report");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("sessionsEnded").GetInt32().Should().BeGreaterThanOrEqualTo(1);
        body.GetProperty("data").GetProperty("passwordChangeUrl").GetString().Should().StartWith("/password/change");
        (await stack.ApiAsync(thief, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized, "the other session ended at once");
        (await stack.ApiAsync(owner, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK, "the session that reported stays");

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        (await db.AuditLogs.IgnoreQueryFilters().AnyAsync(a => a.TenantId == person.TenantId && a.Action == "user.sign_in_reported" && a.EntityId == person.Id.ToString("D")))
            .Should().BeTrue("the administrators see the report in the audit log");
    }

    [Fact]
    public async Task Administrators_see_and_forget_the_devices_a_person_signed_in_from()
    {
        // docs/13 rows 2d, 6c (contract 1.40).
        var person = await PersonAsync("devices");
        using (var b = new Browser(stack))
        {
            await b.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
            b.Session.Should().NotBeNull();
        }

        var admin = await stack.CookieOfAsync("admin@bluemail.test");
        var (status, list) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices");
        status.Should().Be(HttpStatusCode.OK, list.ToString());
        var devices = list.GetProperty("data").EnumerateArray().ToList();
        devices.Should().ContainSingle();
        var deviceId = devices[0].GetProperty("id").GetGuid();

        var plain = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(plain, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Status.Should().Be(HttpStatusCode.Forbidden, "people are not their own helpdesk here");
        await new DirectoryWorld(stack).TenantAsync();
        var foreignAdmin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        (await stack.ApiAsync(foreignAdmin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Status.Should().Be(HttpStatusCode.NotFound, "another tenant's person");

        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}/devices/{deviceId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Body.GetProperty("data").EnumerateArray()
            .Select(d => d.GetProperty("id").GetGuid()).Should().NotContain(deviceId, "the forgotten device is gone (the person's own later sign-in added another)");
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}/devices/{deviceId}")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task The_organisations_banned_words_refuse_passwords_and_older_clients_keep_the_list()
    {
        // docs/13 row 4e, docs/00 D87 (contract 1.40). A tenant of its own: the policy changes here.
        var slug = "ban-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        var (_, policy) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/password");
        var p = policy.GetProperty("data");
        p.GetProperty("bannedWords").GetArrayLength().Should().Be(0);
        object Body(object? bannedWords) => bannedWords is null
            ? new { minLength = p.GetProperty("minLength").GetInt32(), requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5 }
            : new { minLength = p.GetProperty("minLength").GetInt32(), requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5, bannedWords };

        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(new[] { "abc" }))).Status.Should().Be(HttpStatusCode.BadRequest);
        var (saved, savedBody) = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(new[] { "Lanternfish", "Copperhold" }));
        saved.Should().Be(HttpStatusCode.OK, savedBody.ToString());

        var refused = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-L4ntern-fish-2026", mustChange = false });
        refused.Status.Should().Be(HttpStatusCode.BadRequest);
        refused.Body.ToString().Should().Contain("password_banned_word");
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-Harbour-Kettle-2026", mustChange = false }))
            .Status.Should().Be(HttpStatusCode.OK);

        // A client that does not know the field (BlueAdmin before 1.40) keeps the list.
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(null))).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/password")).Body.GetProperty("data").GetProperty("bannedWords")
            .EnumerateArray().Select(x => x.GetString()).Should().Equal("Lanternfish", "Copperhold");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(Array.Empty<string>()))).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-L4ntern-fish-2026", mustChange = false }))
            .Status.Should().Be(HttpStatusCode.OK);
    }
}
