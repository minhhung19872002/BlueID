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
}
