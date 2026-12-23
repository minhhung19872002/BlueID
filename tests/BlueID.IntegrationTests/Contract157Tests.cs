using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.57 (docs/05 8.7, 13.31; docs/00 D135), B-49 of BlueAdmin: the organisation's own process for licence requests.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract157Tests(StackFixture stack)
{
    private const string Sku = "drive.standard";
    private const string Mine = "/me/v1/license-requests";
    private const string Admin = "/admin/v1/license-requests";
    private const string Policy = "/admin/v1/policies/license-requests";

    [Fact]
    public async Task People_read_the_organisations_message_instead_of_asking_and_waiting_requests_are_still_decided()
    {
        var t = await TenantAsync();
        await SubscribeAsync(t, 5, null);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        var (annCookie, bobCookie) = (await stack.CookieOfAsync(ann.UserPrincipalName), await stack.CookieOfAsync(bob.UserPrincipalName));
        await OkAsync(annCookie, HttpMethod.Post, Mine, new { sku = Sku, reason = "Before" });
        (await OwnAsync(bobCookie)).ValueKind.Should().Be(JsonValueKind.Null);

        const string link = "https://help.example.com/licences";
        await OkAsync(admin, HttpMethod.Put, Policy, new { ownProcess = true, message = " Write to the help desk\r\nor call 100 ", url = link });
        (await SkusAsync(bobCookie)).Should().BeEmpty();
        (await OwnAsync(bobCookie)).GetProperty("message").GetString().Should().Be("Write to the help desk\nor call 100");
        (await OwnAsync(bobCookie)).GetProperty("url").GetString().Should().Be(link);
        (await CodeAsync(bobCookie, HttpMethod.Post, Mine, new { sku = Sku, reason = "x" })).Should().Be((HttpStatusCode.UnprocessableEntity, "license_requests_own_process", null));
        (await CodeAsync(annCookie, HttpMethod.Post, Mine, new { sku = Sku, reason = "new words" })).Code.Should().Be("license_requests_own_process");
        (await OwnAsync(annCookie)).ValueKind.Should().Be(JsonValueKind.Null, "her request waits: nothing else to ask for");

        var request = (await RequestsAsync(admin, "PENDING")).Should().ContainSingle().Subject;
        request.GetProperty("reason").GetString().Should().Be("Before");
        await OkAsync(admin, HttpMethod.Post, $"{Admin}/{request.GetProperty("id").GetGuid()}/approve", new { });
        (await HasAsync(ann.Id)).Should().BeTrue();

        // Off again: the text is kept for the next time.
        await OkAsync(admin, HttpMethod.Put, Policy, new { ownProcess = false, message = "Write to the help desk", url = link });
        (await stack.ApiAsync(admin, HttpMethod.Get, Policy)).Body.GetProperty("data").GetProperty("message").GetString().Should().Be("Write to the help desk");
        (await SkusAsync(bobCookie)).Should().Equal(Sku);
        await OkAsync(bobCookie, HttpMethod.Post, Mine, new { sku = Sku, reason = "After" });
    }

    [Fact]
    public async Task The_message_is_required_the_link_is_https_and_only_policy_administrators_change_it()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var untouched = (await stack.ApiAsync(admin, HttpMethod.Get, Policy)).Body.GetProperty("data");
        untouched.GetProperty("ownProcess").GetBoolean().Should().BeFalse();
        (await CodeAsync(admin, HttpMethod.Put, Policy, new { ownProcess = true, message = " " })).Should().Be((HttpStatusCode.BadRequest, "license_request_policy_message_invalid", "message"));
        (await CodeAsync(admin, HttpMethod.Put, Policy, new { ownProcess = true, message = new string('a', 1001) })).Code.Should().Be("license_request_policy_message_invalid");
        foreach (var url in new[] { "http://help.example.com", "javascript:alert(1)", "help.example.com", "https://user:pw@help.example.com" })
        {
            (await CodeAsync(admin, HttpMethod.Put, Policy, new { ownProcess = true, message = "m", url })).Should().Be((HttpStatusCode.BadRequest, "license_request_policy_url_invalid", "url"));
        }

        var ann = await stack.CookieOfAsync((await PersonAsync(t, "ann")).UserPrincipalName);
        (await stack.ApiAsync(ann, HttpMethod.Put, Policy, new { ownProcess = true, message = "m" })).Status.Should().Be(HttpStatusCode.Forbidden);
        // Two administrators at once: one row, no error.
        var both = await Task.WhenAll(Enumerable.Range(0, 3).Select(i => stack.ApiAsync(admin, HttpMethod.Put, Policy, new { ownProcess = true, message = "m" + i })));
        both.Should().OnlyContain(r => r.Status == HttpStatusCode.OK);
    }

    private async Task<JsonElement> OwnAsync(string cookie) => (await stack.ApiAsync(cookie, HttpMethod.Get, Mine)).Body.GetProperty("data").GetProperty("ownProcess").Clone();

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private async Task<List<string>> SkusAsync(string cookie) =>
        (await stack.ApiAsync(cookie, HttpMethod.Get, Mine)).Body.GetProperty("data").GetProperty("requestable").EnumerateArray().Select(r => r.GetProperty("sku").GetString()!).ToList();

    private async Task<List<JsonElement>> RequestsAsync(string cookie, string status) =>
        (await stack.ApiAsync(cookie, HttpMethod.Get, $"{Admin}?status={status}")).Body.GetProperty("data").EnumerateArray().Select(e => e.Clone()).ToList();

    private async Task<bool> HasAsync(Guid user)
    {
        await using var scope = stack.WebScope();
        return (await scope.ServiceProvider.GetRequiredService<Licensing>().EffectiveAsync([user], default))[user].Contains(Sku);
    }

    private async Task SubscribeAsync(TestTenant t, int seats, DateTimeOffset? validTo)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetSubscriptionAsync(t.Id, Sku, seats, validTo, Actor.System, default);
    }

    private async Task OkAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, response.ToString());
    }

    private async Task<(HttpStatusCode Status, string? Code, string? Field)> CodeAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        var error = response.GetProperty("errors")[0];
        return (status, error.GetProperty("code").GetString(), error.GetProperty("field").GetString());
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c157-" + Guid.NewGuid().ToString("N")[..8];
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
