using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.46 (docs/05 8.7, docs/00 D124, BlueAdmin B-38): a person asks for a licence and an administrator decides.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract146Tests(StackFixture stack)
{
    private const string Sku = "drive.standard";
    private const string Mine = "/me/v1/license-requests";
    private const string Admin = "/admin/v1/license-requests";

    [Fact]
    public async Task A_person_asks_the_administrator_approves_and_the_licence_is_there()
    {
        var t = await TenantAsync();
        await SubscribeAsync(t, 1, null);
        var admin = await stack.CookieOfAsync(t.Admin);
        var ann = await PersonAsync(t, "ann");
        var me = await stack.CookieOfAsync(ann.UserPrincipalName);
        (await SkusAsync(me)).Should().Equal(Sku);
        (await CodeAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = " " })).Should().Be((HttpStatusCode.BadRequest, "license_request_reason_invalid", "reason"));
        (await CodeAsync(me, HttpMethod.Post, Mine, new { sku = "mail.standard", reason = "x" })).Should().Be((HttpStatusCode.UnprocessableEntity, "license_not_requestable", null));

        await OkAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "First words" });
        await OkAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "Project files" });
        (await SkusAsync(me)).Should().BeEmpty("a request is waiting");
        (await stack.MailToAsync(t.Admin)).Count(m => m.Subject.Contains("asks for a licence: " + Sku, StringComparison.Ordinal)).Should().Be(1, "asking again only updates the request");

        var request = (await RequestsAsync(admin, "PENDING")).Should().ContainSingle().Subject;
        request.GetProperty("reason").GetString().Should().Be("Project files");
        request.GetProperty("userPrincipalName").GetString().Should().Be(ann.UserPrincipalName);
        var id = request.GetProperty("id").GetGuid();
        (await stack.ApiAsync(me, HttpMethod.Get, Admin)).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(me, HttpMethod.Post, $"{Admin}/{id}/approve", new { })).Status.Should().Be(HttpStatusCode.Forbidden);

        var (status, decided) = await stack.ApiAsync(admin, HttpMethod.Post, $"{Admin}/{id}/approve", new { message = "Welcome aboard" });
        status.Should().Be(HttpStatusCode.OK, decided.ToString());
        decided.GetProperty("data").GetProperty("status").GetString().Should().Be("APPROVED");
        (await HasAsync(ann.Id)).Should().BeTrue();
        (await stack.MailToAsync(ann.Mail!)).Should().Contain(m => m.Subject.Contains("You now have the licence", StringComparison.Ordinal));
        var (_, after) = await stack.ApiAsync(me, HttpMethod.Get, Mine);
        after.GetProperty("data").GetProperty("requests")[0].GetProperty("decisionMessage").GetString().Should().Be("Welcome aboard");
        (await CodeAsync(admin, HttpMethod.Post, $"{Admin}/{id}/deny", new { })).Should().Be((HttpStatusCode.Conflict, "license_request_decided", null));
        (await CodeAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "again" })).Should().Be((HttpStatusCode.Conflict, "license_already_assigned", null));
        (await CodeAsync(admin, HttpMethod.Post, $"{Admin}/{Guid.NewGuid()}/approve", new { })).Should().Be((HttpStatusCode.NotFound, "license_request_not_found", null));
    }

    [Fact]
    public async Task Without_a_seat_the_request_keeps_waiting_and_a_denied_person_may_ask_again()
    {
        var t = await TenantAsync();
        await SubscribeAsync(t, 1, null);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{ann.Id}/licenses", new { sku = Sku });
        var me = await stack.CookieOfAsync(bob.UserPrincipalName);
        await OkAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "Need it" });
        var id = (await RequestsAsync(admin, "PENDING"))[0].GetProperty("id").GetGuid();
        (await CodeAsync(admin, HttpMethod.Post, $"{Admin}/{id}/approve", new { })).Code.Should().Be("license_seats_exhausted");
        (await RequestsAsync(admin, "PENDING")).Should().ContainSingle();
        (await HasAsync(bob.Id)).Should().BeFalse();

        await OkAsync(admin, HttpMethod.Post, $"{Admin}/{id}/deny", new { message = "No seat this month" });
        (await stack.MailToAsync(bob.Mail!)).Should().Contain(m => m.Subject.Contains("was not approved", StringComparison.Ordinal));
        (await RequestsAsync(admin, "DENIED")).Should().ContainSingle();
        await OkAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "A month later" });

        // The person got it another way meanwhile: approved, no second assignment.
        await SubscribeAsync(t, 5, null);
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{bob.Id}/licenses", new { sku = Sku });
        var second = (await RequestsAsync(admin, "PENDING"))[0].GetProperty("id").GetGuid();
        await OkAsync(admin, HttpMethod.Post, $"{Admin}/{second}/approve", new { });
        (await CodeAsync(admin, HttpMethod.Get, Admin + "?status=MAYBE", null)).Code.Should().Be("status_invalid");

        var other = await TenantAsync();
        var stranger = await stack.CookieOfAsync(other.Admin);
        (await RequestsAsync(stranger, "")).Should().BeEmpty();
        (await stack.ApiAsync(stranger, HttpMethod.Post, $"{Admin}/{second}/deny", new { })).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Two_requests_or_two_decisions_at_once_count_once()
    {
        var t = await TenantAsync();
        await SubscribeAsync(t, 5, null);
        var admin = await stack.CookieOfAsync(t.Admin);
        var me = await stack.CookieOfAsync((await PersonAsync(t, "ann")).UserPrincipalName);
        var asked = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => stack.ApiAsync(me, HttpMethod.Post, Mine, new { sku = Sku, reason = "r" + i })));
        asked.Should().Contain(r => r.Status == HttpStatusCode.OK).And.OnlyContain(r => r.Status == HttpStatusCode.OK || r.Status == HttpStatusCode.Conflict);
        var id = (await RequestsAsync(admin, "PENDING")).Should().ContainSingle().Subject.GetProperty("id").GetGuid();
        var decided = await Task.WhenAll(new[] { "approve", "deny", "approve" }.Select(d => stack.ApiAsync(admin, HttpMethod.Post, $"{Admin}/{id}/{d}", new { })));
        decided.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
        decided.Count(r => r.Status == HttpStatusCode.Conflict).Should().Be(2);
    }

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
        var slug = "c146-" + Guid.NewGuid().ToString("N")[..8];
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
