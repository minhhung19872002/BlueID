using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.30 (docs/05 8.3, 8.4, 8.7, 12; docs/00 D69): pronouns and name pronunciation behind a tenant policy (BlueAdmin B-24), the
/// organisation's helpdesk contact and data region (B-25).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract130Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/profile-fields";

    [Fact]
    public async Task The_fields_are_off_until_the_tenant_turns_them_on_and_the_policy_has_an_ETag()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "lan");

        var (status, etag0, current) = await RawAsync(admin, HttpMethod.Get, Policy);
        status.Should().Be(HttpStatusCode.OK, current.ToString());
        current.GetProperty("data").GetProperty("pronouns").GetBoolean().Should().BeFalse();
        current.GetProperty("data").GetProperty("namePronunciation").GetBoolean().Should().BeFalse();

        // Off: refused, and not shown.
        (await FieldAsync(admin, $"/admin/v1/users/{person.Id}", new { pronouns = "chị" })).Should().Be(("pronouns", "profile_field_disabled"));
        var (_, user) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}");
        user.GetProperty("data").GetProperty("pronouns").ValueKind.Should().Be(JsonValueKind.Null);

        var (putStatus, etag1, put) = await RawAsync(admin, HttpMethod.Put, Policy, new { pronouns = true, namePronunciation = false }, etag0);
        putStatus.Should().Be(HttpStatusCode.OK, put.ToString());
        etag1.Should().NotBeNull().And.NotBe(etag0);
        (await RawAsync(admin, HttpMethod.Get, Policy)).ETag.Should().Be(etag1);
        (await RawAsync(admin, HttpMethod.Put, Policy, new { pronouns = true, namePronunciation = true }, etag0)).Status.Should().Be(HttpStatusCode.PreconditionFailed);

        // On: the administrator sets it, it shows; the other field is still refused; too long is refused.
        var (patchStatus, patched) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/users/{person.Id}", new { pronouns = "chị" });
        patchStatus.Should().Be(HttpStatusCode.OK, patched.ToString());
        patched.GetProperty("data").GetProperty("pronouns").GetString().Should().Be("chị");
        (await FieldAsync(admin, $"/admin/v1/users/{person.Id}", new { namePronunciation = "Lan" })).Should().Be(("namePronunciation", "profile_field_disabled"));
        (await FieldAsync(admin, $"/admin/v1/users/{person.Id}", new { pronouns = new string('x', 41) })).Should().Be(("pronouns", "profile_field_too_long"));
        var updated = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == person.Id && e.EventType == "user.updated")
            .Select(e => e.Payload).ToListAsync());
        updated.Should().Contain(p => p.Contains("pronouns"));
    }

    [Fact]
    public async Task A_person_edits_their_own_fields_and_turning_a_field_off_erases_it_for_everyone()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "minh");
        (await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { pronouns = true, namePronunciation = true })).Status.Should().Be(HttpStatusCode.OK);

        var self = await stack.CookieOfAsync(person.UserPrincipalName);
        var (meStatus, me) = await stack.ApiAsync(self, HttpMethod.Get, "/me/v1");
        meStatus.Should().Be(HttpStatusCode.OK, me.ToString());
        me.GetProperty("data").GetProperty("profileFields").GetProperty("namePronunciation").GetBoolean().Should().BeTrue();
        var (setStatus, set) = await stack.ApiAsync(self, HttpMethod.Patch, "/me/v1/settings", new { pronouns = "anh", namePronunciation = "Minh (min)" });
        setStatus.Should().Be(HttpStatusCode.OK, set.ToString());
        set.GetProperty("data").GetProperty("namePronunciation").GetString().Should().Be("Minh (min)");

        // Products see them in the directory.
        var dto = await ScopeAsync(s => s.GetRequiredService<DirectoryQueries>().UserDtoAsync(
            s.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking().Single(u => u.Id == person.Id), default));
        dto.Pronouns.Should().Be("anh");
        dto.NamePronunciation.Should().Be("Minh (min)");

        // Off: the stored value is erased (not only hidden), with user.updated naming the field; the other field stays.
        var before = await DbAsync(db => db.Outbox.IgnoreQueryFilters().CountAsync(e => e.SubjectId == person.Id && e.EventType == "user.updated"));
        (await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { pronouns = false, namePronunciation = true })).Status.Should().Be(HttpStatusCode.OK);
        var row = await DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == person.Id));
        row.Pronouns.Should().BeNull();
        row.NamePronunciation.Should().Be("Minh (min)");
        var events = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == person.Id && e.EventType == "user.updated")
            .OrderBy(e => e.Id).Select(e => e.Payload).ToListAsync());
        events.Should().HaveCount(before + 1);
        JsonDocument.Parse(events[^1]).RootElement.GetProperty("changed").EnumerateArray().Select(x => x.GetString()).Should().Equal("pronouns");

        // Turned back on, it starts empty.
        (await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { pronouns = true, namePronunciation = true })).Status.Should().Be(HttpStatusCode.OK);
        var (_, again) = await stack.ApiAsync(self, HttpMethod.Get, "/me/v1");
        again.GetProperty("data").GetProperty("user").GetProperty("pronouns").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task The_helpdesk_contact_is_kept_when_a_profile_without_it_is_saved_and_products_read_it()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var helpdesk = new { title = "Phòng CNTT", phone = "+84 24 1234 5678", email = "it@" + t.Domain, url = "https://it." + t.Domain };
        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { profile = new { city = "Hà Nội", helpdesk } });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var data = body.GetProperty("data");
        data.GetProperty("profile").GetProperty("helpdesk").GetProperty("url").GetString().Should().Be(helpdesk.url);
        data.GetProperty("dataRegion").GetString().Should().NotBeNullOrEmpty();

        // A client before 1.30 saves the address only: the contact stays.
        (await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { profile = new { city = "Huế" } })).Status.Should().Be(HttpStatusCode.OK);
        var (_, read) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/tenant");
        read.GetProperty("data").GetProperty("profile").GetProperty("city").GetString().Should().Be("Huế");
        read.GetProperty("data").GetProperty("profile").GetProperty("helpdesk").GetProperty("title").GetString().Should().Be("Phòng CNTT");

        // Products: /directory/v1/tenant.
        var info = await ScopeAsync(s => s.GetRequiredService<DirectoryQueries>().TenantAsync(t.Id, default));
        info.Helpdesk.Should().Be(new HelpdeskContact("Phòng CNTT", "+84 24 1234 5678", "it@" + t.Domain, "https://it." + t.Domain));

        // Plain http and other schemes are refused; {} clears.
        foreach (var bad in new[] { "http://it.example.vn", "javascript:alert(1)", "it.example.vn" })
        {
            (await FieldAsync(admin, "/admin/v1/tenant", new { profile = new { helpdesk = new { url = bad } } }))
                .Should().Be(("profile.helpdesk.url", "profile_url_invalid"), bad);
        }

        (await FieldAsync(admin, "/admin/v1/tenant", new { profile = new { helpdesk = new { email = "nope" } } })).Should().Be(("profile.helpdesk.email", "email_invalid"));
        (await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { profile = new { helpdesk = new { } } })).Status.Should().Be(HttpStatusCode.OK);
        (await ScopeAsync(s => s.GetRequiredService<DirectoryQueries>().TenantAsync(t.Id, default))).Helpdesk.Should().BeNull();
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c130-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var id = await ScopeAsync(async s =>
        {
            var w = s.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return tenant.Id;
        });
        return new TestTenant(id, domain, admin);
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        ScopeAsync(s => s.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain,
            "Person " + local, Password: StackFixture.UserPassword), Actor.System, default));

    private async Task<(string? Field, string? Code)> FieldAsync(string cookie, string path, object body)
    {
        var (status, response) = await stack.ApiAsync(cookie, HttpMethod.Patch, path, body);
        status.Should().Be(HttpStatusCode.BadRequest, response.ToString());
        var e = response.GetProperty("errors")[0];
        return (e.GetProperty("field").GetString(), e.GetProperty("code").GetString());
    }

    private async Task<(HttpStatusCode Status, string? ETag, JsonElement Body)> RawAsync(string cookie, HttpMethod method, string path, object? body = null,
        string? ifMatch = null)
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Cookie", cookie);
        req.Headers.Add("X-BlueID-CSRF", "1");
        if (ifMatch is not null)
        {
            req.Headers.TryAddWithoutValidation("If-Match", ifMatch);
        }

        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        using var res = await c.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, res.Headers.ETag?.ToString(), text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
    }

    private async Task<T> ScopeAsync<T>(Func<IServiceProvider, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider);
    }

    private Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work) => ScopeAsync(s => work(s.GetRequiredService<BlueIdDbContext>()));
}
