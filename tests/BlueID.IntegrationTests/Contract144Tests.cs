using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.44 (docs/05 8.3, 8.7, docs/00 D122, BlueAdmin B-36): more than one address for a group with mail.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract144Tests(StackFixture stack)
{
    [Fact]
    public async Task A_group_gets_and_loses_aliases_and_the_mail_server_finds_it_by_each()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var mail = Address(t, "team");
        var alias = Address(t, "alias");
        var id = await GroupAsync(admin, "MAIL_SECURITY", mail);
        var path = $"/admin/v1/groups/{id}";
        (await AddressesAsync(admin, id)).Should().Equal((mail, "PRIMARY"));

        var (status, added) = await stack.ApiAsync(admin, HttpMethod.Post, path + "/aliases", new { address = alias });
        status.Should().Be(HttpStatusCode.OK, added.ToString());
        Addresses(added.GetProperty("data")).Should().Equal((mail, "PRIMARY"), (alias, "ALIAS"));
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/groups?top=100");
        Addresses(list.GetProperty("data").GetProperty("items").EnumerateArray().Single(g => g.GetProperty("id").GetGuid() == id)).Should().HaveCount(2);

        var byAlias = await ByAddressAsync(alias.ToUpperInvariant());
        byAlias.GetProperty("groupId").GetGuid().Should().Be(id);
        byAlias.GetProperty("primary").GetString().Should().Be(mail);
        byAlias.GetProperty("isAlias").GetBoolean().Should().BeTrue();
        (await ByAddressAsync(mail)).GetProperty("isAlias").GetBoolean().Should().BeFalse();

        (await CodeAsync(admin, HttpMethod.Delete, $"{path}/aliases/{mail}", null)).Should().Be((HttpStatusCode.UnprocessableEntity, "address_is_primary", null));
        await OkAsync(admin, HttpMethod.Delete, $"{path}/aliases/{alias.ToUpperInvariant()}", null);
        (await CodeAsync(admin, HttpMethod.Delete, $"{path}/aliases/{alias}", null)).Should().Be((HttpStatusCode.NotFound, "address_not_found", null));
        (await AddressesAsync(admin, id)).Should().Equal((mail, "PRIMARY"));

        (await ChangesAsync(id)).Should().Equal("addresses", "addresses");
    }

    [Fact]
    public async Task An_alias_belongs_to_one_owner_and_only_to_a_group_with_mail()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "holder");
        var mail = Address(t, "one");
        var alias = Address(t, "shared");
        var one = await GroupAsync(admin, "DISTRIBUTION", mail);
        var two = await GroupAsync(admin, "DISTRIBUTION", Address(t, "two"));
        var plain = await GroupAsync(admin, "SECURITY", null);
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{one}/aliases", new { address = alias });

        var taken = (HttpStatusCode.Conflict, "address_taken", (string?)null);
        foreach (var address in new[] { alias, mail, person.UserPrincipalName })
        {
            (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{two}/aliases", new { address })).Should().Be(taken);
        }

        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/aliases", new { address = alias })).Should().Be(taken);
        (await CodeAsync(admin, HttpMethod.Patch, $"/admin/v1/groups/{two}", new { mail = alias })).Should().Be((HttpStatusCode.Conflict, "group_mail_taken", null));
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{plain}/aliases", new { address = Address(t, "none") }))
            .Should().Be((HttpStatusCode.BadRequest, "group_mail_not_allowed", "address"));
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{one}/aliases", new { address = "team@not-ours.test" })).Code.Should().Be("domain_not_verified");
        (await AddressesAsync(admin, plain)).Should().BeEmpty();

        // Two administrators at the same moment: one of them gets the address.
        var race = Address(t, "race");
        var results = await Task.WhenAll(new[] { one, two }.Select(g => stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{g}/aliases", new { address = race })));
        results.Select(r => r.Status).Should().BeEquivalentTo([HttpStatusCode.OK, HttpStatusCode.Conflict]);

        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/groups/{one}/aliases", new { address = Address(t, "no") })).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Changing_the_primary_address_keeps_aliases_and_deleting_gives_all_back_on_restore()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (first, second, a1, a2) = (Address(t, "first"), Address(t, "second"), Address(t, "alias1"), Address(t, "alias2"));
        var id = await GroupAsync(admin, "MAIL_SECURITY", first);
        var path = $"/admin/v1/groups/{id}";
        await OkAsync(admin, HttpMethod.Post, path + "/aliases", new { address = a1 });
        await OkAsync(admin, HttpMethod.Post, path + "/aliases", new { address = a2 });

        await OkAsync(admin, HttpMethod.Patch, path, new { mail = second });
        (await AddressesAsync(admin, id)).Should().Equal((second, "PRIMARY"), (a1, "ALIAS"), (a2, "ALIAS"));
        await OkAsync(admin, HttpMethod.Patch, path, new { mail = a1 });
        (await AddressesAsync(admin, id)).Should().Equal((a1, "PRIMARY"), (a2, "ALIAS"));
        // Given-up primary addresses are free; the group can take one back as an alias.
        await OkAsync(admin, HttpMethod.Post, path + "/aliases", new { address = first });
        await GroupAsync(admin, "DISTRIBUTION", second);

        await OkAsync(admin, HttpMethod.Delete, path, null);
        var (_, restored) = await stack.ApiAsync(admin, HttpMethod.Post, path + "/restore");
        Addresses(restored.GetProperty("data").GetProperty("group")).Should().Equal((a1, "PRIMARY"), (a2, "ALIAS"), (first, "ALIAS"));

        await OkAsync(admin, HttpMethod.Delete, path, null);
        await GroupAsync(admin, "DISTRIBUTION", a2);
        (await CodeAsync(admin, HttpMethod.Post, path + "/restore", null)).Should().Be((HttpStatusCode.Conflict, "group_mail_taken", null), "an alias went to someone else");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private static string Address(TestTenant t, string local) => $"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}";

    private async Task<Guid> GroupAsync(string cookie, string type, string? mail)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Group " + Guid.NewGuid().ToString("N")[..6], type, mail });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return body.GetProperty("data").GetProperty("id").GetGuid();
    }

    private static List<(string, string)> Addresses(JsonElement group) =>
        group.GetProperty("addresses").EnumerateArray().Select(a => (a.GetProperty("address").GetString()!, a.GetProperty("type").GetString()!)).ToList();

    private async Task<List<(string, string)>> AddressesAsync(string cookie, Guid id) =>
        Addresses((await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/groups/{id}")).Body.GetProperty("data"));

    private async Task<List<string>> ChangesAsync(Guid id)
    {
        await using var scope = stack.WebScope();
        var payloads = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox.IgnoreQueryFilters()
            .Where(e => e.SubjectId == id && e.EventType == "group.updated").OrderBy(e => e.Id).Select(e => e.Payload).ToListAsync();
        return payloads.SelectMany(p => JsonDocument.Parse(p).RootElement.GetProperty("changed").EnumerateArray().Select(c => c.GetString()!)).ToList();
    }

    private async Task<JsonElement> ByAddressAsync(string address)
    {
        var assertion = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "bluedrive", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
            Claims = new Dictionary<string, object> { ["sub"] = "bluedrive", ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(stack.DriveKey) { KeyId = "drive-test" }, SecurityAlgorithms.RsaSha256),
        });
        var token = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = assertion, ["scope"] = "internal.users.lookup", ["resource"] = DirectoryWorld.DirectoryResource, ["client_id"] = "bluedrive",
        });
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString(address));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken!);
        using var response = await api.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.Should().Be(HttpStatusCode.OK, text);
        return JsonDocument.Parse(text).RootElement.GetProperty("data").Clone();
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
        var slug = "c144-" + Guid.NewGuid().ToString("N")[..8];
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
