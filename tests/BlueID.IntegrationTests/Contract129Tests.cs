using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.29 (docs/05 8.7, 5.3, 8.1, 12; docs/00 D68): licence auto-claim (BlueAdmin B-23) — a member with no licence of a product gets the
/// policy's SKU at their first token for it, seats permitting, once per person and SKU; unreadable request bodies name the field.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract129Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/license-auto-claim";
    private const string Drive = "https://api.drive.test";

    [Fact]
    public async Task The_policy_is_off_by_default_and_names_the_resource_of_each_sku()
    {
        var t = await TenantAsync(seats: 1);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, current) = await stack.ApiAsync(admin, HttpMethod.Get, Policy);
        status.Should().Be(HttpStatusCode.OK, current.ToString());
        current.GetProperty("data").GetProperty("enabled").GetBoolean().Should().BeFalse();
        current.GetProperty("data").GetProperty("rules").GetArrayLength().Should().Be(0);

        var (putStatus, put) = await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { enabled = true, rules = new[] { new { sku = "drive.standard" } } });
        putStatus.Should().Be(HttpStatusCode.OK, put.ToString());
        var rule = put.GetProperty("data").GetProperty("rules")[0];
        rule.GetProperty("resource").GetString().Should().Be(Drive);
        rule.GetProperty("sku").GetString().Should().Be("drive.standard");

        (await FieldAsync(admin, new { enabled = true, rules = new[] { new { resource = Drive, sku = "nothing.here" } } }))
            .Should().Be(("rules[0].sku", "license_sku_unknown"));
        (await FieldAsync(admin, new { enabled = true, rules = new[] { new { resource = StackFixture.SampleApi, sku = "drive.standard" } } }))
            .Should().Be(("rules[0].resource", "policy_value_invalid"));
        (await FieldAsync(admin, new { enabled = true, rules = new[] { new { resource = Drive, sku = "drive.standard" }, new { resource = Drive, sku = "drive.standard" } } }))
            .Should().Be(("rules", "policy_value_invalid"));
    }

    [Fact]
    public async Task A_member_claims_a_seat_at_the_first_token_once_and_only_while_seats_last()
    {
        var t = await TenantAsync(seats: 1);
        var admin = await stack.CookieOfAsync(t.Admin);
        var first = await PersonAsync(t, "first");
        var second = await PersonAsync(t, "second");

        // Off: nothing is claimed.
        Lic(await DriveTokenAsync(first)).Should().BeEmpty();
        (await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { enabled = true, rules = new[] { new { sku = "drive.standard" } } })).Status.Should().Be(HttpStatusCode.OK);

        // On: the very token carries the SKU; the assignment is a normal one (event, audit with the reason).
        Lic(await DriveTokenAsync(first)).Should().Equal("drive.standard");
        (await DbAsync(db => db.LicenseAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == first.Id && a.ProductSku == "drive.standard" && a.DeletedAt == null)))
            .Should().Be(1);
        var changed = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == first.Id && e.EventType == "user.license_changed")
            .Select(e => e.Payload).ToListAsync());
        changed.Should().ContainSingle();
        JsonDocument.Parse(changed[0]).RootElement.GetProperty("added").EnumerateArray().Select(x => x.GetString()).Should().Equal("drive.standard");
        var audit = await DbAsync(db => db.AuditLogs.IgnoreQueryFilters().Where(a => a.TenantId == t.Id && a.Action == "license.assigned" && a.EntityId == first.Id.ToString("D"))
            .Select(a => a.NewValue).SingleAsync());
        audit.Should().Contain("auto_claim");
        Lic(await DriveTokenAsync(first)).Should().ContainSingle().Which.Should().Be("drive.standard", "the next token simply has it");

        // No seat left: the token is still issued, without the SKU.
        Lic(await DriveTokenAsync(second)).Should().BeEmpty();
        (await DbAsync(db => db.LicenseAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == second.Id))).Should().Be(0);

        // An administrator removes it: it does not come back by itself, and the freed seat goes to the next one.
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{first.Id}/licenses/drive.standard")).Status.Should().Be(HttpStatusCode.OK);
        Lic(await DriveTokenAsync(first)).Should().BeEmpty();
        Lic(await DriveTokenAsync(second)).Should().Equal("drive.standard");
    }

    [Fact]
    public async Task Guests_are_not_given_seats()
    {
        var t = await TenantAsync(seats: 5);
        var admin = await stack.CookieOfAsync(t.Admin);
        (await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { enabled = true, rules = new[] { new { sku = "drive.standard" } } })).Status.Should().Be(HttpStatusCode.OK);
        // A guest of the tenant (made here directly: invitations are not what this test is about).
        var person = await PersonAsync(t, "guest");
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == person.Id).ExecuteUpdateAsync(u => u.SetProperty(x => x.AccountType, AccountType.Guest)));
        var guest = await DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == person.Id));
        await using var scope = stack.WebScope();
        var claim = scope.ServiceProvider.GetRequiredService<LicenseAutoClaim>();
        (await claim.TryAsync(guest, new HashSet<string>(["drive.standard"]), default)).Should().BeNull();
        (await DbAsync(db => db.LicenseAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == guest.Id))).Should().Be(0);
    }

    [Fact]
    public async Task An_unreadable_body_names_the_field_and_keeps_the_bad_request_code()
    {
        var t = await TenantAsync(seats: 1);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups",
            JsonDocument.Parse("""{ "displayName": "Readers", "type": "SECURITY", "visibility": null }""").RootElement);
        status.Should().Be(HttpStatusCode.BadRequest, body.ToString());
        var error = body.GetProperty("errors")[0];
        error.GetProperty("code").GetString().Should().Be("bad_request");
        error.GetProperty("field").GetString().Should().Be("visibility");
        var (nestedStatus, nested) = await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/groups",
            JsonDocument.Parse("""{ "naming": { "prefix": 5 } }""").RootElement);
        nestedStatus.Should().Be(HttpStatusCode.BadRequest, nested.ToString());
        nested.GetProperty("errors")[0].GetProperty("field").GetString().Should().Be("naming.prefix");
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync(int seats)
    {
        var slug = "c129-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var id = await WriterAsync(async w =>
        {
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            await w.SetSubscriptionAsync(tenant.Id, "drive.standard", seats, null, Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return tenant.Id;
        });
        return new TestTenant(id, domain, admin);
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain, "Person " + local,
            Password: StackFixture.UserPassword), Actor.System, default));

    private async Task<string> DriveTokenAsync(User person)
    {
        var oauth = new OAuthHelper(stack);
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var (verifier, challenge) = OAuthHelper.Pkce();
        const string redirect = "http://127.0.0.1:53817/oauth/callback";
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-desktop", "openid drive.read", Drive, challenge, redirect: redirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = redirect,
            ["client_id"] = "bluedrive-desktop", ["code_verifier"] = verifier, ["resource"] = Drive,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        return tokens.AccessToken!;
    }

    private static IReadOnlyList<string> Lic(string jwt)
    {
        var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;
        return payload.TryGetProperty("lic", out var lic) ? lic.EnumerateArray().Select(x => x.GetString()!).ToList() : [];
    }

    private async Task<(string? Field, string? Code)> FieldAsync(string cookie, object body)
    {
        var (status, response) = await stack.ApiAsync(cookie, HttpMethod.Put, Policy, body);
        status.Should().Be(HttpStatusCode.BadRequest, response.ToString());
        var e = response.GetProperty("errors")[0];
        return (e.GetProperty("field").GetString(), e.GetProperty("code").GetString());
    }

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
