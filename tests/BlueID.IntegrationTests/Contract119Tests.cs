using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.19 (docs/05 3.1, 4, 8.3, 10, 13): public first-party clients of products (desktop loopback, mobile private-use scheme),
/// and resource accounts (shared mailbox, room, equipment) that have addresses but never sign in.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract119Tests(StackFixture stack)
{
    private const string Drive = "https://api.drive.test";
    private static readonly string DirectoryResource = StackFixture.Issuer.TrimEnd('/') + "/directory";

    // ---- Public clients of products ---------------------------------------------------------------------------------------------

    [Fact]
    public async Task The_desktop_client_signs_in_on_any_loopback_port_with_pkce_and_refreshes_without_a_secret()
    {
        var oauth = new OAuthHelper(stack);
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (verifier, challenge) = OAuthHelper.Pkce();
        // RFC 8252 7.3: the port is chosen at run time; the rest matches the registration exactly.
        const string redirect = "http://127.0.0.1:53817/oauth/callback";
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-desktop", "openid offline_access drive.read", Drive, challenge, redirect: redirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        a.Location.Should().StartWith(redirect + "?");
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = redirect,
            ["client_id"] = "bluedrive-desktop", ["code_verifier"] = verifier, ["resource"] = Drive,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        var access = OAuthHelper.Read(tokens.AccessToken!);
        access.Audiences.Should().Equal(Drive);
        // D46: Blue products' applications sign with ES256 by default (id token too).
        access.Alg.Should().Be("ES256");
        OAuthHelper.Read(tokens.IdToken!).Alg.Should().Be("ES256");
        access.Claims.Should().Contain(c => (c.Type == "client_id" || c.Type == "azp") && c.Value == "bluedrive-desktop");
        tokens.RefreshToken.Should().NotBeNullOrEmpty("offline_access, first party: no consent asked, refresh token issued");

        // Rotating refresh, no secret (a public client).
        var refreshed = await oauth.RefreshAsync(tokens.RefreshToken!, "bluedrive-desktop");
        refreshed.Status.Should().Be(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.RefreshToken.Should().NotBe(tokens.RefreshToken);
        (await oauth.RefreshAsync(tokens.RefreshToken!, "bluedrive-desktop")).Error.Should().Be("invalid_grant", "the used refresh token is spent");
    }

    [Fact]
    public async Task The_mobile_client_gets_its_code_on_its_private_use_scheme()
    {
        var oauth = new OAuthHelper(stack);
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (_, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-mobile", "openid drive.read", Drive, challenge, redirect: "vn.bluestar.bluedrive:/oauth"));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        a.Location.Should().StartWith("vn.bluestar.bluedrive:/oauth?");
    }

    [Fact]
    public async Task A_public_client_without_pkce_or_with_another_redirect_is_refused()
    {
        var oauth = new OAuthHelper(stack);
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (_, challenge) = OAuthHelper.Pkce();
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(cookie,
            OAuthHelper.CodeRequest("bluedrive-desktop", "openid drive.read", Drive, null, redirect: "http://127.0.0.1:53817/oauth/callback"))).Should().Be("invalid_request");
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(cookie,
            OAuthHelper.CodeRequest("bluedrive-desktop", "openid drive.read", Drive, challenge, "plain", "http://127.0.0.1:53817/oauth/callback"))).Should().Be("invalid_request");
        foreach (var wrong in new[] { "http://127.0.0.1:53817/other", "http://localhost:53817/oauth/callback", "vn.bluestar.bluedrive:/oauth/x", "https://evil.test/app/oauth" })
        {
            OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-mobile", "openid drive.read", Drive, challenge, redirect: wrong)))
                .Should().NotBe("none", wrong);
        }
    }

    [Fact]
    public async Task A_public_client_gets_no_client_credentials_no_exchange_and_nothing_of_the_directory_or_internal_api()
    {
        var oauth = new OAuthHelper(stack);
        var cc = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "bluedrive-desktop", ["scope"] = "drive.read", ["resource"] = Drive,
        });
        cc.Status.Should().Be(HttpStatusCode.BadRequest);
        // OpenIddict refuses the grant for a client without credentials before BlueID's own check (unauthorized_client) would.
        cc.Error.Should().BeOneOf("unauthorized_client", "invalid_client", "invalid_request");

        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var tokens = await SignInDesktopAsync(oauth, cookie);
        var exchange = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange", ["client_id"] = "bluedrive-desktop", ["subject_token"] = tokens.AccessToken!,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token", ["resource"] = Drive, ["scope"] = "drive.read",
        });
        exchange.Status.Should().Be(HttpStatusCode.BadRequest);

        // The directory resource (directory.read, internal.*, events.poll) is not the public client's.
        var (_, challenge) = OAuthHelper.Pkce();
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-desktop", "internal.users.lookup", DirectoryResource, challenge,
            redirect: "http://127.0.0.1:53817/oauth/callback"))).Should().NotBe("none");

        // Its user token is not a product credential at the internal API or the event poll.
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var lookup = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString("admin@acme.test"));
        lookup.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        (await api.SendAsync(lookup)).StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
        using var web = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var poll = new HttpRequestMessage(HttpMethod.Post, "/events/v1/poll") { Content = JsonContent.Create(new { maxEvents = 1 }) };
        poll.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        (await web.SendAsync(poll)).StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Public_clients_are_public_first_party_and_bound_to_the_product_resource()
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var apps = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.ClientId.StartsWith("bluedrive") && a.DeletedAt == null).ToListAsync();
        apps.Select(a => (a.ClientId, a.Kind)).Should().BeEquivalentTo(new[]
        {
            ("bluedrive", ApplicationKind.Confidential), ("bluedrive-desktop", ApplicationKind.Public), ("bluedrive-mobile", ApplicationKind.Public),
        });
        apps.Should().OnlyContain(a => a.FirstParty && a.ResourceId == apps.Single(x => x.ClientId == "bluedrive").ResourceId);
        // The resource keeps the lifetimes of the confidential client's entry, including the public refresh lifetime.
        var overrides = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == Drive && r.DeletedAt == null).Select(r => r.TokenLifetimeOverrides).SingleAsync();
        JsonDocument.Parse(overrides).RootElement.GetProperty("publicClientRefreshTokenDays").GetInt32().Should().Be(45);
    }

    // ---- Resource accounts --------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task An_administrator_creates_a_room_with_capacity_location_and_owner_and_it_is_a_resource_in_the_directory()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var owner = await UserIdAsync("admin@acme.test");
        var address = $"room-{Guid.NewGuid():N}"[..14] + "@acme.test";
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/resource-accounts",
            new { kind = "ROOM", userPrincipalName = address, displayName = "Phòng họp A", capacity = 12, location = "HN-3, tầng 5", managerId = owner });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var room = body.GetProperty("data");
        room.GetProperty("accountType").GetString().Should().Be("RESOURCE");
        room.GetProperty("resource").GetProperty("kind").GetString().Should().Be("ROOM");
        room.GetProperty("resource").GetProperty("capacity").GetInt32().Should().Be(12);
        room.GetProperty("resource").GetProperty("location").GetString().Should().Be("HN-3, tầng 5");
        room.GetProperty("managerId").GetString().Should().Be(owner.ToString("D"));
        room.GetProperty("licenses").GetArrayLength().Should().Be(0);
        var id = Guid.Parse(room.GetProperty("id").GetString()!);

        // Edited through the users API like anyone; capacity only for rooms.
        var patched = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{id}", new { capacity = 20, location = "HN-3, tầng 6" });
        patched.Status.Should().Be(HttpStatusCode.OK, patched.Body.ToString());
        patched.Body.GetProperty("data").GetProperty("resource").GetProperty("capacity").GetInt32().Should().Be(20);
        var personPatch = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{owner}", new { location = "somewhere" });
        personPatch.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("resource_location_invalid");

        // The outbox says what it is (docs/05 7.2 user.created).
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var created = await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == id && e.EventType == "user.created").Select(e => e.Payload).FirstAsync();
        var payload = JsonDocument.Parse(created).RootElement;
        payload.GetProperty("accountType").GetString().Should().Be("resource");
        payload.GetProperty("resourceKind").GetString().Should().Be("room");
    }

    [Fact]
    public async Task Wrong_resource_fields_are_refused()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        async Task<string?> CodeOf(object body) =>
            (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/resource-accounts", body)).Body.GetProperty("errors")[0].GetProperty("code").GetString();
        (await CodeOf(new { userPrincipalName = "nokind@acme.test", displayName = "No kind" })).Should().Be("resource_kind_invalid");
        (await CodeOf(new { kind = "SHARED_MAILBOX", userPrincipalName = "cap@acme.test", displayName = "Cap", capacity = 4 })).Should().Be("resource_capacity_invalid");
        (await CodeOf(new { kind = "ROOM", userPrincipalName = "zero@acme.test", displayName = "Zero", capacity = 0 })).Should().Be("resource_capacity_invalid");
        var room = await CreateAsync(cookie, "ROOM", "Owner test room");
        (await CodeOf(new { kind = "EQUIPMENT", userPrincipalName = "proj@acme.test", displayName = "Projector", managerId = room.Id })).Should().Be("manager_not_a_person");
    }

    [Fact]
    public async Task A_resource_address_shares_the_one_address_space_of_people_and_groups()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var box = await CreateAsync(cookie, "SHARED_MAILBOX", "Kế toán");
        // The same address again, as a person, or as someone's alias: taken.
        var again = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/resource-accounts", new { kind = "SHARED_MAILBOX", userPrincipalName = box.Address, displayName = "Again" });
        again.Status.Should().Be(HttpStatusCode.Conflict);
        var owner = await UserIdAsync("admin@acme.test");
        var alias = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{owner}/aliases", new { address = box.Address });
        alias.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("address_taken");
        // Its own aliases come from the same space.
        var boxAlias = "ketoan-" + Guid.NewGuid().ToString("N")[..6] + "@acme.test";
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{box.Id}/aliases", new { address = boxAlias })).Status.Should().Be(HttpStatusCode.OK);

        // The product finds it by any of its addresses (docs/05 10).
        var lookup = await ByAddressAsync(boxAlias);
        lookup.GetProperty("sub").GetString().Should().Be(box.Id.ToString("D"));
        lookup.GetProperty("isAlias").GetBoolean().Should().BeTrue();
        lookup.GetProperty("accountType").GetString().Should().Be("RESOURCE");
        lookup.GetProperty("resource").GetProperty("kind").GetString().Should().Be("SHARED_MAILBOX");
        (await ByAddressAsync("admin@acme.test")).GetProperty("accountType").GetString().Should().Be("MEMBER");
    }

    [Fact]
    public async Task A_resource_account_never_signs_in_and_gets_nothing_to_sign_in_with()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var box = await CreateAsync(cookie, "SHARED_MAILBOX", "Hỗ trợ");
        async Task<string?> CodeOf(HttpMethod m, string path, object? body = null) =>
            (await stack.ApiAsync(cookie, m, path, body)).Body.GetProperty("errors")[0].GetProperty("code").GetString();
        (await CodeOf(HttpMethod.Post, $"/admin/v1/users/{box.Id}/reset-password", new { password = "Resource-Never-2026!x", mustChange = false }))
            .Should().Be("resource_account_no_sign_in");
        (await CodeOf(HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = box.Id, role = "USER_ADMIN", scope = "TENANT" }))
            .Should().Be("resource_account_no_sign_in");
        (await stack.SignInAsync(box.Address, "Resource-Never-2026!x")).Cookie.Should().BeNull();

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Id == box.Id);
        // Every way in ends at the session service: it refuses (the last line of defence) …
        var sessions = scope.ServiceProvider.GetRequiredService<SessionService>();
        await FluentActions.Awaiting(() => sessions.CreateAsync(user, ["pwd"], null, null, default)).Should().ThrowAsync<InvalidOperationException>();
        // … and the account gate shared by sign-in completion, app passwords and password reset says no.
        SignInService.AccountGate(user, await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Id == user.TenantId)).Should().Be("resource_account");
        // A session row made behind the service's back still does not hold.
        var rogue = new Session { TenantId = user.TenantId, UserId = user.Id, CreatedAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) };
        db.Sessions.Add(rogue);
        await db.SaveChangesAsync();
        (await sessions.LoadValidAsync(user.Id, rogue.Id, default)).Should().BeNull();
    }

    [Fact]
    public async Task A_resource_account_holds_no_licence_and_takes_no_seat_also_through_a_group()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var room = await CreateAsync(cookie, "ROOM", "Licence room");
        var direct = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{room.Id}/licenses", new { sku = "drive.standard" });
        direct.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("resource_account_unlicensed");

        await using var scope = stack.WebScope();
        var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var licensing = scope.ServiceProvider.GetRequiredService<Licensing>();
        var tenant = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.Id == room.Id).Select(u => u.TenantId).SingleAsync();
        await writer.SetSubscriptionAsync(tenant, "drive.standard", 500, null, Actor.System, default);
        var group = await writer.CreateGroupAsync(tenant, new NewGroup("Licensed " + Guid.NewGuid().ToString("N")[..6], GroupType.Security), Actor.System, default);
        await writer.AssignLicenseAsync(tenant, null, group.Id, "drive.standard", Actor.System, default);
        var seatsBefore = await licensing.SeatsUsedAsync(tenant, "drive.standard", default);
        await writer.AddMemberAsync(tenant, group.Id, room.Id, null, Actor.System, default);
        (await licensing.EffectiveAsync([room.Id], default))[room.Id].Should().BeEmpty();
        (await licensing.SeatsUsedAsync(tenant, "drive.standard", default)).Should().Be(seatsBefore);
        (await licensing.HoldersAsync(tenant, "drive.standard", default)).Should().NotContain(room.Id);
    }

    [Fact]
    public async Task Applications_list_resource_accounts_by_kind_and_see_them_in_delta()
    {
        var world = new DirectoryWorld(stack);
        await world.TenantAsync();
        var token = await world.AppTokenAsync();
        async Task<JsonElement> GetAsync(string path)
        {
            var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, path);
            status.Should().Be(HttpStatusCode.OK, body.ToString());
            return body.GetProperty("data");
        }

        // Start a delta round, then add an equipment account: the next round brings it.
        var first = await GetAsync("/directory/v1/users/delta");
        while (first.TryGetProperty("nextCursor", out var c) && c.ValueKind == JsonValueKind.String)
        {
            first = await GetAsync("/directory/v1/users/delta?cursor=" + Uri.EscapeDataString(c.GetString()!));
        }

        var equipment = await world.WriterAsync((w, t) => w.CreateResourceAccountAsync(t, new NewUser("projector-" + Guid.NewGuid().ToString("N")[..8] + "@" + DirectoryWorld.Domain,
            "Máy chiếu 1", AccountType: AccountType.Resource, ResourceKind: ResourceKind.Equipment, Location: "HN-3"), null, Actor.System, default));
        var next = await GetAsync("/directory/v1/users/delta?deltaToken=" + Uri.EscapeDataString(first.GetProperty("deltaToken").GetString()!));
        var item = next.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == equipment.ToString("D"));
        item.GetProperty("accountType").GetString().Should().Be("RESOURCE");
        item.GetProperty("resource").GetProperty("kind").GetString().Should().Be("EQUIPMENT");

        var listed = await GetAsync("/directory/v1/users?filter=" + Uri.EscapeDataString("resourceKind eq \"EQUIPMENT\"") + "&top=500");
        listed.GetProperty("items").EnumerateArray().Should().Contain(i => i.GetProperty("id").GetString() == equipment.ToString("D")).And
            .OnlyContain(i => i.GetProperty("accountType").GetString() == "RESOURCE");
    }

    [Fact]
    public async Task An_application_with_directory_write_creates_a_shared_mailbox_through_the_directory_api()
    {
        var world = new DirectoryWorld(stack);
        await world.TenantAsync();
        var token = await world.AppTokenAsync();
        var address = "shared-" + Guid.NewGuid().ToString("N")[..8] + "@" + DirectoryWorld.Domain;
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Post, "/directory/v1/users",
            new { userPrincipalName = address, displayName = "Phòng kinh doanh", accountType = "RESOURCE", resource = new { kind = "SHARED_MAILBOX" } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        body.GetProperty("data").GetProperty("accountType").GetString().Should().Be("RESOURCE");
        body.GetProperty("data").GetProperty("resource").GetProperty("kind").GetString().Should().Be("SHARED_MAILBOX");

        // A resource account takes no password, and an unknown account type is refused.
        var withPassword = await world.CallAsync(token, HttpMethod.Post, "/directory/v1/users", new
        {
            userPrincipalName = "pw-" + address, displayName = "With password", accountType = "RESOURCE", resource = new { kind = "ROOM" }, password = "Resource-Never-2026!x",
        });
        withPassword.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("resource_account_no_sign_in");
        var guest = await world.CallAsync(token, HttpMethod.Post, "/directory/v1/users", new { userPrincipalName = "g-" + address, displayName = "G", accountType = "GUEST" });
        guest.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("account_type_invalid");
    }

    [Fact]
    public async Task A_product_migrates_a_shared_mailbox_with_an_administrators_delegated_token_as_section_13_says()
    {
        // docs/05 13 step 1: the product's confidential application, a tenant administrator signed in, scope directory.readwrite.
        var oauth = new OAuthHelper(stack);
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (verifier, challenge) = OAuthHelper.Pkce();
        const string redirect = "https://drive.test/signin-oidc";
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive", "openid directory.readwrite", DirectoryResource, challenge, redirect: redirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = redirect, ["client_id"] = "bluedrive",
            ["code_verifier"] = verifier, ["resource"] = DirectoryResource,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey),
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());

        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var address = "migrated-" + Guid.NewGuid().ToString("N")[..8] + "@acme.test";
        using var req = new HttpRequestMessage(HttpMethod.Post, "/directory/v1/users")
        {
            Content = JsonContent.Create(new { userPrincipalName = address, displayName = "Hộp thư chung", accountType = "RESOURCE", resource = new { kind = "SHARED_MAILBOX" } }),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var res = await api.SendAsync(req);
        res.StatusCode.Should().Be(HttpStatusCode.Created, await res.Content.ReadAsStringAsync());
        (await ByAddressAsync(address)).GetProperty("accountType").GetString().Should().Be("RESOURCE");
    }

    // ---- R2: BlueDrive and BlueSite are one resource ---------------------------------------------------------------------------

    [Fact]
    public async Task A_former_product_resource_is_merged_into_the_one_it_joined_with_its_roles_scopes_and_holds()
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<BlueIdDbContext>();
        var registry = sp.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>();
        var platform = db.IgnoreQueryFiltersFirst(TenantType.Platform);
        var suffix = Guid.NewGuid().ToString("N")[..6];
        var former = $"https://api.former{suffix}.test";
        var target = $"https://api.target{suffix}.test";
        var oldRes = await registry.EnsureResourceAsync(platform, new BlueID.Application.OAuth.ResourceDefinition(former, "Former " + suffix,
            [new($"former{suffix}.read", "Read")], [$"former{suffix}.standard"], AppRoles: [new("Former.Admin", "Admin")]), default);
        var newRes = await registry.EnsureResourceAsync(platform, new BlueID.Application.OAuth.ResourceDefinition(target, "Target " + suffix,
            [new($"target{suffix}.read", "Read")], [$"target{suffix}.standard"]), default);
        var acme = db.IgnoreQueryFiltersBySlug("acme");
        var person = await UserIdAsync("admin@acme.test");
        db.AppRoleAssignments.Add(new AppRoleAssignment { TenantId = acme, ResourceId = oldRes.Id, Role = "Former.Admin", UserId = person });
        db.LegalHolds.Add(new LegalHold { TenantId = acme, UserId = person, ResourceId = oldRes.Id, Until = DateTimeOffset.UtcNow.AddDays(30) });
        db.LegalHolds.Add(new LegalHold { TenantId = acme, UserId = person, ResourceId = newRes.Id, Until = DateTimeOffset.UtcNow.AddDays(10) });
        await db.SaveChangesAsync();

        await registry.MergeResourceAsync(former, target, default);
        await registry.MergeResourceAsync(former, target, default); // idempotent

        (await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Identifier == former && r.DeletedAt == null)).Should().BeFalse();
        (await db.AppRoleAssignments.IgnoreQueryFilters().AsNoTracking().SingleAsync(a => a.UserId == person && a.Role == "Former.Admin" && a.DeletedAt == null))
            .ResourceId.Should().Be(newRes.Id);
        var holds = await db.LegalHolds.IgnoreQueryFilters().AsNoTracking().Where(h => h.UserId == person && h.DeletedAt == null &&
            (h.ResourceId == oldRes.Id || h.ResourceId == newRes.Id)).ToListAsync();
        holds.Should().ContainSingle().Which.Until.Should().BeAfter(DateTimeOffset.UtcNow.AddDays(29), "the later hold wins");
        var scopes = sp.GetRequiredService<OpenIddict.Abstractions.IOpenIddictScopeManager>();
        var moved = await scopes.FindByNameAsync($"former{suffix}.read");
        (await scopes.GetResourcesAsync(moved!)).Should().Equal(target);
        // The merged resource takes the former's scope without the "scope of another resource" refusal.
        await registry.EnsureResourceAsync(platform, new BlueID.Application.OAuth.ResourceDefinition(target, "Target " + suffix,
            [new($"target{suffix}.read", "Read"), new($"former{suffix}.read", "Read")], [$"target{suffix}.standard", $"former{suffix}.standard"]), default);
    }

    // ---- R5: a platform product reads the directory of each tenant it serves ---------------------------------------------------

    [Fact]
    public async Task A_platform_product_reads_the_directory_of_a_tenant_with_its_product_and_only_while_it_has_it()
    {
        var (served, _) = await NewTenantAsync("served", "drive.standard");
        var (unserved, _) = await NewTenantAsync("unserved", null);
        var oauth = new OAuthHelper(stack);
        Task<TokenResult> TokenFor(Guid tenant, string scope) => oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(stack.DriveKey), ["scope"] = scope, ["resource"] = DirectoryResource, ["client_id"] = "bluedrive",
            ["tenant"] = tenant.ToString("D"),
        });

        var token = await TokenFor(served, "directory.read.all directory.delta");
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        OAuthHelper.Read(token.AccessToken!).GetClaim("tid").Value.Should().Be(served.ToString("D"));
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        async Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string path)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
            var res = await api.SendAsync(req);
            var text = await res.Content.ReadAsStringAsync();
            return (res.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
        }

        var tenantInfo = await GetAsync("/directory/v1/tenant");
        tenantInfo.Status.Should().Be(HttpStatusCode.OK);
        tenantInfo.Body.GetProperty("data").GetProperty("id").GetString().Should().Be(served.ToString("D"));
        var delta = await GetAsync("/directory/v1/users/delta");
        delta.Status.Should().Be(HttpStatusCode.OK);
        delta.Body.GetProperty("data").GetProperty("items").EnumerateArray()
            .Should().Contain(i => i.GetProperty("userPrincipalName").GetString()!.StartsWith("first@", StringComparison.Ordinal));

        // Not served (no subscription of the product), or other scopes: refused.
        (await TokenFor(unserved, "directory.read.all")).Error.Should().Be("unauthorized_client");
        (await TokenFor(served, "internal.users.lookup")).Error.Should().Be("invalid_request");
        (await TokenFor(served, "directory.readwrite.all")).Status.Should().Be(HttpStatusCode.BadRequest);

        // The product listing names the served tenant with its subscription, not the other.
        var listToken = await ProductTokenAsync("internal.tenants.read");
        using var list = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/tenants?top=1000");
        list.Headers.Authorization = new AuthenticationHeaderValue("Bearer", listToken);
        var listText = await (await api.SendAsync(list)).Content.ReadAsStringAsync();
        var listed = JsonDocument.Parse(listText).RootElement.GetProperty("data").GetProperty("items");
        var entry = listed.EnumerateArray().Single(t => t.GetProperty("id").GetString() == served.ToString("D"));
        entry.GetProperty("subscriptions")[0].GetProperty("sku").GetString().Should().Be("drive.standard");
        listed.EnumerateArray().Should().NotContain(t => t.GetProperty("id").GetString() == unserved.ToString("D"));

        // The subscription ends: the token already issued stops reading at once.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == served)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ValidTo, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        (await GetAsync("/directory/v1/users")).Status.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ---- R9: licences by API, sample licences -----------------------------------------------------------------------------------

    [Fact]
    public async Task Licences_are_assigned_and_removed_through_the_directory_api_and_sample_tenants_get_them_once()
    {
        var world = new DirectoryWorld(stack);
        await world.TenantAsync();
        await world.WriterAsync((w, t) => w.SetSubscriptionAsync(t, "drive.standard", 50, null, Actor.System, default));
        var token = await world.AppTokenAsync();
        var person = await world.UserAsync("licensed-" + Guid.NewGuid().ToString("N")[..6]);
        var added = await world.CallAsync(token, HttpMethod.Post, $"/directory/v1/users/{person.Id}/licenses", new { sku = "drive.standard" });
        added.Status.Should().Be(HttpStatusCode.OK, added.Body.ToString());
        added.Body.GetProperty("data").GetProperty("items").EnumerateArray().Should().Contain(l => l.GetProperty("sku").GetString() == "drive.standard");
        var removed = await world.CallAsync(token, HttpMethod.Delete, $"/directory/v1/users/{person.Id}/licenses/drive.standard");
        removed.Status.Should().Be(HttpStatusCode.OK, removed.Body.ToString());
        removed.Body.GetProperty("data").GetProperty("items").GetArrayLength().Should().Be(0);
        (await world.CallAsync(token, HttpMethod.Post, $"/directory/v1/users/{person.Id}/licenses", new { sku = "nope.standard" })).Status
            .Should().Be(HttpStatusCode.BadRequest);

        // Sample licences fill what is missing: a tenant that already has one subscription (10 seats) keeps it as it is and gets the other
        // SKUs; its people get the ".standard" licences; a second run changes nothing.
        var (sample, slug) = await NewTenantAsync("sample", "mail.standard");
        await using var scope = stack.WebScope();
        var seeder = scope.ServiceProvider.GetRequiredService<BlueID.Application.Seeding.SampleDataSeeder>();
        await seeder.SeedSampleLicensesAsync([slug], default);
        await seeder.SeedSampleLicensesAsync([slug], default);
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var skus = await db.Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == sample && s.DeletedAt == null).Select(s => s.ProductSku).ToListAsync();
        skus.Should().Contain(["drive.standard", "site.standard", "mail.standard"]).And.OnlyHaveUniqueItems();
        (await db.Subscriptions.IgnoreQueryFilters().SingleAsync(s => s.TenantId == sample && s.ProductSku == "mail.standard" && s.DeletedAt == null))
            .Seats.Should().Be(10, "an existing subscription is never changed");
        var first = await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == sample && u.UserPrincipalName.StartsWith("first@")).Select(u => u.Id).SingleAsync();
        (await scope.ServiceProvider.GetRequiredService<Licensing>().EffectiveAsync([first], default))[first]
            .Should().Contain(["drive.standard", "site.standard", "mail.standard"]).And.NotContain("mail.premium");
    }

    [Fact]
    public async Task Sample_tenants_seeded_before_org_units_get_the_tree_once_and_a_tree_of_their_own_is_left_alone()
    {
        var (tenant, slug) = await NewTenantAsync("units", null);
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var finance = await w.CreateUserAsync(tenant, new NewUser($"fin@{slug}.test", "Finance Person", Department: "Finance"), Actor.System, default);
        var sales = await w.CreateUserAsync(tenant, new NewUser($"sales@{slug}.test", "Sales Person", Department: "Sales"), Actor.System, default);
        var other = await w.CreateUserAsync(tenant, new NewUser($"other@{slug}.test", "Other Person", Department: "Somewhere"), Actor.System, default);
        var seeder = scope.ServiceProvider.GetRequiredService<BlueID.Application.Seeding.SampleDataSeeder>();
        await seeder.SeedSampleOrgUnitsAsync([slug], default);
        await seeder.SeedSampleOrgUnitsAsync([slug], default);

        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var units = await db.OrgUnits.IgnoreQueryFilters().AsNoTracking().Where(o => o.TenantId == tenant && o.DeletedAt == null).ToListAsync();
        units.Should().HaveCount(6, "the organisation and five departments, once");
        var root = units.Single(o => o.ParentId == null);
        root.Name.Should().Be("T " + slug);
        units.Where(o => o.ParentId == root.Id).Select(o => o.Name).Should().BeEquivalentTo(["Finance", "Sales", "Engineering", "People", "Leadership"]);
        async Task<string?> UnitOf(Guid id) => await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == id)
            .Select(u => db.OrgUnits.IgnoreQueryFilters().Where(o => o.Id == u.OrgUnitId).Select(o => o.Name).FirstOrDefault()).SingleAsync();
        (await UnitOf(finance.Id)).Should().Be("Finance");
        (await UnitOf(sales.Id)).Should().Be("Sales");
        (await UnitOf(other.Id)).Should().BeNull("not a department of the sample");
        (await db.Outbox.IgnoreQueryFilters().CountAsync(e => e.TenantId == tenant && e.EventType == "org_unit.created")).Should().Be(6);
    }

    private async Task<(Guid Id, string Slug)> NewTenantAsync(string prefix, string? sku, bool everyoneGroup = false)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
        var first = await w.CreateUserAsync(t.Id, new NewUser("first@" + slug + ".test", "First Person"), Actor.System, default);
        if (sku is not null)
        {
            await w.SetSubscriptionAsync(t.Id, sku, 10, null, Actor.System, default);
        }

        if (everyoneGroup)
        {
            var g = await w.CreateGroupAsync(t.Id, new NewGroup("Everyone"), Actor.System, default);
            await w.AddMemberAsync(t.Id, g.Id, first.Id, null, Actor.System, default);
        }

        return (t.Id, slug);
    }

    // ---- R4: organisation-unit tree; R8: subscription events ----------------------------------------------------------------------

    [Fact]
    public async Task Products_read_the_unit_tree_and_hear_unit_changes()
    {
        var world = new DirectoryWorld(stack);
        await world.TenantAsync();
        var token = await world.AppTokenAsync();
        var name = "Unit " + Guid.NewGuid().ToString("N")[..6];
        var parent = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, name, null, Actor.System, default));
        var child = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, name + " child", parent.Id, Actor.System, default));
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/orgUnits");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var items = body.GetProperty("data").GetProperty("items").EnumerateArray().ToList();
        items.Should().Contain(i => i.GetProperty("id").GetString() == child.Id.ToString("D") && i.GetProperty("parentId").GetString() == parent.Id.ToString("D"));

        await world.WriterAsync((w, t) => w.UpdateOrgUnitAsync(t, child.Id, name + " renamed", null, moveToRoot: true, Actor.System, default));
        await world.WriterAsync(async (w, t) => await w.DeleteOrgUnitAsync(t, child.Id, Actor.System, default));
        var events = await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == child.Id).OrderBy(e => e.Id)
            .Select(e => new { e.EventType, e.Payload }).ToListAsync());
        events.Select(e => e.EventType).Should().Equal("org_unit.created", "org_unit.updated", "org_unit.deleted");
        var updated = JsonDocument.Parse(events[1].Payload).RootElement;
        updated.GetProperty("name").GetString().Should().Be(name + " renamed");
        updated.GetProperty("parentId").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task A_product_hears_when_one_of_its_subscriptions_starts_changes_or_ends_and_no_other_product_does()
    {
        var (tenant, _) = await NewTenantAsync("subs", null);
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await w.SetSubscriptionAsync(tenant, "site.standard", 25, null, Actor.System, default);
        await w.SetSubscriptionAsync(tenant, "site.standard", 40, DateTimeOffset.UtcNow.AddDays(30), Actor.System, default);
        var drive = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == Drive && r.DeletedAt == null).Select(r => r.Id).SingleAsync();
        var events = await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.TenantId == tenant && e.EventType == "tenant.subscription_changed")
            .OrderBy(e => e.Id).ToListAsync();
        events.Should().HaveCount(2).And.OnlyContain(e => e.ResourceId == drive, "site.standard belongs to the merged BlueDrive resource only");
        var last = JsonDocument.Parse(events[1].Payload).RootElement;
        (last.GetProperty("sku").GetString(), last.GetProperty("live").GetBoolean(), last.GetProperty("seats").GetInt32()).Should().Be(("site.standard", true, 40));
    }

    // ---- R6 of BlueMail (BUG-122): sign-in form POSTs continue the protocol by a new navigation ------------------------------------

    [Theory]
    [InlineData("/connect/authorize?client_id=bluedrive-desktop&response_type=code", true)]
    [InlineData("/portal/", false)]
    public async Task A_sign_in_post_that_continues_the_protocol_answers_with_a_navigation_page_not_a_form_redirect(string returnUrl, bool continuation)
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var back = Uri.EscapeDataString(returnUrl);
        static string Token(string html) =>
            System.Text.RegularExpressions.Regex.Match(html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;
        static FormUrlEncodedContent Form(params (string, string)[] f) => new(f.Select(x => new KeyValuePair<string, string>(x.Item1, x.Item2)));
        var page = await (await c.GetAsync($"/login?ReturnUrl={back}&ui_locales=en")).Content.ReadAsStringAsync();
        var named = await (await c.PostAsync($"/login?handler=Name&ReturnUrl={back}&ui_locales=en",
            Form(("UserName", "admin@acme.test"), ("ReturnUrl", returnUrl), ("__RequestVerificationToken", Token(page))))).Content.ReadAsStringAsync();
        var res = await c.PostAsync($"/login?handler=Password&ReturnUrl={back}&ui_locales=en",
            Form(("UserName", "admin@acme.test"), ("Password", StackFixture.UserPassword), ("ReturnUrl", returnUrl), ("__RequestVerificationToken", Token(named))));
        var body = await res.Content.ReadAsStringAsync();
        if (continuation)
        {
            // Chrome applies the sign-in page's form-action to every redirect after the form; a meta refresh is a new navigation.
            res.StatusCode.Should().Be(HttpStatusCode.OK, body);
            body.Should().Contain("http-equiv=\"refresh\"").And.Contain("url=/connect/authorize?client_id=bluedrive-desktop&amp;response_type=code");
            res.Headers.TryGetValues("Set-Cookie", out var cookies).Should().BeTrue("the session cookie is set on this response as on the redirect before");
            cookies!.Should().Contain(v => v.StartsWith("bid_session=", StringComparison.Ordinal));
        }
        else
        {
            res.StatusCode.Should().Be(HttpStatusCode.Redirect, "only protocol continuations change; other returns stay plain redirects");
        }
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------------------

    private async Task<(Guid Id, string Address)> CreateAsync(string cookie, string kind, string name)
    {
        var address = kind.ToLowerInvariant().Replace('_', '-') + "-" + Guid.NewGuid().ToString("N")[..8] + "@acme.test";
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/resource-accounts", new { kind, userPrincipalName = address, displayName = name });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return (Guid.Parse(body.GetProperty("data").GetProperty("id").GetString()!), address);
    }

    private async Task<Guid> UserIdAsync(string upn)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters()
            .Where(u => u.UserPrincipalName == upn && u.DeletedAt == null).Select(u => u.Id).SingleAsync();
    }

    private static async Task<TokenResult> SignInDesktopAsync(OAuthHelper oauth, string cookie)
    {
        var (verifier, challenge) = OAuthHelper.Pkce();
        const string redirect = "http://127.0.0.1:61001/oauth/callback";
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-desktop", "openid offline_access drive.read", Drive, challenge, redirect: redirect));
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = redirect,
            ["client_id"] = "bluedrive-desktop", ["code_verifier"] = verifier, ["resource"] = Drive,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        return tokens;
    }

    private async Task<string> ProductTokenAsync(string scope)
    {
        var t = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(stack.DriveKey), ["scope"] = scope, ["resource"] = DirectoryResource, ["client_id"] = "bluedrive",
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        return t.AccessToken!;
    }

    private async Task<JsonElement> ByAddressAsync(string address)
    {
        var token = await ProductTokenAsync("internal.users.lookup");
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString(address));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var res = await api.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        res.StatusCode.Should().Be(HttpStatusCode.OK, text);
        return JsonDocument.Parse(text).RootElement.GetProperty("data").Clone();
    }

    private static string Assertion(RSA key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "bluedrive", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = "bluedrive", ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = "drive-test" }, SecurityAlgorithms.RsaSha256),
    });
}
