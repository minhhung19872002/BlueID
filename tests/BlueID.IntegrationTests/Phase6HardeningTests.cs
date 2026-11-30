using System.Net;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Guests;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Security review of guests, Token Exchange, device flow and conditional access (2026-11-30, BUG-086..090).</summary>
public sealed partial class Phase6Tests
{
    /// <summary>A tenant of its own (policies are per tenant, CLAUDE.md Phase 8) with a global administrator and one person.</summary>
    private async Task<(Guid Tenant, string AdminCookie, User Person)> OwnTenantAsync(string prefix)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..6];
        User person;
        Guid tenant;
        string adminUpn = "admin@" + slug + ".test";
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Hardening " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser(adminUpn, "Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            person = await w.CreateUserAsync(t.Id, new NewUser("person@" + slug + ".test", "Person", Password: StackFixture.UserPassword), Actor.System, default);
            tenant = t.Id;
        }

        var cookie = await stack.CookieOfAsync(adminUpn);
        await HardeningPolicies.EmergencyAccountAsync(stack, tenant, slug + ".test", cookie);
        return (tenant, cookie, person);
    }

    [Fact]
    public async Task Token_exchange_meets_the_policies_of_the_product_called()
    {
        await EnsureProductsAsync();
        await SetRuleAsync("b.read");
        await using (var scope = stack.WebScope())
        {
            // Product B's own application (its token is what the exchange gives).
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(await DirectoryWorld.PlatformTenantOf(stack, "platform"),
                new ClientDefinition("t-prod-b", "Product B", ApplicationKind.Confidential, [], [], [GrantTypes.ClientCredentials], [ApiA], ["a.read"],
                    ClientSecret: "t-prod-b-secret-0123456789abcdef", FirstParty: true, MultiTenant: true, ResourceIdentifier: ApiB), default);
        }

        var (_, admin, person) = await OwnTenantAsync("xca");
        var original = await UserTokenForAAsync(await stack.CookieOfAsync(person.UserPrincipalName));
        original.Status.Should().Be(HttpStatusCode.OK, original.Body.ToString());
        (await ExchangeAsync(original.AccessToken!, "b.read")).Status.Should().Be(HttpStatusCode.OK, "no policy yet");

        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "No product B", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-prod-b" } } },
            grant = new { block = true },
        })).Status.Should().Be(HttpStatusCode.OK);
        // BUG-089: asking product A to exchange does not step around a block on product B.
        (await ExchangeAsync(original.AccessToken!, "b.read")).Error.Should().Be(Errors.InvalidGrant);
    }

    [Fact]
    public async Task Approving_a_device_for_a_third_party_application_follows_the_consent_rules()
    {
        var (tenant, _, person) = await OwnTenantAsync("dcn");
        var clientId = "t-dev3-" + tenant.ToString("N")[..8];
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(tenant, new ClientDefinition(clientId, "Lobby screen",
                ApplicationKind.Public, [], [], [GrantTypes.DeviceCode, GrantTypes.RefreshToken], [], [.. ApplicationRegistry.OidcScopes], FirstParty: false), default);
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().Where(t => t.Id == tenant)
                .ExecuteUpdateAsync(u => u.SetProperty(t => t.UsersMayConsent, false));
        }

        var oauth = new OAuthHelper(stack);
        using var http = stack.Web.CreateClient();
        async Task<(string DeviceCode, string UserCode)> StartAsync()
        {
            var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = clientId, ["scope"] = "openid profile" }));
            var body = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
            res.StatusCode.Should().Be(HttpStatusCode.OK, body.ToString());
            return (body.GetProperty("device_code").GetString()!, body.GetProperty("user_code").GetString()!);
        }

        Task<TokenResult> PollAsync(string code) => oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.DeviceCode, ["device_code"] = code, ["client_id"] = clientId,
        });

        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        var (device1, user1) = await StartAsync();
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(user1) + "&ui_locales=en");
        await browser.PostAsync("/device?ui_locales=en", ("user_code", user1), ("decision", "allow"));
        // BUG-088: people of this organisation may not consent themselves, and no administrator approved the app.
        (await PollAsync(device1)).Error.Should().Be(Errors.AccessDenied);

        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().Where(t => t.Id == tenant)
                .ExecuteUpdateAsync(u => u.SetProperty(t => t.UsersMayConsent, true));
        }

        var (device2, user2) = await StartAsync();
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(user2) + "&ui_locales=en");
        await browser.PostAsync("/device?ui_locales=en", ("user_code", user2), ("decision", "allow"));
        (await PollAsync(device2)).Status.Should().Be(HttpStatusCode.OK, "the approval is the person's consent");
        await using var check = stack.WebScope();
        (await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().Consents.IgnoreQueryFilters()
            .AnyAsync(c => c.UserId == person.Id && c.RevokedAt == null)).Should().BeTrue("recorded like /consent");
    }

    [Fact]
    public async Task A_device_flow_chain_stays_a_mobile_and_desktop_client_for_later_policies()
    {
        await EnsureProductsAsync();
        var (_, admin, person) = await OwnTenantAsync("dct");
        var oauth = new OAuthHelper(stack);
        using var http = stack.Web.CreateClient();
        var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = DeviceClient, ["scope"] = "openid offline_access sample.read", ["resource"] = StackFixture.SampleApi,
        }));
        var start = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        var userCode = start.GetProperty("user_code").GetString()!;
        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode) + "&ui_locales=en");
        await browser.PostAsync("/device?ui_locales=en", ("user_code", userCode), ("decision", "allow"));
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.DeviceCode, ["device_code"] = start.GetProperty("device_code").GetString()!, ["client_id"] = DeviceClient,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        // Control: without the policy the chain refreshes.
        var control = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.RefreshToken!, ["client_id"] = DeviceClient,
        });
        control.Status.Should().Be(HttpStatusCode.OK, control.Body.ToString());
        tokens = control;

        // A policy for mobile and desktop applications only, switched on after the device was approved.
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "No desktop apps", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { all = true }, clientTypes = new[] { "mobileDesktop" } },
            grant = new { block = true },
        })).Status.Should().Be(HttpStatusCode.OK);
        // BUG-105: the refresh chain is still the device's — the policy reaches it.
        (await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.RefreshToken!, ["client_id"] = DeviceClient,
        })).Error.Should().Be(Errors.InvalidGrant);
    }
}


internal static class HardeningPolicies
{
    /// <summary>A global administrator named as the tenant's emergency account: policies that can block may then be switched on.</summary>
    public static async Task EmergencyAccountAsync(StackFixture stack, Guid tenant, string domain, string adminCookie)
    {
        Guid rescue;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var u = await w.CreateUserAsync(tenant, new NewUser("rescue." + Guid.NewGuid().ToString("N")[..6] + "@" + domain, "Rescue", Password: StackFixture.UserPassword),
                Actor.System, default);
            await w.AssignAdminRoleAsync(tenant, u.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            rescue = u.Id;
        }

        var (st, body) = await stack.ApiAsync(adminCookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { rescue } });
        st.Should().Be(HttpStatusCode.OK, body.ToString());
    }
}

public sealed partial class Phase6GuestTests
{
    [Fact]
    public async Task Asking_for_guest_codes_answers_alike_whether_invited_or_not()
    {
        await TenantsAsync();
        var outsider = "codes." + Guid.NewGuid().ToString("N")[..6] + "@outside.example";
        (await InviteAsync(outsider)).Status.Should().Be(HttpStatusCode.Created);
        var token = await InvitationTokenAsync(outsider);
        using (var accept = new Browser(stack))
        {
            await accept.GetAsync("/invite?token=" + token + "&ui_locales=en");
            await accept.PostAsync("/invite?handler=SendCode&ui_locales=en", ("token", token));
            await accept.PostAsync("/invite?handler=Verify&ui_locales=en", ("token", token), ("Code", await CodeAsync(outsider)));
            accept.Location.Should().Be("/portal/");
        }

        // BUG-116: past the resend limit the page still says the same thing — no 429 that only invited addresses would get.
        using var b = new Browser(stack);
        await b.GetAsync("/guest/signin?ui_locales=en");
        for (var i = 0; i < 7; i++)
        {
            await b.PostAsync("/guest/signin?handler=Email&ui_locales=en", ("Email", outsider));
            b.Status.Should().Be(HttpStatusCode.OK, $"try {i + 1}");
            b.Html.Should().Contain("If this address was invited");
        }
    }

    [Fact]
    public async Task Parallel_wrong_codes_spend_only_the_five_tries()
    {
        var (res, _) = await TenantsAsync();
        User guest;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            guest = await w.CreateUserAsync(res, new NewUser("racer." + Guid.NewGuid().ToString("N")[..6] + "@" + ResDomain, "Code Racer"), Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.Id == guest.Id)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.Mail, guest.UserPrincipalName));
            guest = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == guest.Id);
            await scope.ServiceProvider.GetRequiredService<Invitations>().SendCodeAsync(guest, default);
        }

        var code = await CodeAsync(guest.Mail!);
        var wrong = code == "000000" ? "111111" : "000000";
        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<Invitations>().VerifyCodeAsync(guest, wrong, default);
        })));

        await using var check = stack.WebScope();
        var row = await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().EmailTokens.IgnoreQueryFilters()
            .Where(t => t.UserId == guest.Id).OrderByDescending(t => t.CreatedAt).FirstAsync();
        row.Attempts.Should().Be(5, "twenty parallel guesses take five tries, not twenty checks (BUG-086)");
        (await check.ServiceProvider.GetRequiredService<Invitations>().VerifyCodeAsync(guest, code, default)).Should().BeFalse("the code is spent");
    }

    [Fact]
    public async Task A_guest_session_meets_the_mfa_the_resource_tenant_asks_for()
    {
        var (res, _) = await TenantsAsync();
        var admin = await stack.CookieOfAsync(ResAdmin);
        User guest;
        await using (var scope = stack.WebScope())
        {
            guest = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(res,
                new NewUser("mfa.guest." + Guid.NewGuid().ToString("N")[..6] + "@" + ResDomain, "Guest Needing MFA"), Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.Id == guest.Id)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.AccountType, AccountType.Guest).SetProperty(x => x.InvitationState, GuestStates.Accepted));
            guest = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == guest.Id);
            // A valid guest: without a policy the code by mail is enough.
            (await scope.ServiceProvider.GetRequiredService<SignInService>().CompleteAsync(guest, ["otp"], "203.0.113.7", "test", null, false, false, null, default))
                .Should().NotBeNull();
        }

        await HardeningPolicies.EmergencyAccountAsync(stack, res, ResDomain, admin);
        var (st, policy) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "Guests need MFA " + guest.Id, state = "ON",
            conditions = new { users = new { include = new { users = new[] { guest.Id } } }, applications = new { all = true } },
            grant = new { requireMfa = true },
        });
        st.Should().Be(HttpStatusCode.OK, policy.ToString());
        try
        {
            await using var scope = stack.WebScope();
            var signIn = scope.ServiceProvider.GetRequiredService<SignInService>();
            // BUG-087: a code by mail is one method; the guest pages cannot step it up, so the session is refused, not given.
            (await signIn.CompleteAsync(guest, ["otp"], "203.0.113.7", "test", null, false, false, null, default)).Should().BeNull();
            signIn.LastRefusal.Should().Be("blocked_by_policy");
        }
        finally
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == res && p.Name.StartsWith("Guests need MFA"))
                .ExecuteUpdateAsync(p => p.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow));
        }
    }
}
