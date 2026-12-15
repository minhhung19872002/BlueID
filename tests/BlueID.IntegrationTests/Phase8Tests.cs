using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Phase 8 (docs/06 P8): conditional access, named locations, report-only, what-if, emergency accounts, anti-lockout.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase8Tests(StackFixture stack)
{
    private const string Domain = "ca.test";
    private const string Admin = "owner@ca.test";
    private const string Rescue = "rescue@ca.test";
    private const string Client = "t-ca-spa";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static Guid _tenant;
    private static Guid _rescueId;

    private async Task<Guid> TenantAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return _tenant;
            }

            await using var scope = stack.WebScope();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("CA Test", "ca-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            var rescue = await w.CreateUserAsync(t.Id, new NewUser(Rescue, "Break Glass", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, rescue.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(t.Id, new ClientDefinition(Client, "CA app", ApplicationKind.Public,
                [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [StackFixture.SampleApi],
                [.. ApplicationRegistry.OidcScopes, "sample.read"], FirstParty: true), default);
            _rescueId = rescue.Id;
            _tenant = t.Id;
            return _tenant;
        }
        finally
        {
            Lock.Release();
        }
    }

    private async Task<User> PersonAsync(string local)
    {
        var t = await TenantAsync();
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t,
            new NewUser($"{local}@{Domain}", "Person " + local.ToUpperInvariant(), Password: StackFixture.UserPassword), Actor.System, default);
    }

    private async Task<string> AdminAsync()
    {
        await TenantAsync();
        return await stack.CookieOfAsync(Admin);
    }

    private static object Policy(string name, string state, object users, object apps, object grant, object? session = null, object? locations = null,
        string[]? clientTypes = null) =>
        new { name, state, conditions = new { users, applications = apps, locations, clientTypes }, grant, session };

    private async Task<(HttpStatusCode Status, JsonElement Body)> SaveAsync(string admin, object policy) =>
        await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/policies", policy);

    private async Task ClearPoliciesAsync()
    {
        var t = await TenantAsync();
        await new DirectoryWorld(stack).DbAsync(db => db.AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == t)
            .ExecuteUpdateAsync(p => p.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow)));
    }

    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    /// <summary>The policies of a sign-in log's conditional_access column (jsonb: compare values, not text).</summary>
    private static List<(string Name, string State, string Result)> Results(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("policies").EnumerateArray()
            .Select(p => (p.GetProperty("name").GetString()!, p.GetProperty("state").GetString()!, p.GetProperty("result").GetString()!)).ToList();
    }

    [Fact]
    public async Task Policies_need_an_emergency_account_and_cannot_lock_out_their_author()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var t = await TenantAsync();
        await new DirectoryWorld(stack).DbAsync(db => db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == t)
            .ExecuteUpdateAsync(e => e.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow)));
        var blockAll = Policy("Block everyone", "ON", new { all = true }, new { all = true }, new { block = true });
        Code(await SaveAsync(admin, blockAll)).Should().Be("emergency_account_required");
        Code(await SaveAsync(admin, Policy("Nothing", "ON", new { all = true }, new { all = true }, new { }))).Should().Be("policy_does_nothing");

        var plain = await PersonAsync("plain.an");
        Code(await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { plain.Id } }))
            .Should().Be("emergency_account_not_admin");
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { _rescueId } })).Status.Should().Be(HttpStatusCode.OK);

        Code(await SaveAsync(admin, blockAll)).Should().Be("policy_locks_you_out");
        // Report-only never locks anyone out, so it may be saved.
        (await SaveAsync(admin, Policy("Block everyone (trial)", "REPORT_ONLY", new { all = true }, new { all = true }, new { block = true }))).Status
            .Should().Be(HttpStatusCode.OK);
        await ClearPoliciesAsync();
    }

    [Fact]
    public async Task Stay_signed_in_is_the_persons_choice_unless_a_policy_says_never()
    {
        // docs/00 D84 (Entra "Stay signed in?" and the "persistent browser session" control).
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { _rescueId } })).Status.Should().Be(HttpStatusCode.OK);
        var person = await PersonAsync("kmsi." + Guid.NewGuid().ToString("N")[..6]);
        var world = new DirectoryWorld(stack);

        async Task<(Browser Browser, bool Persistent)> SignInAsync(string? stay)
        {
            var b = new Browser(stack);
            await b.GetAsync("/login?ui_locales=en");
            await b.PostAsync("/login?handler=Name&ui_locales=en", ("UserName", person.UserPrincipalName));
            b.Html.Should().Contain("id=\"login-stay\"");
            var fields = new List<(string, string?)> { ("UserName", person.UserPrincipalName), ("Password", StackFixture.UserPassword) };
            if (stay is not null)
            {
                fields.Add(("StaySignedIn", stay));
            }

            fields.Add(("StaySignedIn", "false"));
            await b.PostAsync("/login?handler=Password&ui_locales=en", [.. fields]);
            b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
            b.Session.Should().NotBeNull();
            var persistent = b.SessionCookieLine!.Contains("expires=", StringComparison.OrdinalIgnoreCase);
            var stored = await world.DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(x => x.UserId == person.Id)
                .OrderByDescending(x => x.CreatedAt).Select(x => x.Persistent).FirstAsync());
            stored.Should().Be(persistent, "the session row and the cookie agree");
            return (b, persistent);
        }

        var (kept, keptPersistent) = await SignInAsync("true");
        keptPersistent.Should().BeTrue("the box is ticked by default and the browser keeps the session");
        var (shared, sharedPersistent) = await SignInAsync(null);
        sharedPersistent.Should().BeFalse("a cleared box gives a cookie that ends with the browser");
        // The box remembers the answer for the rest of this browser session.
        await shared.GetAsync("/login?ui_locales=en&fresh=true");
        await shared.PostAsync("/login?handler=Name&ui_locales=en", ("UserName", person.UserPrincipalName));
        shared.Html.Should().MatchRegex("id=\"login-stay\"\\s+aria-describedby").And.NotMatchRegex("id=\"login-stay\"\\s+checked");

        var saved = await SaveAsync(admin, Policy("Kiosk browsers", "ON", new { all = true, exclude = new { users = new[] { _rescueId } } }, new { all = true }, new { },
            new { neverPersistentBrowser = true }));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());
        var (_, forced) = await SignInAsync("true");
        forced.Should().BeFalse("the policy wins over the person's choice");
        kept.Dispose();
        shared.Dispose();
        await ClearPoliciesAsync();
    }

    [Fact]
    public async Task A_block_policy_stops_its_people_logs_why_and_never_touches_emergency_accounts()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { _rescueId } })).Status.Should().Be(HttpStatusCode.OK);
        var contractor = await PersonAsync("contractor.ba");
        var world = new DirectoryWorld(stack);
        var t = await TenantAsync();
        Group group;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            group = await w.CreateGroupAsync(t, new NewGroup("Contractors CA"), Actor.System, default);
            await w.AddMemberAsync(t, group.Id, contractor.Id, null, Actor.System, default);
            await w.AddMemberAsync(t, group.Id, _rescueId, null, Actor.System, default);
        }

        var saved = await SaveAsync(admin, Policy("No contractors", "ON", new { include = new { groups = new[] { group.Id } } }, new { all = true }, new { block = true }));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());

        var r = await stack.SignInAsync(contractor.UserPrincipalName, StackFixture.UserPassword);
        r.Cookie.Should().BeNull();
        r.Body.Should().Contain("does not allow this sign-in");
        var log = await world.DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.UserId == contractor.Id).OrderByDescending(l => l.Id).FirstAsync());
        log.Result.Should().Be(SignInResult.Blocked);
        Results(log.ConditionalAccess).Should().Contain(("No contractors", "ON", "blocked"));

        // The emergency account is in the group too, and still gets in — and its sign-in is mailed to the tenant's global
        // administrators (PROMPT 3), never to the account itself.
        var before = (await stack.MailToAsync(Admin)).Count(m => m.Subject.Contains("Emergency account", StringComparison.Ordinal));
        (await stack.SignInAsync(Rescue, StackFixture.UserPassword)).Cookie.Should().NotBeNull();
        var alerts = (await stack.MailToAsync(Admin)).Where(m => m.Subject.Contains("Emergency account", StringComparison.Ordinal)).ToList();
        alerts.Should().HaveCount(before + 1);
        alerts[^1].Body.Should().Contain(Rescue);
        (await stack.MailToAsync(Rescue)).Should().NotContain(m => m.Subject.Contains("Emergency account", StringComparison.Ordinal));
        await ClearPoliciesAsync();
    }

    [Fact]
    public async Task Report_only_policies_are_logged_but_not_enforced()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var person = await PersonAsync("report.chi");
        (await SaveAsync(admin, Policy("Would block BlueID", "REPORT_ONLY", new { include = new { users = new[] { person.Id } } }, new { include = new[] { "blueid" } },
            new { block = true }))).Status.Should().Be(HttpStatusCode.OK);
        (await stack.SignInAsync(person.UserPrincipalName, StackFixture.UserPassword)).Cookie.Should().NotBeNull();
        var log = await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.UserId == person.Id && l.Result == SignInResult.Success)
            .OrderByDescending(l => l.Id).FirstAsync());
        Results(log.ConditionalAccess).Should().Contain(("Would block BlueID", "REPORT_ONLY", "blocked"));
        await ClearPoliciesAsync();
    }

    [Fact]
    public async Task Mfa_and_sign_in_frequency_send_people_back_to_sign_in_and_refresh_is_checked_again()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var person = await PersonAsync("mfa.dung");
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var oauth = new OAuthHelper(stack);
        var tokens = await oauth.SignInAndGetTokensAsync(cookie, "openid offline_access sample.read", StackFixture.SampleApi, Client);
        tokens.RefreshToken.Should().NotBeNull(tokens.Body.ToString());

        (await SaveAsync(admin, Policy("MFA for the CA app", "ON", new { include = new { users = new[] { person.Id } } }, new { include = new[] { Client } },
            new { requireMfa = true }))).Status.Should().Be(HttpStatusCode.OK);
        var (_, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(Client, "openid sample.read", StackFixture.SampleApi, challenge));
        a.Location.Should().StartWith("/login?").And.Contain("acr=mfa", "the policy asks the session for a second step");
        (await oauth.RefreshAsync(tokens.RefreshToken!, Client)).Error.Should().Be("invalid_grant", "a refresh is checked against the policies again");
        var blocked = await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AsNoTracking().AnyAsync(l => l.UserId == person.Id && l.Result == SignInResult.Blocked));
        blocked.Should().BeTrue();

        // Sign-in frequency: a session older than the policy allows signs in again.
        await ClearPoliciesAsync();
        (await SaveAsync(admin, Policy("Daily sign-in", "ON", new { include = new { users = new[] { person.Id } } }, new { include = new[] { Client } }, new { },
            new { signInFrequencyHours = 1 }))).Status.Should().Be(HttpStatusCode.OK);
        (await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(Client, "openid", null, challenge))).Location.Should().Contain("code=");
        await new DirectoryWorld(stack).DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == person.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddHours(-2))));
        (await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(Client, "openid", null, challenge))).Location.Should().StartWith("/login?");
        await ClearPoliciesAsync();
    }

    [Fact]
    public async Task A_sign_in_frequency_for_blueid_ends_an_old_portal_session_too()
    {
        // PROMPT 6.6 / docs/05 5.4: the browser session follows the access policies after the sign-in, not only applications.
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var person = await PersonAsync("portal.freq");
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK);
        try
        {
            (await SaveAsync(admin, Policy("Portal every hour", "ON", new { include = new { users = new[] { person.Id } } }, new { include = new[] { "blueid" } }, new { },
                new { signInFrequencyHours = 1 }))).Status.Should().Be(HttpStatusCode.OK);
            (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK, "a fresh session is within the hour");
            await new DirectoryWorld(stack).DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == person.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddHours(-2))));
            (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized, "two hours old: sign in again");
            (await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(l => l.UserId == person.Id && l.Result == SignInResult.Blocked && l.ClientId == "blueid"))).Should().BeTrue("refusals are logged like every way in");
        }
        finally
        {
            await ClearPoliciesAsync();
        }
    }

    [Fact]
    public async Task Named_locations_and_what_if_explain_which_policy_applies()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var person = await PersonAsync("where.em");
        var office = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/locations", new { name = "Office", ipRanges = new[] { "203.0.113.0/24", "2001:db8::/32" }, trusted = true });
        office.Status.Should().Be(HttpStatusCode.OK, office.Body.ToString());
        Code(await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/locations", new { name = "Bad", ipRanges = new[] { "not-an-ip" }, trusted = false }))
            .Should().Be("ip_range_invalid");
        var officeId = office.Body.GetProperty("data").GetProperty("id").GetString();
        (await SaveAsync(admin, Policy("Outside the office", "ON", new { include = new { users = new[] { person.Id } } }, new { include = new[] { Client } },
            new { block = true }, locations: new { include = new[] { "any" }, exclude = new[] { "trusted", officeId } }))).Status.Should().Be(HttpStatusCode.OK);

        async Task<JsonElement> WhatIf(string ip, string type = "browser") =>
            (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, clientId = Client, ip, clientType = type })).Body.GetProperty("data");
        (await WhatIf("203.0.113.40")).GetProperty("block").GetBoolean().Should().BeFalse("inside a trusted location");
        var outside = await WhatIf("198.51.100.7");
        outside.GetProperty("block").GetBoolean().Should().BeTrue();
        outside.GetProperty("policies")[0].GetProperty("result").GetString().Should().Be("blocked");
        (await WhatIf("2001:db8::1")).GetProperty("block").GetBoolean().Should().BeFalse("IPv6 ranges count too");
        Code(await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/access/locations/{officeId}")).Should().Be("location_in_use");
        await ClearPoliciesAsync();
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/access/locations/{officeId}")).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Legacy_protocols_cannot_satisfy_mfa_and_are_blocked()
    {
        await ClearPoliciesAsync();
        var admin = await AdminAsync();
        var person = await PersonAsync("legacy.giang");
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var resource = await new DirectoryWorld(stack).DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        var created = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/app-passwords", new { resourceId = resource, name = "Mail app" });
        var password = created.Body.GetProperty("data").GetProperty("password").GetString()!;
        var check = stack.Sample.Services.GetRequiredService<BlueID.AspNetCore.IBlueIdAppPasswords>();
        (await check.VerifyAsync(person.UserPrincipalName, password, "203.0.113.9", "imap", default)).Valid.Should().BeTrue();
        (await SaveAsync(admin, Policy("MFA everywhere", "ON", new { include = new { users = new[] { person.Id } } }, new { all = true }, new { requireMfa = true },
            clientTypes: ["legacy"]))).Status.Should().Be(HttpStatusCode.OK);
        (await check.VerifyAsync(person.UserPrincipalName, password, "203.0.113.9", "imap", default)).Reason.Should().Be("blocked_by_policy");
        await ClearPoliciesAsync();
    }
}
