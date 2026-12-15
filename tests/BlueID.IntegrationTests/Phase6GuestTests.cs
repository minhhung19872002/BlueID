using System.Net;
using System.Text.RegularExpressions;
using BlueID.Application.Directory;
using BlueID.Application.Guests;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Phase 6 guests (PROMPT 6.4, docs/00 D21): invitations, guest sessions, cross-tenant settings, expiry, code guests.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase6GuestTests(StackFixture stack)
{
    // The inviting (resource) organisation and the guests' home organisation: tenants of their own, policies change here.
    private const string ResDomain = "res.test";
    private const string ResAdmin = "owner@res.test";
    private const string HomeDomain = "home.test";
    private const string ResClient = "t-res-spa";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static (Guid Res, Guid Home) _tenants;

    private async Task<(Guid Res, Guid Home)> TenantsAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenants.Res != Guid.Empty)
            {
                return _tenants;
            }

            await using var scope = stack.WebScope();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var res = await w.CreateTenantAsync("Resource Org", "res-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(res.Id, ResDomain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(res.Id, new NewUser(ResAdmin, "Res Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(res.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            var home = await w.CreateTenantAsync("Home Org", "home-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(home.Id, HomeDomain, true, true, Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>().EnsureClientAsync(res.Id,
                new BlueID.Application.OAuth.ClientDefinition(ResClient, "Resource Org app", ApplicationKind.Public, [OAuthHelper.Redirect], [],
                    [OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.AuthorizationCode, OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.RefreshToken],
                    [DirectoryWorld.DirectoryResource], [.. BlueID.Application.OAuth.ApplicationRegistry.OidcScopes, "directory.read"], FirstParty: true), default);
            _tenants = (res.Id, home.Id);
            return _tenants;
        }
        finally
        {
            Lock.Release();
        }
    }

    private async Task<User> HomeUserAsync(string local)
    {
        var (_, home) = await TenantsAsync();
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(home,
            new NewUser($"{local}@{HomeDomain}", "Visitor " + local.ToUpperInvariant(), Password: StackFixture.UserPassword), Actor.System, default);
    }

    private async Task<(HttpStatusCode Status, System.Text.Json.JsonElement Body)> InviteAsync(string email, int days = 30)
    {
        await TenantsAsync();
        return await stack.ApiAsync(await stack.CookieOfAsync(ResAdmin), HttpMethod.Post, "/admin/v1/guests/invitations",
            new { email, displayName = "Guest " + email.Split('@')[0], expiresInDays = days });
    }

    private async Task<string> InvitationTokenAsync(string email) =>
        TokenPattern().Match((await stack.MailToAsync(email)).Last(m => m.Body.Contains("/invite?token=", StringComparison.Ordinal)).Body).Groups[1].Value;

    private async Task<string> CodeAsync(string email) => CodePattern().Match((await stack.MailToAsync(email)).Last().Subject).Groups[1].Value;

    private Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work) => new DirectoryWorld(stack).DbAsync(work);

    private async Task SetPolicyAsync(Guid tenant, Guid? partner, bool inbound, bool trustMfa, bool outbound)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
            .SetCrossTenantPolicyAsync(tenant, partner, new CrossTenantSettings(inbound, trustMfa, outbound), Actor.System, default);
    }

    private async Task<bool> SessionValidAsync(Guid sessionId)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var s = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == sessionId);
        var u = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == s.UserId);
        return (await scope.ServiceProvider.GetRequiredService<BlueID.Application.Auth.SessionService>().ValidateAsync(u.Id, s.Id, u.SecurityStamp, default)).IsValid;
    }

    [Fact]
    public async Task An_invited_account_works_in_the_other_organisation_as_a_guest_tied_to_its_home_session()
    {
        var (res, home) = await TenantsAsync();
        var visitor = await HomeUserAsync("lan.vis");
        var (status, body) = await InviteAsync(visitor.UserPrincipalName);
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var guestId = Guid.Parse(body.GetProperty("data").GetProperty("id").GetString()!);
        body.GetProperty("data").GetProperty("invitationState").GetString().Should().Be(GuestStates.Pending);
        var token = await InvitationTokenAsync(visitor.UserPrincipalName);

        // The link asks to sign in with the home account first, then accepts and opens the guest session.
        using var browser = new Browser(stack);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        browser.Html.Should().Contain("Sign in with it to accept");
        await browser.PasswordAsync(visitor.UserPrincipalName, StackFixture.UserPassword);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        await browser.PostAsync("/invite?handler=Accept&ui_locales=en", ("token", token));
        browser.Location.Should().StartWith("/switch?tenant=" + res);
        await browser.FollowAsync();
        browser.Location.Should().Be("/portal/");
        var guest = await DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == guestId));
        guest.HomeUserId.Should().Be(visitor.Id);
        guest.HomeTenantId.Should().Be(home);
        guest.UserPrincipalName.Should().Be($"lan.vis_{HomeDomain}#ext#@{ResDomain}");
        var guestSession = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == guestId).OrderBy(s => s.CreatedAt).LastAsync());
        guestSession.ParentSessionId.Should().NotBeNull();
        // BUG-109: no credentials asked at the switch — the guest session was authenticated when the home session was (auth_time, max_age).
        var homeSession = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstAsync(s => s.Id == guestSession.ParentSessionId));
        guestSession.CreatedAt.Should().BeCloseTo(homeSession.CreatedAt, TimeSpan.FromMilliseconds(1));

        // Tokens of the guest: tid = the organisation, home_tid, acct = guest; the directory shows only themselves.
        var oauth = new OAuthHelper(stack);
        var tokens = await oauth.SignInAndGetTokensAsync(browser.Session!, "openid offline_access directory.read", DirectoryWorld.DirectoryResource, ResClient);
        var at = OAuthHelper.Read(tokens.AccessToken!);
        at.Subject.Should().Be(guestId.ToString("D"));
        at.GetClaim("tid").Value.Should().Be(res.ToString("D"));
        at.GetClaim("home_tid").Value.Should().Be(home.ToString("D"));
        at.GetClaim("acct").Value.Should().Be("guest");
        var world = new DirectoryWorld(stack);
        (await world.CallAsync(tokens.AccessToken!, HttpMethod.Get, $"/directory/v1/users/{guestId}")).Status.Should().Be(HttpStatusCode.OK);
        var list = await world.CallAsync(tokens.AccessToken!, HttpMethod.Get, "/directory/v1/users");
        list.Status.Should().Be(HttpStatusCode.Forbidden);
        list.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("guest_directory_limited");

        // The home organisation revokes the person's sessions: the guest session ends with them (and the guest's products hear it).
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RevokeSessionsAsync(home, visitor.Id, null, "admin_action", Actor.System, default);
        }

        (await SessionValidAsync(guestSession.Id)).Should().BeFalse();
        (await oauth.RefreshAsync(tokens.RefreshToken!, ResClient)).Error.Should().Be("invalid_grant");
        (await DbAsync(db => db.Outbox.AnyAsync(o => o.SubjectId == guestId && o.EventType == "user.sessions_revoked"))).Should().BeTrue();
    }

    [Fact]
    public async Task Cross_tenant_settings_expiry_and_review_decide_guest_access()
    {
        var (res, home) = await TenantsAsync();
        var visitor = await HomeUserAsync("minh.vis");
        var (_, body) = await InviteAsync(visitor.UserPrincipalName);
        var guestId = Guid.Parse(body.GetProperty("data").GetProperty("id").GetString()!);
        using var browser = new Browser(stack);
        await browser.PasswordAsync(visitor.UserPrincipalName, StackFixture.UserPassword);
        var token = await InvitationTokenAsync(visitor.UserPrincipalName);
        await browser.GetAsync("/invite?token=" + token);
        await browser.PostAsync("/invite?handler=Accept", ("token", token));
        await browser.FollowAsync();
        var guestSession = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == guestId).OrderBy(s => s.CreatedAt).LastAsync());
        (await SessionValidAsync(guestSession.Id)).Should().BeTrue();

        // The home organisation stops its people going out: guest access ends at once; the resource side lets them in again.
        await SetPolicyAsync(home, res, inbound: true, trustMfa: false, outbound: false);
        (await SessionValidAsync(guestSession.Id)).Should().BeFalse();
        await SetPolicyAsync(home, res, inbound: true, trustMfa: false, outbound: true);
        (await SessionValidAsync(guestSession.Id)).Should().BeTrue();
        await SetPolicyAsync(res, null, inbound: false, trustMfa: false, outbound: true);
        (await SessionValidAsync(guestSession.Id)).Should().BeFalse("the resource organisation's default now refuses every guest");
        await SetPolicyAsync(res, home, inbound: true, trustMfa: false, outbound: true);
        (await SessionValidAsync(guestSession.Id)).Should().BeTrue("a partner row wins over the default");
        await SetPolicyAsync(res, null, inbound: true, trustMfa: false, outbound: true);

        // Expiry: access ends; the periodic review extends it.
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == guestId).ExecuteUpdateAsync(u => u.SetProperty(x => x.GuestExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));
        (await SessionValidAsync(guestSession.Id)).Should().BeFalse();
        var reviewed = await stack.ApiAsync(await stack.CookieOfAsync(ResAdmin), HttpMethod.Post, $"/admin/v1/guests/{guestId}/review", new { expiresInDays = 90 });
        reviewed.Status.Should().Be(HttpStatusCode.OK, reviewed.Body.ToString());
        (await SessionValidAsync(guestSession.Id)).Should().BeTrue();

        // The organisation requires MFA and does not trust the home one: switching in asks for a code to the invited address.
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.SetMfaPolicyAsync(res, new MfaPolicy { Required = true, EmailOtpAllowed = true, AppPasswordsAllowed = true }, Actor.System, default);
        }

        try
        {
            using var again = new Browser(stack);
            await again.PasswordAsync(visitor.UserPrincipalName, StackFixture.UserPassword);
            await again.GetAsync("/switch?tenant=" + res + "&ui_locales=en");
            again.Html.Should().Contain("we sent a code");
            await again.PostAsync("/switch?ui_locales=en", ("tenant", res.ToString()), ("Code", await CodeAsync(visitor.UserPrincipalName)));
            again.Location.Should().Be("/portal/");
            var mfaSession = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == guestId).OrderBy(s => s.CreatedAt).LastAsync());
            mfaSession.Amr.Should().Contain("mfa");
        }
        finally
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetMfaPolicyAsync(res, new MfaPolicy { EmailOtpAllowed = true, AppPasswordsAllowed = true },
                Actor.System, default);
        }
    }

    [Fact]
    public async Task A_guest_sees_their_organisations_and_leaves_one()
    {
        // docs/13 row 2e (Entra My Account "Organizations"), docs/00 D85.
        var (res, home) = await TenantsAsync();
        var visitor = await HomeUserAsync("leaves.org");
        var (status, body) = await InviteAsync(visitor.UserPrincipalName);
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var guestId = Guid.Parse(body.GetProperty("data").GetProperty("id").GetString()!);
        var token = await InvitationTokenAsync(visitor.UserPrincipalName);
        using var browser = new Browser(stack);
        await browser.PasswordAsync(visitor.UserPrincipalName, StackFixture.UserPassword);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        await browser.PostAsync("/invite?handler=Accept&ui_locales=en", ("token", token));
        await browser.FollowAsync();
        var guestSession = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == guestId).OrderBy(s => s.CreatedAt).LastAsync());

        var cookie = await stack.CookieOfAsync(visitor.UserPrincipalName);
        var (_, list) = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/organizations");
        var orgs = list.GetProperty("data").EnumerateArray().Select(o => (Id: o.GetProperty("tenantId").GetGuid(), Rel: o.GetProperty("relationship").GetString())).ToList();
        orgs.Should().BeEquivalentTo([(home, "home"), (res, "guest")]);

        var refused = await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/organizations/{home}/leave");
        refused.Status.Should().Be(HttpStatusCode.Conflict);
        refused.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("organization_is_home");
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/organizations/{Guid.NewGuid()}/leave")).Status.Should().Be(HttpStatusCode.NotFound);

        var (left, leftBody) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/organizations/{res}/leave");
        left.Should().Be(HttpStatusCode.OK, leftBody.ToString());
        leftBody.GetProperty("data").GetProperty("signedOut").GetBoolean().Should().BeFalse("the home session asked");
        (await SessionValidAsync(guestSession.Id)).Should().BeFalse("the guest session in that organisation ends");
        (await DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == guestId))).DeletedAt.Should().NotBeNull();
        (await DbAsync(db => db.Outbox.AnyAsync(o => o.SubjectId == guestId && o.EventType == "user.deleted"))).Should().BeTrue("the organisation's products hear it");
        (await DbAsync(db => db.AuditLogs.IgnoreQueryFilters().AnyAsync(l => l.TenantId == res && l.Action == "user.left_organization" && l.EntityId == guestId.ToString("D"))))
            .Should().BeTrue();
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/organizations")).Body.GetProperty("data").GetArrayLength().Should().Be(1);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/organizations/{res}/leave")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task People_without_an_account_join_and_sign_in_with_an_email_code()
    {
        var (res, _) = await TenantsAsync();
        const string outsider = "hoa.partner@outside.example";
        (await InviteAsync(outsider)).Status.Should().Be(HttpStatusCode.Created);
        (await InviteAsync(outsider)).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("guest_already_invited");
        (await InviteAsync(ResAdmin)).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("guest_is_member");

        var token = await InvitationTokenAsync(outsider);
        using var browser = new Browser(stack);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        await browser.PostAsync("/invite?handler=SendCode&ui_locales=en", ("token", token));
        await browser.PostAsync("/invite?handler=Verify&ui_locales=en", ("token", token), ("Code", "000000"));
        browser.Html.Should().Contain("The code is wrong");
        await browser.PostAsync("/invite?handler=Verify&ui_locales=en", ("token", token), ("Code", await CodeAsync(outsider)));
        browser.Location.Should().Be("/portal/");
        (await browser.GetJsonAsyncOrStatus("/invite?token=" + token)).Should().Contain("not valid any more", "a link redeems once");

        // Later: the guest sign-in page, which never says whether an address was invited.
        using var later = new Browser(stack);
        await later.GetAsync("/guest/signin?ui_locales=en");
        await later.PostAsync("/guest/signin?handler=Email&ui_locales=en", ("Email", "nobody@outside.example"));
        later.Html.Should().Contain("If this address was invited");
        await later.PostAsync("/guest/signin?handler=Email&ui_locales=en", ("Email", outsider));
        later.Html.Should().Contain("If this address was invited");
        await later.PostAsync("/guest/signin?handler=Verify&ui_locales=en", ("Email", outsider), ("Code", await CodeAsync(outsider)));
        later.Location.Should().Be("/portal/");
        var guest = await DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Mail == outsider && u.TenantId == res));
        var session = await DbAsync(db => db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == guest.Id).OrderBy(s => s.CreatedAt).LastAsync());
        session.Amr.Should().Be("[\"otp\"]");
        guest.HomeUserId.Should().BeNull();
    }

    [Fact]
    public async Task Applications_ask_for_an_organisation_with_bid_tenant()
    {
        var (res, _) = await TenantsAsync();
        var visitor = await HomeUserAsync("tam.vis");
        var cookie = await stack.CookieOfAsync(visitor.UserPrincipalName);
        var (_, challenge) = OAuthHelper.Pkce();
        var q = OAuthHelper.CodeRequest(ResClient, "openid", null, challenge);
        q["bid_tenant"] = ResDomain;
        var a = await new OAuthHelper(stack).AuthorizeAsync(cookie, q);
        a.Location.Should().StartWith("/switch?tenant=" + res, "the person is sent to work in the organisation the application asked for");
        q["prompt"] = "none";
        OAuthHelper.ErrorOf(await new OAuthHelper(stack).AuthorizeAsync(cookie, q)).Should().Be("interaction_required");
    }

    [GeneratedRegex("token=([A-Za-z0-9_-]+)")]
    private static partial Regex TokenPattern();

    [GeneratedRegex(@"(\d{6})")]
    private static partial Regex CodePattern();
}

internal static class BrowserExtensions
{
    public static async Task<string> GetJsonAsyncOrStatus(this Browser browser, string url)
    {
        await browser.GetAsync(url + (url.Contains('?') ? "&" : "?") + "ui_locales=en");
        return browser.Html;
    }
}

public sealed partial class Phase6GuestTests
{
    [Fact]
    public async Task A_partner_is_named_by_its_verified_domain_and_removed_again()
    {
        var (_, home) = await TenantsAsync();
        var owner = await stack.CookieOfAsync(ResAdmin);
        try
        {
            var (st, body) = await stack.ApiAsync(owner, HttpMethod.Put, "/admin/v1/policies/cross-tenant",
                new { partnerTenantId = (Guid?)null, partnerDomain = "@" + HomeDomain.ToUpperInvariant(), inboundAllowed = true, inboundTrustMfa = true, outboundAllowed = false });
            st.Should().Be(HttpStatusCode.OK, body.ToString());
            var partner = body.GetProperty("data").GetProperty("partners").EnumerateArray().Single(p => p.GetProperty("tenantId").GetGuid() == home);
            partner.GetProperty("settings").GetProperty("inboundTrustMfa").GetBoolean().Should().BeTrue();

            (await stack.ApiAsync(owner, HttpMethod.Put, "/admin/v1/policies/cross-tenant",
                new { partnerDomain = "nobody-verified.test", inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true })).Status.Should().Be(HttpStatusCode.NotFound);
            var (self, why) = await stack.ApiAsync(owner, HttpMethod.Put, "/admin/v1/policies/cross-tenant",
                new { partnerDomain = ResDomain, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true });
            self.Should().Be(HttpStatusCode.BadRequest);
            why.ToString().Should().Contain("partner_is_self");
        }
        finally
        {
            var (_, after) = await stack.ApiAsync(owner, HttpMethod.Delete, $"/admin/v1/policies/cross-tenant/partners/{home}");
            after.GetProperty("data").GetProperty("partners").EnumerateArray().Should().NotContain(p => p.GetProperty("tenantId").GetGuid() == home);
        }
    }
}
