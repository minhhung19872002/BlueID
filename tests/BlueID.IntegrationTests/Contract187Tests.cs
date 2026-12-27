using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Access;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using FluentAssertions.Execution;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.87 (docs/05 8.7, 13.60; docs/00 D170), B-58 of BlueAdmin: partners administer a customer with the roles it accepted, until it ends.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract187Tests(StackFixture stack)
{
    private const string Partners = "/admin/v1/partners";
    private const string Customers = "/admin/v1/customers";
    private const string Invitations = Customers + "/invitations";
    private const string AdminRedirect = "https://admin.test/signin-oidc";
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public void Roles_that_can_give_roles_are_never_delegated()
    {
        PartnerAccess.DelegableRoles.Should().Contain([AdminRoles.UserAdmin, AdminRoles.GroupsAdmin, "HELPDESK_ADMIN", "AUDIT_READER"])
            .And.NotContain([AdminRoles.GlobalAdmin, AdminRoles.PlatformAdmin]);
        PartnerAccess.DelegableRoles.Should().OnlyContain(r => !AdminRoles.BuiltIn[r].Contains(Permissions.RolesWrite));
    }

    [Fact]
    public async Task The_customer_accepts_fewer_roles_and_the_partners_person_administers_only_with_them()
    {
        var (p, c) = (await OrgAsync("partner"), await OrgAsync("customer"));
        await OkAsync(p.Chief, HttpMethod.Get, Customers + "/delegable-roles");
        var invited = await OkAsync(p.Chief, HttpMethod.Post, Invitations, new { name = "Support 2027", roles = new[] { "USER_ADMIN", "AUDIT_READER" }, days = 90 });
        var code = invited.GetProperty("code").GetString()!;
        (await OkAsync(p.Chief, HttpMethod.Get, Invitations))[0].ToString().Should().Contain("PENDING").And.NotContain(code, "the code is shown once");

        var offer = await OkAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/look", new { code });
        (offer.GetProperty("name").GetString(), offer.GetProperty("partnerName").GetString(), offer.GetProperty("partnerDomain").GetString(), offer.GetProperty("days").GetInt32())
            .Should().Be(("Support 2027", p.Name, p.Domain, 90));

        // A password alone does not let another organisation in.
        (await CodeAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/accept", new { code, roles = new[] { "USER_ADMIN" } })).Should().Be((HttpStatusCode.Forbidden, "partner_mfa_required"));
        await MfaAsync(c.ChiefId);
        (await CodeAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/accept", new { code, roles = new[] { "USER_ADMIN", "GROUPS_ADMIN" } }))
            .Should().Be((HttpStatusCode.BadRequest, "partner_role_not_delegable"), "only roles of the invitation");
        var accepted = await OkAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/accept", new { code, roles = new[] { "USER_ADMIN" } });
        var id = accepted.GetProperty("id").GetGuid();
        accepted.GetProperty("status").GetString().Should().Be("ACTIVE");
        (accepted.GetProperty("endsAt").GetDateTimeOffset() - DateTimeOffset.UtcNow).Should().BeCloseTo(TimeSpan.FromDays(90), TimeSpan.FromMinutes(2));
        (await CodeAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/look", new { code })).Should().Be((HttpStatusCode.Conflict, "partner_invitation_used"));

        // Nobody enters before the partner names them, and never with a role the customer did not accept.
        await MfaAsync(p.AnnId);
        (await EnterAsync(p.Ann, id)).Status.Should().Be(HttpStatusCode.NotFound);
        (await CodeAsync(p.Chief, HttpMethod.Put, $"{Customers}/{id}/people", People((p.AnnId, ["AUDIT_READER"])))).Should().Be((HttpStatusCode.BadRequest, "partner_people_invalid"));
        (await CodeAsync(p.Chief, HttpMethod.Put, $"{Customers}/{id}/people", People((c.AnnId, ["USER_ADMIN"])))).Should().Be((HttpStatusCode.BadRequest, "partner_people_invalid"));
        await OkAsync(p.Chief, HttpMethod.Put, $"{Customers}/{id}/people", People((p.AnnId, ["USER_ADMIN"])));

        var there = await EnteredAsync(p.Ann, id);
        var me = await OkAsync(there, HttpMethod.Get, "/me/v1");
        me.GetProperty("tenantName").GetString().Should().Be(c.Name);
        me.GetProperty("partnerHomeTenantId").GetGuid().Should().Be(p.Tenant);
        await OkAsync(there, HttpMethod.Patch, $"/admin/v1/users/{c.AnnId}", new { jobTitle = "Set by the partner" });
        (await stack.ApiAsync(there, HttpMethod.Get, "/admin/v1/audit-logs?top=1")).Status.Should().Be(HttpStatusCode.Forbidden, "that role was not accepted");
        (await stack.ApiAsync(there, HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = c.AnnId, role = "USER_ADMIN", scope = "TENANT" })).Status
            .Should().Be(HttpStatusCode.Forbidden);
        (await CodeAsync(there, HttpMethod.Patch, "/me/v1/settings", new { locale = "vi" })).Should().Be((HttpStatusCode.Forbidden, "partner_account_managed"));

        // The customer reads whose person did it; the account is not one of its people.
        var account = await AccountAsync(id, p.AnnId);
        (await DbAsync(db => db.AuditLogs.IgnoreQueryFilters().Where(a => a.TenantId == c.Tenant && a.ActorId == account.Id && a.Action == "user.updated").Select(a => a.ActorName).SingleAsync()))
            .Should().Be($"partner: {account.DisplayName}");
        account.DisplayName.Should().EndWith($"({p.Name})");
        (await OkAsync(c.Chief, HttpMethod.Get, "/admin/v1/users?top=100")).ToString().Should().NotContain(account.Id.ToString());
        (await stack.ApiAsync(c.Chief, HttpMethod.Get, $"/admin/v1/users/{account.Id}")).Status.Should().Be(HttpStatusCode.NotFound);
        var held = (await OkAsync(c.Chief, HttpMethod.Get, "/admin/v1/admin-role-assignments")).EnumerateArray().Single(r => r.GetProperty("userId").GetGuid() == account.Id);
        (held.GetProperty("partnershipId").GetGuid(), held.GetProperty("partnerName").GetString()).Should().Be((id, p.Name));
        (await CodeAsync(c.Chief, HttpMethod.Delete, $"/admin/v1/admin-role-assignments/{held.GetProperty("id").GetGuid()}")).Should().Be((HttpStatusCode.Conflict, "role_from_partner"));

        // Both sides see the person; only the partner sees the id of its own directory.
        var seen = (await OkAsync(c.Chief, HttpMethod.Get, $"{Partners}/{id}")).GetProperty("people")[0];
        seen.GetProperty("userPrincipalName").GetString().Should().Be("ann@" + p.Domain);
        seen.GetProperty("userId").ValueKind.Should().Be(JsonValueKind.Null);
        seen.GetProperty("lastSignInAt").ValueKind.Should().Be(JsonValueKind.String);
        (await OkAsync(p.Chief, HttpMethod.Get, $"{Customers}/{id}")).GetProperty("people")[0].GetProperty("userId").GetGuid().Should().Be(p.AnnId);
        foreach (var tenant in new[] { p.Tenant, c.Tenant })
        {
            (await ActionsAsync(tenant, id)).Should().Contain(["partner.accepted", "partner.people_changed", "partner.entered"], "both organisations have every step in their log");
        }
    }

    [Theory]
    [InlineData("USER_ADMIN")]
    [InlineData("HELPDESK_ADMIN")]
    public async Task The_person_enters_only_with_a_second_factor_from_home_and_opens_only_the_admin_center(string role)
    {
        var (p, c, id) = await ActiveAsync([role]);
        await DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == p.AnnId).ExecuteUpdateAsync(s => s.SetProperty(x => x.Amr, "[\"pwd\"]")));
        var weak = await EnterAsync(p.Ann, id);
        weak.Location.Should().StartWith("/login?acr=mfa&ReturnUrl=%2Fpartner%2F");
        (await EnterAsync(null, id)).Location.Should().StartWith("/login?acr=mfa&ReturnUrl=%2Fpartner%2F");
        await MfaAsync(p.AnnId);

        (await EnterAsync(p.Ann, id, "https://admin.test/tenants")).Location.Should().Be("https://admin.test/tenants");
        (await EnterAsync(p.Ann, id, "https://evil.test/")).Location.Should().Be("/portal/");
        (await EnterAsync(p.Ann, id, "//evil.test/")).Location.Should().Be("/portal/");
        var there = await EnteredAsync(p.Ann, id);

        var (verifier, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(there, OAuthHelper.CodeRequest("blueadmin", "openid admin.readwrite", DirectoryWorld.DirectoryResource, challenge, redirect: AdminRedirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        var token = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = AdminRedirect, ["client_id"] = "blueadmin",
            ["code_verifier"] = verifier, ["resource"] = DirectoryWorld.DirectoryResource,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.AdminKey, "blueadmin", "admin-test"),
        });
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        var claims = JsonDocument.Parse(Base64UrlEncoder.Decode(token.AccessToken!.Split('.')[1])).RootElement;
        var account = await AccountAsync(id, p.AnnId);
        claims.GetProperty("acct").GetString().Should().Be("partner");
        claims.GetProperty("sub").GetGuid().Should().Be(account.Id);
        claims.GetProperty("tid").GetGuid().Should().Be(c.Tenant);
        claims.GetProperty("bid_admin_roles").EnumerateArray().Select(r => r.GetString()).Should().Equal(role);
        var partner = claims.GetProperty("bid_partner");
        (partner.GetProperty("id").GetGuid(), partner.GetProperty("tid").GetGuid(), partner.GetProperty("name").GetString(), partner.GetProperty("sub").GetGuid())
            .Should().Be((id, p.Tenant, p.Name, p.AnnId));
        var world = new DirectoryWorld(stack);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK);

        // B-58, second round: everything the admin center reads for a partner is in /admin/v1, also with a narrow role.
        foreach (var path in new[] { "tenant", "domains", "org-units", $"users/{c.AnnId}", $"users/{c.AnnId}/licenses", $"users/{c.AnnId}/member-of", "me/admin-access" })
        {
            var read = await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/" + path);
            read.Status.Should().Be(HttpStatusCode.OK, $"{path}: {read.Body}");
        }

        // The help desk role never had the groups, a partner's no more than anybody's.
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/groups?top=1")).Status.Should().Be(role == "USER_ADMIN" ? HttpStatusCode.OK : HttpStatusCode.Forbidden);

        // No picture yet: absent, not forbidden.
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, $"/admin/v1/users/{c.AnnId}/photo")).Status.Should().Be(HttpStatusCode.NotFound);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/directory/v1/users?top=1")).Status.Should().BeOneOf(HttpStatusCode.Forbidden, HttpStatusCode.Unauthorized);

        // Asked to sign in again they are at home; bid_tenant leads back into the customer (BlueAdmin's sensitive actions).
        var again = OAuthHelper.CodeRequest("blueadmin", "openid admin.readwrite", DirectoryWorld.DirectoryResource, challenge, redirect: AdminRedirect);
        again["bid_tenant"] = c.Tenant.ToString();
        var fromHome = await oauth.AuthorizeAsync(p.Ann, again);
        fromHome.Location.Should().StartWith("/switch?tenant=" + c.Tenant);
        var entry = await GetAsync(p.Ann, fromHome.Location!);
        entry.Location.Should().StartWith($"/partner/{id}/start?returnUrl=%2Fconnect%2Fauthorize");
        var inside = await GetAsync(p.Ann, entry.Location!);
        inside.Location.Should().StartWith("/connect/authorize?");
        (await GetAsync(inside.Cookie, inside.Location!)).Location.Should().StartWith(AdminRedirect + "?code=");

        // BUG-218: the way BlueAdmin really asks, pushed, with prompt=login and max_age=0: one sign-in at home, then into the customer, no loop.
        (again["prompt"], again["max_age"], again["acr_values"]) = ("login", "0", "urn:blueid:acr:mfa");
        (again["client_assertion_type"], again["client_assertion"]) = ("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", Assertion(stack.AdminKey, "blueadmin", "admin-test"));
        var asked = await GetAsync(there, await ReauthenticationLoopTests.PushAsync(stack, again));
        asked.Location.Should().StartWith("/login?ReturnUrl=");
        await DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == p.AnnId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow)));
        var signedIn = await GetAsync(p.Ann, OAuthHelper.QueryOf("http://x" + asked.Location!)["ReturnUrl"]);
        signedIn.Location.Should().StartWith("/switch?tenant=" + c.Tenant);
        var again2 = await GetAsync(p.Ann, (await GetAsync(p.Ann, signedIn.Location!)).Location!);
        (await GetAsync(again2.Cookie, again2.Location!)).Location.Should().StartWith(AdminRedirect + "?code=");

        // Home again, to the admin center or a page of BlueID, nowhere else.
        (await GetAsync(there, $"/switch?tenant={p.Tenant}&ReturnUrl=" + Uri.EscapeDataString("https://admin.test/"))).Location.Should().Be("https://admin.test/");
        (await GetAsync(there, $"/switch?tenant={p.Tenant}&ReturnUrl=" + Uri.EscapeDataString("https://evil.test/"))).Location.Should().Be("/portal/");

        var other = await oauth.AuthorizeAsync(there, OAuthHelper.CodeRequest("bluedrive", "openid", "https://api.drive.test", challenge, redirect: "https://drive.test/signin-oidc"));
        OAuthHelper.ErrorOf(other).Should().Be("access_denied", "a partner's account is nobody in the products");

        // The home session ends: so does the one at the customer, with the token it gave.
        await DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == p.AnnId).ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, DateTimeOffset.UtcNow)));
        (await stack.ApiAsync(there, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Theory]
    [InlineData("role")]
    [InlineData("customer")]
    [InlineData("partner")]
    [InlineData("person")]
    [InlineData("disabled")]
    [InlineData("time")]
    [InlineData("suspended")]
    public async Task Whatever_ends_it_ends_it_at_once(string how)
    {
        var (p, c, id) = await ActiveAsync(["USER_ADMIN"]);
        var there = await EnteredAsync(p.Ann, id);
        var account = await AccountAsync(id, p.AnnId);
        switch (how)
        {
            case "role":
                await OkAsync(c.Chief, HttpMethod.Delete, $"{Partners}/{id}/roles/USER_ADMIN");
                break;
            case "customer":
                (await OkAsync(c.Chief, HttpMethod.Post, $"{Partners}/{id}/end")).GetProperty("endedBy").GetString().Should().Be("CUSTOMER");
                break;
            case "partner":
                (await OkAsync(p.Chief, HttpMethod.Post, $"{Customers}/{id}/end")).GetProperty("endedBy").GetString().Should().Be("PARTNER");
                break;
            case "person":
                await OkAsync(p.Chief, HttpMethod.Put, $"{Customers}/{id}/people", new { people = Array.Empty<object>() });
                break;
            case "disabled":
                await OkAsync(p.Chief, HttpMethod.Post, $"/admin/v1/users/{p.AnnId}/disable", new { });
                break;
            case "time":
                // Before the monitor has run.
                await DbAsync(db => db.PartnerRelationships.IgnoreQueryFilters().Where(r => r.Id == id).ExecuteUpdateAsync(s => s.SetProperty(r => r.EndsAt, DateTimeOffset.UtcNow.AddSeconds(-1))));
                break;
            default:
                await DbAsync(db => db.Tenants.IgnoreQueryFilters().Where(t => t.Id == p.Tenant).ExecuteUpdateAsync(s => s.SetProperty(t => t.Status, TenantStatus.Suspended)));
                break;
        }

        (await stack.ApiAsync(there, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.Unauthorized);
        // Told nothing more than "not here"; whoever is no longer signed in at home gets the sign-in page.
        var again = await EnterAsync(p.Ann, id);
        if (how is "disabled" or "suspended")
        {
            again.Location.Should().StartWith("/login?");
        }
        else
        {
            again.Status.Should().Be(HttpStatusCode.NotFound);
        }

        if (how is "role" or "customer" or "partner" or "person")
        {
            (await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == account.Id && a.DeletedAt == null))).Should().BeFalse();
            var events = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == account.Id).OrderBy(e => e.SubjectSeq).Select(e => new { e.EventType, e.TenantId }).ToListAsync());
            events.Select(e => e.EventType).Should().Equal("user.admin_roles_changed", "user.admin_roles_changed", "user.sessions_revoked");
            events.Should().OnlyContain(e => e.TenantId == c.Tenant);
        }

        if (how is "role" or "customer" or "partner")
        {
            (await CodeAsync(c.Chief, HttpMethod.Post, $"{Partners}/{id}/end")).Should().Be((HttpStatusCode.Conflict, "partner_relationship_ended"));
            (await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == account.Id).Select(u => u.DeletedAt).SingleAsync())).Should().NotBeNull();
            // The home person keeps everything of their own.
            (await stack.ApiAsync(p.Ann, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task Invitations_are_answered_once_and_say_why_not()
    {
        var (p, c) = (await OrgAsync("partner"), await OrgAsync("customer"));
        await MfaAsync(c.ChiefId);
        await MfaAsync(p.ChiefId);
        async Task<(Guid Id, string Code)> Invite()
        {
            var made = await OkAsync(p.Chief, HttpMethod.Post, Invitations, new { name = "S", roles = new[] { "USER_ADMIN" }, days = 30 });
            return (made.GetProperty("id").GetGuid(), made.GetProperty("code").GetString()!);
        }

        Task<(HttpStatusCode, string?)> Accept(string cookie, string code) => CodeAsync(cookie, HttpMethod.Post, Partners + "/invitations/accept", new { code, roles = new[] { "USER_ADMIN" } });

        (await CodeAsync(p.Chief, HttpMethod.Post, Invitations, new { name = "S", roles = new[] { "GLOBAL_ADMIN" }, days = 30 })).Should().Be((HttpStatusCode.BadRequest, "partner_role_not_delegable"));
        (await CodeAsync(p.Chief, HttpMethod.Post, Invitations, new { name = " ", roles = new[] { "USER_ADMIN" }, days = 30 })).Should().Be((HttpStatusCode.BadRequest, "partner_name_invalid"));
        (await CodeAsync(p.Chief, HttpMethod.Post, Invitations, new { name = "S", roles = new[] { "USER_ADMIN" }, days = 731 })).Should().Be((HttpStatusCode.BadRequest, "policy_value_out_of_range"));
        (await Accept(c.Chief, "no-such-code")).Should().Be((HttpStatusCode.NotFound, "partner_invitation_not_found"));

        var own = await Invite();
        (await Accept(p.Chief, own.Code)).Should().Be((HttpStatusCode.Conflict, "partner_invitation_own"));
        (await CodeAsync(c.Chief, HttpMethod.Delete, $"{Invitations}/{own.Id}")).Should().Be((HttpStatusCode.NotFound, "partner_invitation_not_found"), "only the partner withdraws it");
        await OkAsync(p.Chief, HttpMethod.Delete, $"{Invitations}/{own.Id}");
        (await Accept(c.Chief, own.Code)).Should().Be((HttpStatusCode.Conflict, "partner_invitation_withdrawn"));

        var declined = await Invite();
        await OkAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/decline", new { code = declined.Code });
        (await Accept(c.Chief, declined.Code)).Should().Be((HttpStatusCode.Conflict, "partner_invitation_used"));
        (await DbAsync(db => db.AuditLogs.IgnoreQueryFilters().Where(a => a.TenantId == p.Tenant && a.Action == "partner.declined").Select(a => a.NewValue).SingleAsync()))
            .Should().NotContain(c.Name, "the partner hears that somebody declined, not who");

        var late = await Invite();
        await DbAsync(db => db.PartnerRelationships.IgnoreQueryFilters().Where(r => r.Id == late.Id).ExecuteUpdateAsync(s => s.SetProperty(r => r.CodeExpiresAt, DateTimeOffset.UtcNow.AddSeconds(-1))));
        (await Accept(c.Chief, late.Code)).Should().Be((HttpStatusCode.Conflict, "partner_invitation_expired"));

        // Two customers at the same moment: one relationship.
        var raced = await Invite();
        var second = await OrgAsync("second");
        await MfaAsync(second.ChiefId);
        var answers = await Task.WhenAll(new[] { c.Chief, second.Chief, c.Chief, second.Chief }.Select(cookie =>
            Task.Run(() => stack.ApiAsync(cookie, HttpMethod.Post, Partners + "/invitations/accept", new { code = raced.Code, roles = new[] { "USER_ADMIN" } }))));
        answers.Count(a => a.Status == HttpStatusCode.OK).Should().Be(1);
        (await OkAsync(p.Chief, HttpMethod.Get, Customers)).GetArrayLength().Should().Be(1);

        // The organisation that runs the service lets no partner in.
        var (op, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        await DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => db.Users.IgnoreQueryFilters().Any(u => u.Id == s.UserId && u.UserPrincipalName == opUpn))
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Amr, "[\"pwd\",\"otp\",\"mfa\"]")));
        (await stack.ApiAsync(op, HttpMethod.Post, Partners + "/invitations/accept", new { code = (await Invite()).Code, roles = new[] { "USER_ADMIN" } })).Status
            .Should().BeOneOf(HttpStatusCode.UnprocessableEntity, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task It_ends_by_itself_and_the_customer_hears_before()
    {
        var (p, c, id) = await ActiveAsync(["USER_ADMIN"], 90);
        var account = (await EnteredAsync(p.Ann, id), await AccountAsync(id, p.AnnId)).Item2;
        var monitor = new PartnerMonitor(stack.Web.Services.GetRequiredService<IServiceScopeFactory>(), TimeProvider.System, NullLogger<PartnerMonitor>.Instance);
        async Task<int> Mails() => await DbAsync(db => db.MailMessages.IgnoreQueryFilters().CountAsync(m => m.TenantId == c.Tenant && m.Template == "partner_ending"));
        Task EndsIn(double days) => DbAsync(db => db.PartnerRelationships.IgnoreQueryFilters().Where(r => r.Id == id)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.EndsAt, DateTimeOffset.UtcNow.AddDays(days))));

        await monitor.RunOnceAsync(default);
        (await Mails()).Should().Be(0, "it ends in 90 days");
        await EndsIn(6.5);
        await monitor.RunOnceAsync(default);
        await monitor.RunOnceAsync(default);
        (await Mails()).Should().Be(1, "one mail to the one global administrator, once");

        await EndsIn(-0.001);
        await monitor.RunOnceAsync(default);
        var seen = await OkAsync(c.Chief, HttpMethod.Get, $"{Partners}/{id}");
        (seen.GetProperty("status").GetString(), seen.GetProperty("endedBy").GetString()).Should().Be(("EXPIRED", "EXPIRY"));
        (await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == account.Id && a.DeletedAt == null))).Should().BeFalse();
        (await ActionsAsync(p.Tenant, id)).Should().Contain("partner.ended");
    }

    [Fact]
    public async Task Erasing_the_person_at_home_leaves_nothing_at_the_customer()
    {
        var (p, c, id) = await ActiveAsync(["USER_ADMIN"]);
        await EnteredAsync(p.Ann, id);
        var account = await AccountAsync(id, p.AnnId);
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.DeleteUserAsync(p.Tenant, p.AnnId, Actor.System, default);
            await w.PurgeUserAsync(p.Tenant, p.AnnId, Actor.System, default);
        }

        using var _ = new AssertionScope();
        (await DbAsync(db => db.PartnerPeople.IgnoreQueryFilters().AnyAsync(x => x.UserId == p.AnnId))).Should().BeFalse();
        (await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == account.Id && a.DeletedAt == null))).Should().BeFalse();
        (await DbAsync(db => db.Users.IgnoreQueryFilters().AnyAsync(u => u.HomeUserId == p.AnnId && u.DeletedAt == null))).Should().BeFalse();
        (await OkAsync(c.Chief, HttpMethod.Get, $"{Partners}/{id}")).GetProperty("people").GetArrayLength().Should().Be(0);
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private sealed record Org(Guid Tenant, string Name, string Domain, string Chief, Guid ChiefId, string Ann, Guid AnnId);

    private async Task<Org> OrgAsync(string label)
    {
        var slug = label + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
        await w.AddDomainAsync(t, domain, true, true, Actor.System, default);
        async Task<Guid> Person(string local) =>
            (await w.CreateUserAsync(t, new NewUser($"{local}@{domain}", local + " " + slug, Password: StackFixture.UserPassword), Actor.System, default)).Id;
        var (chief, ann) = (await Person("chief"), await Person("ann"));
        await w.AssignAdminRoleAsync(t, chief, AdminRoles.GlobalAdmin, Actor.System, default);
        return new Org(t, "T " + slug, domain, await stack.CookieOfAsync("chief@" + domain), chief, await stack.CookieOfAsync("ann@" + domain), ann);
    }

    /// <summary>An accepted relationship in which the partner's Ann may enter with every role.</summary>
    private async Task<(Org Partner, Org Customer, Guid Id)> ActiveAsync(string[] roles, int days = 30)
    {
        var (p, c) = (await OrgAsync("partner"), await OrgAsync("customer"));
        await MfaAsync(c.ChiefId);
        await MfaAsync(p.AnnId);
        var code = (await OkAsync(p.Chief, HttpMethod.Post, Invitations, new { name = "Support", roles, days })).GetProperty("code").GetString();
        var id = (await OkAsync(c.Chief, HttpMethod.Post, Partners + "/invitations/accept", new { code, roles })).GetProperty("id").GetGuid();
        await OkAsync(p.Chief, HttpMethod.Put, $"{Customers}/{id}/people", People((p.AnnId, roles)));
        return (p, c, id);
    }

    private static object People(params (Guid User, string[] Roles)[] people) => new { people = people.Select(x => new { userId = x.User, roles = x.Roles }) };

    /// <summary>As if the person had signed in with a second factor.</summary>
    private Task MfaAsync(Guid user) => DbAsync(db =>
        db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user).ExecuteUpdateAsync(s => s.SetProperty(x => x.Amr, "[\"pwd\",\"otp\",\"mfa\"]")));

    private async Task<(HttpStatusCode Status, string? Location, string? Cookie)> EnterAsync(string? cookie, Guid id, string? returnUrl = null) =>
        await GetAsync(cookie, $"/partner/{id}/start" + (returnUrl is null ? "" : "?returnUrl=" + Uri.EscapeDataString(returnUrl)));

    private async Task<(HttpStatusCode Status, string? Location, string? Cookie)> GetAsync(string? cookie, string path)
    {
        using var http = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        if (cookie is not null)
        {
            req.Headers.Add("Cookie", cookie);
        }

        var res = await http.SendAsync(req);
        var set = res.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.Select(v => v.Split(';')[0]).FirstOrDefault(v => v.StartsWith("bid_session=", StringComparison.Ordinal)) : null;
        return (res.StatusCode, res.Headers.Location?.ToString(), set);
    }

    private async Task<string> EnteredAsync(string cookie, Guid id)
    {
        var r = await EnterAsync(cookie, id);
        (r.Status, r.Location).Should().Be((HttpStatusCode.Redirect, "/portal/"));
        return r.Cookie!;
    }

    private Task<User> AccountAsync(Guid relationship, Guid person) => DbAsync(async db =>
    {
        var id = await db.PartnerPeople.IgnoreQueryFilters().Where(x => x.RelationshipId == relationship && x.UserId == person).Select(x => x.AccountId).SingleAsync();
        return await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == id);
    });

    private Task<List<string>> ActionsAsync(Guid tenant, Guid relationship) => DbAsync(db => db.AuditLogs.IgnoreQueryFilters()
        .Where(a => a.TenantId == tenant && a.EntityId == relationship.ToString()).Select(a => a.Action).ToListAsync());

    private static string Assertion(RSA key, string client, string kid) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
    });

    private async Task<JsonElement> OkAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        ((int)status).Should().BeInRange(200, 299, $"{method} {path}: {answer}");
        return answer.GetProperty("data");
    }

    private async Task<(HttpStatusCode Status, string? Code)> CodeAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        return (status, answer.GetProperty("errors") is { ValueKind: JsonValueKind.Array } e && e.GetArrayLength() > 0 ? e[0].GetProperty("code").GetString() : null);
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
