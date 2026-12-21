using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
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

/// <summary>
/// Contract 1.26 (docs/05 4.1, 4.6, 9.1, 13.2; docs/00 D61–D63), requests of BlueChat: guests invited by a person through a product (R1), tokens
/// for tab APIs that pre-authorized a product (R2), external access and direct connect between organisations (R6).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract126Tests(StackFixture stack)
{
    private const string Drive = "https://api.drive.test";
    private static readonly string DirectoryResource = StackFixture.Issuer.TrimEnd('/') + "/directory";

    // ---- R1: guests invited through a product -----------------------------------------------------------------------------------------

    [Fact]
    public async Task A_product_invites_a_guest_for_its_person_within_the_tenant_policy_and_gets_the_guest_id_at_once()
    {
        var t = await TenantAsync("r1");
        var partner = await TenantAsync("r1p");
        var member = await PersonAsync(t, "inviter");
        var known = await PersonAsync(partner, "known");
        var other = await PersonAsync(partner, "other");
        var admin = await stack.CookieOfAsync(t.Admin);

        var inviteToken = await GuestInviteTokenAsync(member);
        var claims = OAuthHelper.Read(inviteToken);
        claims.Audiences.Should().Equal(DirectoryResource);
        claims.GetClaim("scp").Value.Should().Be("directory.guests.invite");
        using (var act = JsonDocument.Parse(claims.GetClaim("act").Value))
        {
            act.RootElement.GetProperty("client_id").GetString().Should().Be("bluedrive");
        }

        // Default policy: administrators only (the behaviour before 1.26).
        (await InviteAsync(inviteToken, known.UserPrincipalName)).Code.Should().Be("guest_invitation_not_allowed");

        await PutAsync(admin, "/admin/v1/policies/guest-invitations", new { whoMayInvite = "MEMBERS", domainMode = "ALLOW", domains = new[] { partner.Domain } });
        var (_, policy) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/policies/guest-invitations");
        policy.GetProperty("data").GetProperty("whoMayInvite").GetString().Should().Be("MEMBERS");
        policy.GetProperty("data").GetProperty("domains").EnumerateArray().Select(d => d.GetString()).Should().Equal(partner.Domain);

        (await InviteAsync(inviteToken, "someone@elsewhere-" + Guid.NewGuid().ToString("N")[..6] + ".test")).Code.Should().Be("guest_domain_not_allowed");

        var first = await InviteAsync(inviteToken, known.UserPrincipalName);
        first.Status.Should().Be(HttpStatusCode.Created, first.Body.ToString());
        var guestId = Guid.Parse(first.Body.GetProperty("data").GetProperty("id").GetString()!);
        first.Body.GetProperty("data").GetProperty("existing").GetBoolean().Should().BeFalse();
        first.Body.GetProperty("data").GetProperty("invitationState").GetString().Should().Be("PENDING_ACCEPTANCE");
        // The id is a user of the inviting tenant at once (the product adds it to its team before the guest accepts).
        (await DbAsync(db => db.Users.IgnoreQueryFilters().CountAsync(u => u.Id == guestId && u.TenantId == t.Id && u.AccountType == AccountType.Guest))).Should().Be(1);
        // BUG-129: the mail names the person who invited, not the organisation twice.
        (await stack.MailToAsync(known.UserPrincipalName)).Should().ContainSingle().Which.Body.Should().Contain(member.DisplayName);

        var again = await InviteAsync(inviteToken, known.UserPrincipalName);
        again.Status.Should().Be(HttpStatusCode.OK, again.Body.ToString());
        again.Body.GetProperty("data").GetProperty("existing").GetBoolean().Should().BeTrue();
        Guid.Parse(again.Body.GetProperty("data").GetProperty("id").GetString()!).Should().Be(guestId);
        (await stack.MailToAsync(known.UserPrincipalName)).Should().ContainSingle("no second mail");

        // The partner's people may not leave as guests: refused at the invitation already.
        var partnerAdmin = await stack.CookieOfAsync(partner.Admin);
        await PutAsync(partnerAdmin, "/admin/v1/policies/cross-tenant", new { partnerTenantId = (Guid?)null, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = false });
        (await InviteAsync(inviteToken, other.UserPrincipalName)).Code.Should().Be("cross_tenant_blocked");

        // An application's own token never invites (no person to check).
        var appToken = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(), ["scope"] = "directory.guests.invite", ["resource"] = DirectoryResource, ["client_id"] = "bluedrive",
        });
        if (appToken.Status == HttpStatusCode.OK)
        {
            (await InviteAsync(appToken.AccessToken!, other.UserPrincipalName)).Code.Should().BeOneOf("delegated_token_required", "unauthorized");
        }

        // Nobody: the administrator API too.
        await PutAsync(admin, "/admin/v1/policies/guest-invitations", new { whoMayInvite = "NOBODY", domainMode = "ALL" });
        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/guests/invitations", new { email = other.UserPrincipalName, expiresInDays = 30 });
        status.Should().Be(HttpStatusCode.Forbidden, body.ToString());
        body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("guest_invitations_disabled");
        (await InviteAsync(inviteToken, other.UserPrincipalName)).Code.Should().Be("guest_invitations_disabled");
    }

    // ---- R2: tabs (pre-authorized products) ------------------------------------------------------------------------------------------

    [Fact]
    public async Task A_pre_authorized_product_exchanges_its_person_token_for_the_tab_api_without_consent()
    {
        var t = await TenantAsync("r2");
        var member = await PersonAsync(t, "tab");
        var admin = await stack.CookieOfAsync(t.Admin);
        var (regStatus, reg) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Planner tab", kind = "confidential", redirectUris = new[] { "https://tab.example/cb" }, scopes = new[] { "openid" } });
        regStatus.Should().Be(HttpStatusCode.Created, reg.ToString());
        var appId = Guid.Parse(reg.GetProperty("data").GetProperty("app").GetProperty("id").GetString()!);
        var clientId = reg.GetProperty("data").GetProperty("app").GetProperty("clientId").GetString()!;
        var api = "api://" + clientId;

        var userToken = await DriveTokenAsync(member);
        (await ExchangeAsync(userToken, api)).Error.Should().Be("invalid_target", "the application exposes no API yet");

        var (badStatus, bad) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/api",
            new { enabled = true, preAuthorizedResources = new[] { "https://api.not-a-product.test" } });
        badStatus.Should().Be(HttpStatusCode.BadRequest, bad.ToString());

        var (setStatus, set) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/api",
            new { enabled = true, preAuthorizedResources = new[] { Drive } });
        setStatus.Should().Be(HttpStatusCode.OK, set.ToString());
        set.GetProperty("data").GetProperty("identifier").GetString().Should().Be(api);
        set.GetProperty("data").GetProperty("scope").GetString().Should().Be("access_as_user");
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().CountAsync(e => e.TenantId == t.Id && e.EventType == "app.preauthorization_changed"))).Should().BeGreaterThan(0);

        var exchanged = await ExchangeAsync(userToken, api);
        exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
        exchanged.RefreshToken.Should().BeNull();
        var before = OAuthHelper.Read(userToken);
        var after = OAuthHelper.Read(exchanged.AccessToken!);
        after.Audiences.Should().Equal(api);
        after.Subject.Should().Be(before.Subject);
        after.GetClaim("tid").Value.Should().Be(t.Id.ToString("D"));
        after.GetClaim("sid").Value.Should().Be(before.GetClaim("sid").Value);
        after.GetClaim("scp").Value.Should().Be("access_as_user");
        after.Claims.Should().Contain(c => (c.Type == "client_id" || c.Type == "azp") && c.Value == "bluedrive");
        after.ValidTo.Should().BeOnOrBefore(before.ValidTo).And.BeOnOrBefore(DateTime.UtcNow.AddMinutes(15).AddSeconds(5));
        using (var act = JsonDocument.Parse(after.GetClaim("act").Value))
        {
            act.RootElement.GetProperty("client_id").GetString().Should().Be("bluedrive");
        }

        (await ExchangeAsync(userToken, api, "openid")).Status.Should().NotBe(HttpStatusCode.OK, "no scope is exchanged for a tab API");

        // A person of another organisation (which does not use this application) gets nothing.
        var outsider = await DriveTokenAsync(await PersonAsync(await TenantAsync("r2o"), "outsider"));
        (await ExchangeAsync(outsider, api)).Error.Should().Be("invalid_grant");

        // Assignment required, then pre-authorization withdrawn.
        await WriterAsync(w => w.SetAssignmentRequiredAsync(t.Id, appId, true, Actor.System, default));
        (await ExchangeAsync(userToken, api)).Error.Should().Be("invalid_grant");
        await WriterAsync(w => w.SetAssignmentRequiredAsync(t.Id, appId, false, Actor.System, default));
        await PutAsync(admin, $"/admin/v1/applications/{appId}/api", new { enabled = true, preAuthorizedResources = Array.Empty<string>() });
        (await ExchangeAsync(userToken, api)).Error.Should().Be("invalid_target");
    }

    // Contract 1.42 (docs/00 D112, docs/13 row 9f): roles the organisation defines for its own API.
    [Fact]
    public async Task An_organisation_defines_roles_for_its_api_and_the_tab_token_carries_the_ones_its_people_hold()
    {
        var t = await TenantAsync("r9f");
        var direct = await PersonAsync(t, "direct");
        var viaGroup = await PersonAsync(t, "viagroup");
        var nobody = await PersonAsync(t, "norole");
        var admin = await stack.CookieOfAsync(t.Admin);
        var (_, reg) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Reports tab", kind = "confidential", redirectUris = new[] { "https://reports.example/cb" }, scopes = new[] { "openid" } });
        var appId = Guid.Parse(reg.GetProperty("data").GetProperty("app").GetProperty("id").GetString()!);
        var api = "api://" + reg.GetProperty("data").GetProperty("app").GetProperty("clientId").GetString()!;
        await PutAsync(admin, $"/admin/v1/applications/{appId}/api", new { enabled = true, preAuthorizedResources = new[] { Drive } });

        // Validation: bad value, duplicates.
        var (badStatus, bad) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/api/roles",
            new { roles = new[] { new { value = "1bad", displayName = "Bad" } } });
        badStatus.Should().Be(HttpStatusCode.BadRequest, bad.ToString());
        bad.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("api_role_invalid");
        var (dupStatus, dup) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/api/roles",
            new { roles = new[] { new { value = "Reports.Read", displayName = "A" }, new { value = "reports.read", displayName = "B" } } });
        dupStatus.Should().Be(HttpStatusCode.BadRequest, dup.ToString());
        dup.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("api_role_duplicate");

        var (setStatus, set) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/api/roles", new
        {
            roles = new object[]
            {
                new { value = "Reports.Read", displayName = "Read reports", description = "See every report" },
                new { value = "Reports.Approve", displayName = "Approve reports" },
            },
        });
        setStatus.Should().Be(HttpStatusCode.OK, set.ToString());
        set.GetProperty("data").GetProperty("roles").EnumerateArray().Select(r => r.GetProperty("value").GetString()).Should().Equal("Reports.Read", "Reports.Approve");

        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Approvers " + Guid.NewGuid().ToString("N")[..6], GroupType.Security), Actor.System, default));
        await WriterAsync(w => w.AddMemberAsync(t.Id, group.Id, viaGroup.Id, null, Actor.System, default));

        async Task<(HttpStatusCode Status, JsonElement Body)> Assign(object body) =>
            await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/applications/{appId}/api/role-assignments", body);
        (await Assign(new { role = "Reports.Read", userId = direct.Id })).Status.Should().Be(HttpStatusCode.OK);
        (await Assign(new { role = "Reports.Approve", userId = direct.Id })).Status.Should().Be(HttpStatusCode.OK);
        (await Assign(new { role = "Reports.Approve", groupId = group.Id })).Status.Should().Be(HttpStatusCode.OK);
        var (againStatus, again) = await Assign(new { role = "Reports.Read", userId = direct.Id });
        againStatus.Should().Be(HttpStatusCode.Conflict, again.ToString());
        again.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("api_role_assignment_exists");
        (await Assign(new { role = "Reports.Delete", userId = direct.Id })).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("api_role_unknown");
        // A person of another organisation is not found in this one.
        var outsider = await PersonAsync(await TenantAsync("r9fo"), "outsider");
        (await Assign(new { role = "Reports.Read", userId = outsider.Id })).Status.Should().Be(HttpStatusCode.NotFound);

        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/applications/{appId}/api/role-assignments");
        list.GetProperty("data").GetArrayLength().Should().Be(3);
        list.GetProperty("data").EnumerateArray().Should().Contain(a => a.GetProperty("kind").GetString() == "GROUP" && a.GetProperty("displayName").GetString() == group.DisplayName);

        async Task<string[]> RolesOf(User person)
        {
            var exchanged = await ExchangeAsync(await DriveTokenAsync(person), api);
            exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
            var token = OAuthHelper.Read(exchanged.AccessToken!);
            return token.TryGetPayloadValue<string[]>("roles", out var roles) ? roles : [];
        }

        (await RolesOf(direct)).Should().Equal("Reports.Approve", "Reports.Read");
        (await RolesOf(viaGroup)).Should().Equal("Reports.Approve");
        (await RolesOf(nobody)).Should().BeEmpty();

        // Deleting the group takes its role away; restoring the group brings it back.
        await WriterAsync(w => w.DeleteGroupAsync(t.Id, group.Id, Actor.System, default));
        (await RolesOf(viaGroup)).Should().BeEmpty();
        await WriterAsync(w => w.RestoreGroupAsync(t.Id, group.Id, Actor.System, default));
        (await RolesOf(viaGroup)).Should().Equal("Reports.Approve");

        // A role dropped from the definitions loses its assignments; the manifest shows and changes the same roles.
        var (_, manifest) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/applications/{appId}/manifest");
        manifest.GetProperty("data").GetProperty("api").GetProperty("appRoles").GetArrayLength().Should().Be(2);
        var edited = JsonNodeOf(manifest.GetProperty("data"));
        edited["api"]!["appRoles"] = new System.Text.Json.Nodes.JsonArray(new System.Text.Json.Nodes.JsonObject
        {
            ["value"] = "Reports.Read", ["displayName"] = "Read reports", ["description"] = "See every report",
        });
        var (putStatus, put) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{appId}/manifest", edited);
        putStatus.Should().Be(HttpStatusCode.OK, put.ToString());
        (await RolesOf(direct)).Should().Equal("Reports.Read");
        (await RolesOf(viaGroup)).Should().BeEmpty();
        (await DbAsync(db => db.ApiRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.ApplicationId == appId && a.DeletedAt == null))).Should().Be(1);

        // Taking the last role back.
        var (_, left) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/applications/{appId}/api/role-assignments");
        var id = left.GetProperty("data")[0].GetProperty("id").GetString();
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/applications/{appId}/api/role-assignments/{id}")).Status.Should().Be(HttpStatusCode.OK);
        (await RolesOf(direct)).Should().BeEmpty();
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/applications/{appId}/api/role-assignments/{id}")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    private static System.Text.Json.Nodes.JsonObject JsonNodeOf(JsonElement e) => System.Text.Json.Nodes.JsonNode.Parse(e.GetRawText())!.AsObject();

    // ---- R6: external access, direct connect ----------------------------------------------------------------------------------------

    [Fact]
    public async Task External_access_needs_both_organisations_and_products_read_it_and_find_people_only_when_allowed()
    {
        var a = await TenantAsync("r6a", "drive.standard");
        var b = await TenantAsync("r6b", "drive.standard");
        var colleague = await PersonAsync(b, "colleague");
        var adminA = await stack.CookieOfAsync(a.Admin);
        var adminB = await stack.CookieOfAsync(b.Admin);
        var token = await ProductTokenAsync(a.Id);

        var access = await GetAsync(token, "/directory/v1/crossTenantAccess/" + b.Domain);
        access.Status.Should().Be(HttpStatusCode.OK, access.Body.ToString());
        Flags(access.Body).Should().Equal(false, false, false, false);
        (await GetAsync(token, "/directory/v1/external/users/by-address?address=" + colleague.UserPrincipalName)).Status.Should().Be(HttpStatusCode.Forbidden);

        // A opens to everyone; B still closed (off by default): nothing yet.
        await PutAsync(adminA, "/admin/v1/policies/cross-tenant", new
        {
            partnerTenantId = (Guid?)null, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true,
            externalAccessInbound = true, externalAccessOutbound = true,
        });
        Flags((await GetAsync(token, "/directory/v1/crossTenantAccess/" + b.Id)).Body).Should().Equal(false, false, false, false);
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().CountAsync(e => e.TenantId == a.Id && e.EventType == "tenant.cross_tenant_changed"))).Should().BeGreaterThan(0);

        // B allows A (allow list: a partner row by domain).
        await PutAsync(adminB, "/admin/v1/policies/cross-tenant", new
        {
            partnerDomain = a.Domain, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true,
            externalAccessInbound = true, externalAccessOutbound = true, directConnectInbound = true,
        });
        // External access both ways; direct connect is off on A's side.
        Flags((await GetAsync(token, "/directory/v1/crossTenantAccess/" + b.Domain)).Body).Should().Equal(true, true, false, false);

        var found = await GetAsync(token, "/directory/v1/external/users/by-address?address=" + colleague.UserPrincipalName);
        found.Status.Should().Be(HttpStatusCode.OK, found.Body.ToString());
        found.Body.GetProperty("data").GetProperty("id").GetString().Should().Be(colleague.Id.ToString("D"));
        found.Body.GetProperty("data").GetProperty("tenantId").GetString().Should().Be(b.Id.ToString("D"));
        (await GetAsync(token, "/directory/v1/external/users/by-address?address=nobody@" + b.Domain)).Status.Should().Be(HttpStatusCode.NotFound);

        // A guest-only change keeps the external settings; a partner row of A without them inherits A's default.
        await PutAsync(adminA, "/admin/v1/policies/cross-tenant", new { partnerTenantId = (Guid?)null, inboundAllowed = true, inboundTrustMfa = true, outboundAllowed = true });
        await PutAsync(adminA, "/admin/v1/policies/cross-tenant", new { partnerTenantId = b.Id, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true });
        var (_, settings) = await stack.ApiAsync(adminA, HttpMethod.Get, "/admin/v1/policies/cross-tenant");
        settings.GetProperty("data").GetProperty("default").GetProperty("externalAccessOutbound").GetBoolean().Should().BeTrue();
        settings.GetProperty("data").GetProperty("partners")[0].GetProperty("settings").GetProperty("externalAccessOutbound").ValueKind.Should().Be(JsonValueKind.Null);
        Flags((await GetAsync(token, "/directory/v1/crossTenantAccess/" + b.Domain)).Body).Should().Equal(true, true, false, false);

        // Block list: A's default stays open, its row for B closes outbound.
        await PutAsync(adminA, "/admin/v1/policies/cross-tenant", new
        {
            partnerTenantId = b.Id, inboundAllowed = true, inboundTrustMfa = false, outboundAllowed = true, externalAccessOutbound = false,
        });
        Flags((await GetAsync(token, "/directory/v1/crossTenantAccess/" + b.Domain)).Body).Should().Equal(false, true, false, false);
        (await GetAsync(token, "/directory/v1/external/users/by-address?address=" + colleague.UserPrincipalName)).Status.Should().Be(HttpStatusCode.Forbidden);
        (await GetAsync(token, "/directory/v1/crossTenantAccess/" + a.Domain)).Status.Should().Be(HttpStatusCode.BadRequest, "not another organisation");
        (await GetAsync(token, "/directory/v1/crossTenantAccess/unknown-" + Guid.NewGuid().ToString("N")[..6] + ".test")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    // ---- R-OFFICE-01: BlueOffice registered like every Blue product ---------------------------------------------------------------------

    [Fact]
    public async Task BlueOffice_is_a_seeded_product_with_its_scopes_sku_and_roles_and_office_admin_is_the_admin_centers_only()
    {
        var row = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().SingleAsync(r => r.Identifier == "https://api.office.test" && r.DeletedAt == null));
        row.Name.Should().Be("BlueOffice");
        row.GroupClaims.Should().Be(GroupClaims.Security);
        JsonSerializer.Deserialize<string[]>(row.LicenseSkus).Should().Equal("office.standard");
        using (var scopes = JsonDocument.Parse(row.Scopes))
        {
            scopes.RootElement.EnumerateArray().Select(s => s.GetProperty("value").GetString()).Should().Equal("office.read", "office.write", "office.admin");
        }

        using (var roles = JsonDocument.Parse(row.AppRoles))
        {
            roles.RootElement.EnumerateArray().Select(s => s.GetProperty("value").GetString()).Should().Equal("Office.Admin", "AdminCenter.Read");
        }

        BlueID.Application.OAuth.AdminCenter.Reserved("office.admin").Should().BeTrue("only the admin center's application gets it");
        BlueID.Application.OAuth.AdminConsentScopes.ProductOnly("office.admin").Should().BeTrue();
    }

    // ---- R4: BlueChat scopes and application roles -----------------------------------------------------------------------------------

    [Fact]
    public void BlueChat_declares_the_bot_and_public_api_scopes_and_application_roles()
    {
        var chat = BlueID.Application.Seeding.OAuthSeeder.Products.Single(p => p.Variable == "BID_RESOURCE_CHAT").Define("https://api.chat.example");
        chat.Scopes.Select(s => (s.Value, s.AdminConsentRequired)).Should().Equal(
            ("chat.read", false), ("chat.write", false), ("channel.read", false), ("channel.messages.read", true), ("channel.messages.send", false),
            ("team.manage", true), ("meetings.readwrite", false), ("meetings.artifacts.read", true), ("presence.read", false), ("chat.admin", true));
        string[] applicationRoles =
        [
            "Chat.Messages.Read.All", "Chat.Create.All", "Channel.Messages.Read.All", "Team.Read.All", "Team.Manage.All", "Meetings.ReadWrite.All",
            "Presence.Read.All", "Chat.Bot",
        ];
        chat.AppRoles!.Select(r => r.Value).Should().Contain(applicationRoles).And.Contain(["Chat.Admin", "Chat.ComplianceReader", "AdminCenter.Read"]);
        // Roles for applications only: never offered as a person's role in the admin role catalogue.
        BlueID.Application.Seeding.OAuthSeeder.ApplicationOnlyRoles.Should().Contain(applicationRoles);
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private static bool[] Flags(JsonElement body)
    {
        var d = body.GetProperty("data");
        return
        [
            d.GetProperty("externalAccess").GetProperty("outbound").GetBoolean(), d.GetProperty("externalAccess").GetProperty("inbound").GetBoolean(),
            d.GetProperty("directConnect").GetProperty("outbound").GetBoolean(), d.GetProperty("directConnect").GetProperty("inbound").GetBoolean(),
        ];
    }

    // ---- 15f: self-service sign-up (contract 1.42, docs/00 D113) -------------------------------------------------------------------------

    [Fact]
    public async Task People_of_a_listed_domain_create_their_own_account_after_proving_the_mailbox()
    {
        var t = await TenantAsync("s15f");
        var admin = await stack.CookieOfAsync(t.Admin);
        const string path = "/admin/v1/policies/self-service-signup";
        var team = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Newcomers " + Guid.NewGuid().ToString("N")[..6], GroupType.Security), Actor.System, default));
        var dynamic = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Dyn " + Guid.NewGuid().ToString("N")[..6], GroupType.Security,
            Membership: GroupMembership.Dynamic, DynamicRule: "department eq \"Sales\""), Actor.System, default));

        async Task<string?> RefusedAsync(object body)
        {
            var (status, json) = await stack.ApiAsync(admin, HttpMethod.Put, path, body);
            status.Should().Be(HttpStatusCode.BadRequest, json.ToString());
            return json.GetProperty("errors")[0].GetProperty("code").GetString();
        }

        (await RefusedAsync(new { enabled = true, domains = Array.Empty<string>() })).Should().Be("signup_domain_invalid");
        (await RefusedAsync(new { enabled = true, domains = new[] { "not-ours.test" } })).Should().Be("signup_domain_invalid");
        (await RefusedAsync(new { enabled = true, domains = new[] { t.Domain }, groupIds = new[] { dynamic.Id } })).Should().Be("signup_group_invalid");
        var (okStatus, ok) = await stack.ApiAsync(admin, HttpMethod.Put, path, new { enabled = true, domains = new[] { t.Domain.ToUpperInvariant() }, groupIds = new[] { team.Id } });
        okStatus.Should().Be(HttpStatusCode.OK, ok.ToString());
        ok.GetProperty("data").GetProperty("domains").EnumerateArray().Select(d => d.GetString()).Should().Equal(t.Domain);
        ok.GetProperty("data").GetProperty("groups")[0].GetProperty("displayName").GetString().Should().Be(team.DisplayName);

        using var b = new Browser(stack);
        await b.GetAsync("/login?ui_locales=en");
        b.Html.Should().Contain("id=\"login-signup\"", "an organisation takes sign-ups");

        // The same answer, in the same time, for a new address, a taken one and one of a domain nobody opened.
        var newcomer = "mai.newcomer@" + t.Domain;
        async Task<string> AskAsync(string address)
        {
            await b.GetAsync("/signup?ui_locales=en");
            var started = DateTimeOffset.UtcNow;
            await b.PostAsync("/signup?ui_locales=en", ("Email", address));
            (DateTimeOffset.UtcNow - started).Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(380));
            return System.Text.RegularExpressions.Regex.Replace(b.Html, "value=\"CfDJ8[^\"]+\"", "");
        }

        var answer = await AskAsync(newcomer);
        (await AskAsync(t.Admin)).Should().Be(answer, "the page must not tell whether an account exists");
        (await AskAsync("someone@closed-" + Guid.NewGuid().ToString("N")[..6] + ".test")).Should().Be(answer);
        (await stack.MailToAsync(t.Admin)).Should().NotContain(m => m.Subject.StartsWith("Create your account", StringComparison.Ordinal));

        var mail = (await stack.MailToAsync(newcomer)).Last(m => m.Subject == "Create your account at T " + t.Domain[..^5]);
        var link = System.Text.RegularExpressions.Regex.Match(mail.Body, @"http://id\.test(/signup/complete\?token=[A-Za-z0-9_-]+)").Groups[1].Value;
        link.Should().NotBeEmpty();
        await b.GetAsync(link + "&ui_locales=en");
        b.Html.Should().Contain("Finish creating your account").And.Contain(newcomer);
        var token = b.Hidden("token");
        await b.PostAsync("/signup/complete?ui_locales=en", ("token", token), ("DisplayName", "Mai Tran"), ("NewPassword", "Password2026!!"),
            ("ConfirmPassword", "Password2026!!"));
        b.Html.Should().Contain("too common", "the tenant's password policy applies; the link stays usable");
        const string password = "Lantern-Orchid-Nineteen";
        await b.PostAsync("/signup/complete?ui_locales=en", ("token", token), ("DisplayName", "Mai Tran"), ("NewPassword", password), ("ConfirmPassword", password));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Location.Should().Be("/login?signedup=true&login_hint=" + Uri.EscapeDataString(newcomer));

        (await stack.SignInAsync(newcomer, password)).Cookie.Should().NotBeNull("the new account signs in like anyone else");
        Guid userId;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == newcomer);
            userId = user.Id;
            user.TenantId.Should().Be(t.Id);
            user.AccountType.Should().Be(AccountType.Member);
            user.DisplayName.Should().Be("Mai Tran");
            (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == team.Id && m.MemberUserId == user.Id && m.DeletedAt == null)).Should().BeTrue();
            (await db.LicenseAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == user.Id)).Should().BeFalse();
            (await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == user.Id)).Should().BeFalse();
            (await db.Outbox.AnyAsync(e => e.SubjectId == user.Id && e.EventType == "user.created")).Should().BeTrue();
            var idText = user.Id.ToString();
            (await db.AuditLogs.AnyAsync(a => a.TenantId == t.Id && a.Action == "user.signed_up" && a.EntityId == idText)).Should().BeTrue();
        }

        await b.GetAsync(link + "&ui_locales=en");
        b.Html.Should().Contain("id=\"signup-invalid\"", "a link works once");
        var mails = (await stack.MailToAsync(newcomer)).Count;
        await AskAsync(newcomer);
        (await stack.MailToAsync(newcomer)).Count.Should().Be(mails, "an address with an account gets no sign-up link");

        // Closing sign-up kills links already mailed.
        var second = "second.person@" + t.Domain;
        await AskAsync(second);
        var secondLink = System.Text.RegularExpressions.Regex.Match((await stack.MailToAsync(second)).Last().Body,
            @"http://id\.test(/signup/complete\?token=[A-Za-z0-9_-]+)").Groups[1].Value;
        (await stack.ApiAsync(admin, HttpMethod.Put, path, new { enabled = false, domains = new[] { t.Domain } })).Status.Should().Be(HttpStatusCode.OK);
        await b.GetAsync(secondLink + "&ui_locales=en");
        b.Html.Should().Contain("id=\"signup-invalid\"");

        // Erasure takes the sign-up rows that name the person.
        await WriterAsync(w => w.DeleteUserAsync(t.Id, userId, Actor.System, default));
        await WriterAsync(w => w.PurgeUserAsync(t.Id, userId, Actor.System, default));
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.SignUpRequests.IgnoreQueryFilters().AnyAsync(r => r.UserId == userId || r.Email == newcomer)).Should().BeFalse();
        }
    }

    // ---- 18g: lifecycle workflows (contract 1.42, docs/00 D115) -----------------------------------------------------------------------------

    [Fact]
    public async Task Joiner_and_leaver_workflows_run_once_on_peoples_dates_and_never_touch_administrators()
    {
        var t = await TenantAsync("w18g", "drive.standard");
        var admin = await stack.CookieOfAsync(t.Admin);
        const string path = "/admin/v1/lifecycle-workflows";
        var team = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Joiners " + Guid.NewGuid().ToString("N")[..6], GroupType.Security), Actor.System, default));
        var manager = await PersonAsync(t, "boss");
        var newbie = await PersonAsync(t, "newbie");
        var later = await PersonAsync(t, "later");
        var old = await PersonAsync(t, "old");
        var leaver = await PersonAsync(t, "leaver");
        var adminLeaver = await PersonAsync(t, "admleaver");
        await WriterAsync(async w =>
        {
            await w.SetUserEnabledAsync(t.Id, newbie.Id, false, "admin_action", Actor.System, default);
            await w.SetManagerAsync(t.Id, newbie.Id, manager.Id, Actor.System, default);
            await w.AddMemberAsync(t.Id, team.Id, leaver.Id, null, Actor.System, default);
            await w.AssignLicenseAsync(t.Id, leaver.Id, null, "drive.standard", Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, adminLeaver.Id, AdminRoles.HelpdeskAdmin, AdminScope.Tenant, null, Actor.System, default);
        });

        var today = DateOnly.FromDateTime(DateTime.UtcNow); // the test tenant's time zone is UTC
        async Task SetDateAsync(User u, string field, DateOnly d)
        {
            var (s, body) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/users/{u.Id}", new Dictionary<string, string> { [field] = d.ToString("yyyy-MM-dd") });
            s.Should().Be(HttpStatusCode.OK, body.ToString());
            body.GetProperty("data").GetProperty(field).GetString().Should().Be(d.ToString("yyyy-MM-dd"));
        }

        var (badDate, badDateBody) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/users/{newbie.Id}", new { employeeHireDate = "31/01/2027" });
        badDate.Should().Be(HttpStatusCode.BadRequest);
        badDateBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("employee_date_invalid");
        await SetDateAsync(newbie, "employeeHireDate", today);
        await SetDateAsync(later, "employeeHireDate", today.AddDays(10));
        await SetDateAsync(old, "employeeHireDate", today.AddDays(-20));
        await SetDateAsync(leaver, "employeeLeaveDate", today.AddDays(-1));
        await SetDateAsync(adminLeaver, "employeeLeaveDate", today);

        async Task<string?> RefusedAsync(object body)
        {
            var (status, json) = await stack.ApiAsync(admin, HttpMethod.Post, path, body);
            status.Should().Be(HttpStatusCode.BadRequest, json.ToString());
            return json.GetProperty("errors")[0].GetProperty("code").GetString();
        }

        (await RefusedAsync(new { name = "x", kind = "MOVER", enabled = true, offsetDays = 0, tasks = new[] { new { type = "DISABLE_ACCOUNT" } } }))
            .Should().Be("lifecycle_workflow_invalid");
        (await RefusedAsync(new { name = "x", kind = "JOINER", enabled = true, offsetDays = 0, tasks = new[] { new { type = "DELETE_ACCOUNT" } } }))
            .Should().Be("lifecycle_task_invalid", "a joiner never deletes");
        (await RefusedAsync(new { name = "x", kind = "LEAVER", enabled = true, offsetDays = 0, tasks = new[] { new { type = "DELETE_ACCOUNT" }, new { type = "DISABLE_ACCOUNT" } } }))
            .Should().Be("lifecycle_task_invalid", "deleting comes last");

        var (jStatus, joiner) = await stack.ApiAsync(admin, HttpMethod.Post, path, new
        {
            name = "New starters", kind = "JOINER", enabled = true, offsetDays = 0,
            tasks = new object[]
            {
                new { type = "ENABLE_ACCOUNT" }, new { type = "ADD_TO_GROUPS", groupIds = new[] { team.Id } }, new { type = "SEND_WELCOME_MAIL" },
                new { type = "NOTIFY_MANAGER" },
            },
        });
        jStatus.Should().Be(HttpStatusCode.OK, joiner.ToString());
        var joinerId = joiner.GetProperty("data").GetProperty("id").GetGuid();
        var (lStatus, leaverWf) = await stack.ApiAsync(admin, HttpMethod.Post, path, new
        {
            name = "Leavers", kind = "LEAVER", enabled = true, offsetDays = 0,
            tasks = new object[] { new { type = "DISABLE_ACCOUNT" }, new { type = "REMOVE_FROM_GROUPS" }, new { type = "REMOVE_LICENSES" }, new { type = "DELETE_ACCOUNT" } },
        });
        lStatus.Should().Be(HttpStatusCode.OK, leaverWf.ToString());
        var leaverId = leaverWf.GetProperty("data").GetProperty("id").GetGuid();
        (await stack.ApiAsync(admin, HttpMethod.Post, path, new { name = "Leavers", kind = "LEAVER", enabled = false, offsetDays = 0, tasks = new[] { new { type = "DISABLE_ACCOUNT" } } }))
            .Status.Should().Be(HttpStatusCode.Conflict);

        async Task<int> RunDueAsync()
        {
            await using var scope = stack.WebScope();
            return await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.LifecycleWorkflows>().RunDueAsync(default);
        }

        await RunDueAsync();
        (await RunDueAsync()).Should().Be(0, "a scheduled run happens once per workflow, person and date");

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var n = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Id == newbie.Id);
            n.Status.Should().Be(UserStatus.Active, "the joiner workflow enabled the new starter");
            (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == team.Id && m.MemberUserId == newbie.Id && m.DeletedAt == null)).Should().BeTrue();
            var runs = await db.LifecycleRuns.IgnoreQueryFilters().Where(r => r.WorkflowId == joinerId).ToListAsync();
            runs.Select(r => r.UserId).Should().Equal([newbie.Id], "the date ten days ahead is not due and the one twenty days ago is past the catch-up window");
            runs[0].Status.Should().Be("COMPLETED", runs[0].Results);

            var l = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Id == leaver.Id);
            l.Status.Should().Be(UserStatus.Deleted);
            l.DeletedAt.Should().NotBeNull("the leaver workflow ends with a (restorable) deletion");
            (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == team.Id && m.MemberUserId == leaver.Id && m.DeletedAt == null)).Should().BeFalse();
            (await db.LicenseAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == leaver.Id && a.DeletedAt == null)).Should().BeFalse();

            var a = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Id == adminLeaver.Id);
            a.Status.Should().Be(UserStatus.Active, "an administrator is never touched by a workflow");
            a.DeletedAt.Should().BeNull();
            (await db.LifecycleRuns.IgnoreQueryFilters().SingleAsync(r => r.WorkflowId == leaverId && r.UserId == adminLeaver.Id)).Status.Should().Be("SKIPPED");
            (await db.Outbox.AnyAsync(e => e.SubjectId == leaver.Id && e.EventType == "user.disabled")).Should().BeTrue("tasks go through the writer");
        }

        var welcome = "Welcome to T " + t.Domain[..^5];
        (await stack.MailToAsync(newbie.UserPrincipalName)).Select(m => m.Subject).Should().Contain(welcome);
        (await stack.MailToAsync(manager.UserPrincipalName)).Should().Contain(m => m.Subject.StartsWith("Person newbie joins", StringComparison.Ordinal));

        // Run on demand, whatever the dates; then the runs list shows both kinds.
        var (runStatus, run) = await stack.ApiAsync(admin, HttpMethod.Post, $"{path}/{joinerId}/run", new { userId = later.Id });
        runStatus.Should().Be(HttpStatusCode.OK, run.ToString());
        run.GetProperty("data").GetProperty("onDemand").GetBoolean().Should().BeTrue();
        run.GetProperty("data").GetProperty("results").EnumerateArray().Select(r => r.GetProperty("type").GetString())
            .Should().Equal("ENABLE_ACCOUNT", "ADD_TO_GROUPS", "SEND_WELCOME_MAIL", "NOTIFY_MANAGER");
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, $"{path}/{joinerId}/runs");
        list.GetProperty("data").EnumerateArray().Select(r => r.GetProperty("userId").GetGuid()).Should().BeEquivalentTo([newbie.Id, later.Id]);

        // A person without the permission gets nothing.
        var plain = await stack.CookieOfAsync(later.UserPrincipalName);
        (await stack.ApiAsync(plain, HttpMethod.Get, path)).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"{path}/{joinerId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Get, path)).Body.GetProperty("data").EnumerateArray().Should().ContainSingle();
    }

    private async Task<TestTenant> TenantAsync(string tag, string? sku = null)
    {
        var slug = "c126" + tag + "-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var id = await WriterAsync(async w =>
        {
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            if (sku is not null)
            {
                await w.SetSubscriptionAsync(tenant.Id, sku, 5, null, Actor.System, default);
            }

            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return tenant.Id;
        });
        return new TestTenant(id, domain, admin);
    }

    [Fact]
    public async Task A_platform_rule_lets_a_product_application_from_the_operator_file_exchange_to_another_product()
    {
        // BUG-128: "bluedrive" holds permissions only for its own resource and the directory; the rule alone decides the target's scopes.
        const string Mail = "https://api.mail.test";
        var t = await TenantAsync("x128");
        var person = await PersonAsync(t, "attach");
        var token = await DriveTokenAsync(person);
        (await ExchangeAsync(token, Mail, "mail.read")).Error.Should().Be("invalid_target", "no rule yet");

        Guid ruleId;
        await using (var scope = stack.WebScope())
        {
            ruleId = (await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>()
                .SetAsync(Drive, Mail, ["mail.read"], Actor.System, default)).Id;
        }

        try
        {
            var exchanged = await ExchangeAsync(token, Mail, "mail.read");
            exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
            var jwt = OAuthHelper.Read(exchanged.AccessToken!);
            jwt.GetClaim("aud").Value.Should().Be(Mail);
            jwt.GetClaim("scope").Value.Should().Be("mail.read");
            (await ExchangeAsync(token, Mail, "mail.send")).Error.Should().Be("invalid_scope", "the rule gives mail.read only");
            (await ExchangeAsync(token, "https://api.office.test", "office.read")).Status.Should().Be(HttpStatusCode.BadRequest, "no rule to BlueOffice");
        }
        finally
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>().RemoveAsync(ruleId, Actor.System, default);
        }
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain, "Person " + local,
            Password: StackFixture.UserPassword), Actor.System, default));

    /// <summary>The person's token for BlueDrive, as the product's desktop application gets it.</summary>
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

    private Task<TokenResult> ExchangeAsync(string subjectToken, string resource, string? scope = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange", ["subject_token"] = subjectToken,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token", ["resource"] = resource, ["client_id"] = "bluedrive",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(),
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        return new OAuthHelper(stack).TokenAsync(form);
    }

    /// <summary>BlueDrive's server trades its person's token for a directory token that only invites guests (no exchange rule needed).</summary>
    private async Task<string> GuestInviteTokenAsync(User person)
    {
        var exchanged = await ExchangeAsync(await DriveTokenAsync(person), DirectoryResource, "directory.guests.invite");
        exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
        return exchanged.AccessToken!;
    }

    private async Task<string> ProductTokenAsync(Guid tenant)
    {
        var token = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(), ["scope"] = "directory.read.all", ["resource"] = DirectoryResource, ["client_id"] = "bluedrive",
            ["tenant"] = tenant.ToString("D"),
        });
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        return token.AccessToken!;
    }

    private async Task<(HttpStatusCode Status, JsonElement Body, string? Code)> InviteAsync(string token, string email)
    {
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Post, "/directory/v1/guests/invitations") { Content = JsonContent.Create(new { email, expiresInDays = 90 }) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var res = await api.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        var body = string.IsNullOrEmpty(text) ? default : JsonDocument.Parse(text).RootElement.Clone();
        var code = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("errors", out var errors) && errors.GetArrayLength() > 0
            ? errors[0].GetProperty("code").GetString() : null;
        return (res.StatusCode, body, code);
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string token, string path)
    {
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var res = await api.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, string.IsNullOrEmpty(text) ? default : JsonDocument.Parse(text).RootElement.Clone());
    }

    private async Task PutAsync(string cookie, string path, object body)
    {
        var (status, response) = await stack.ApiAsync(cookie, HttpMethod.Put, path, body);
        status.Should().Be(HttpStatusCode.OK, response.ToString());
    }

    private string Assertion() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "bluedrive", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = "bluedrive", ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(stack.DriveKey) { KeyId = "drive-test" }, SecurityAlgorithms.RsaSha256),
    });

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task WriterAsync(Func<IDirectoryWriter, Task> work)
    {
        await using var scope = stack.WebScope();
        await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
