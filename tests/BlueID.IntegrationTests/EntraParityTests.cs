using System.Net;
using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Rows of the Microsoft Entra ID comparison (docs/13) that BlueID closed after the comparison.</summary>
[Collection(StackCollection.Name)]
public sealed class EntraParityTests(StackFixture stack)
{
    private async Task<BlueID.Domain.User> PersonAsync(string local)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var tenant = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@bluemail.test").Select(u => u.TenantId).SingleAsync();
        return await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>().CreateUserAsync(tenant,
            new BlueID.Application.Directory.NewUser($"{local}.{Guid.NewGuid().ToString("N")[..6]}@bluemail.test", "Parity " + local, Password: StackFixture.UserPassword),
            BlueID.Application.Directory.Actor.System, default);
    }

    [Fact]
    public async Task This_wasnt_me_ends_the_other_sessions_and_tells_the_administrators()
    {
        // docs/13 row 2c (Entra My Sign-ins "This wasn't me").
        var person = await PersonAsync("notme");
        var stranger = await PersonAsync("notme.other");
        var thief = await stack.CookieOfAsync(person.UserPrincipalName);
        var owner = await stack.CookieOfAsync(person.UserPrincipalName);
        var (_, list) = await stack.ApiAsync(owner, HttpMethod.Get, "/me/v1/sign-ins?top=5");
        var signIn = list.GetProperty("data")[0].GetProperty("id").GetInt64();

        // Someone else's sign-in is not mine to report.
        var otherCookie = await stack.CookieOfAsync(stranger.UserPrincipalName);
        (await stack.ApiAsync(otherCookie, HttpMethod.Post, $"/me/v1/sign-ins/{signIn}/report")).Status.Should().Be(HttpStatusCode.NotFound);

        var (status, body) = await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/sign-ins/{signIn}/report");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("sessionsEnded").GetInt32().Should().BeGreaterThanOrEqualTo(1);
        body.GetProperty("data").GetProperty("passwordChangeUrl").GetString().Should().StartWith("/password/change");
        (await stack.ApiAsync(thief, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized, "the other session ended at once");
        (await stack.ApiAsync(owner, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK, "the session that reported stays");

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        (await db.AuditLogs.IgnoreQueryFilters().AnyAsync(a => a.TenantId == person.TenantId && a.Action == "user.sign_in_reported" && a.EntityId == person.Id.ToString("D")))
            .Should().BeTrue("the administrators see the report in the audit log");
    }

    [Fact]
    public async Task Administrators_see_and_forget_the_devices_a_person_signed_in_from()
    {
        // docs/13 rows 2d, 6c (contract 1.40).
        var person = await PersonAsync("devices");
        using (var b = new Browser(stack))
        {
            await b.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
            b.Session.Should().NotBeNull();
        }

        var admin = await stack.CookieOfAsync("admin@bluemail.test");
        var (status, list) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices");
        status.Should().Be(HttpStatusCode.OK, list.ToString());
        var devices = list.GetProperty("data").EnumerateArray().ToList();
        devices.Should().ContainSingle();
        var deviceId = devices[0].GetProperty("id").GetGuid();

        var plain = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(plain, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Status.Should().Be(HttpStatusCode.Forbidden, "people are not their own helpdesk here");
        await new DirectoryWorld(stack).TenantAsync();
        var foreignAdmin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        (await stack.ApiAsync(foreignAdmin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Status.Should().Be(HttpStatusCode.NotFound, "another tenant's person");

        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}/devices/{deviceId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}/devices")).Body.GetProperty("data").EnumerateArray()
            .Select(d => d.GetProperty("id").GetGuid()).Should().NotContain(deviceId, "the forgotten device is gone (the person's own later sign-in added another)");
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}/devices/{deviceId}")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task The_organisations_banned_words_refuse_passwords_and_older_clients_keep_the_list()
    {
        // docs/13 row 4e, docs/00 D87 (contract 1.40). A tenant of its own: the policy changes here.
        var slug = "ban-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        var (_, policy) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/password");
        var p = policy.GetProperty("data");
        p.GetProperty("bannedWords").GetArrayLength().Should().Be(0);
        object Body(object? bannedWords) => bannedWords is null
            ? new { minLength = p.GetProperty("minLength").GetInt32(), requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5 }
            : new { minLength = p.GetProperty("minLength").GetInt32(), requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5, bannedWords };

        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(new[] { "abc" }))).Status.Should().Be(HttpStatusCode.BadRequest);
        var (saved, savedBody) = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(new[] { "Lanternfish", "Copperhold" }));
        saved.Should().Be(HttpStatusCode.OK, savedBody.ToString());

        var refused = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-L4ntern-fish-2026", mustChange = false });
        refused.Status.Should().Be(HttpStatusCode.BadRequest);
        refused.Body.ToString().Should().Contain("password_banned_word");
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-Harbour-Kettle-2026", mustChange = false }))
            .Status.Should().Be(HttpStatusCode.OK);

        // A client that does not know the field (BlueAdmin before 1.40) keeps the list.
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(null))).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/password")).Body.GetProperty("data").GetProperty("bannedWords")
            .EnumerateArray().Select(x => x.GetString()).Should().Equal("Lanternfish", "Copperhold");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/password", Body(Array.Empty<string>()))).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{person.Id}/reset-password", new { password = "Blue-L4ntern-fish-2026", mustChange = false }))
            .Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Logs_export_as_csv_and_old_sign_ins_go_after_the_organisations_retention()
    {
        // docs/13 rows 13d, 13e, docs/00 D88 (contract 1.40). A tenant of its own: retention changes here.
        var slug = "logs-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        Guid tenantId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            db.SignInLogs.Add(new BlueID.Domain.SignInLog
            {
                TenantId = tenantId, Result = BlueID.Domain.SignInResult.Failure, FailureCode = "bad_password", Ip = "203.0.113.9",
                UserAgent = "=HYPERLINK(\"http://evil.test\")", OccurredAt = DateTimeOffset.UtcNow.AddDays(-100),
            });
            await db.SaveChangesAsync();
        }

        using var api = stack.Api.CreateClient();
        HttpRequestMessage Get(string path)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, path);
            req.Headers.Add("Cookie", cookie);
            req.Headers.Add("X-BlueID-CSRF", "1");
            return req;
        }

        var csv = await api.SendAsync(Get("/admin/v1/sign-in-logs/export.csv"));
        csv.StatusCode.Should().Be(HttpStatusCode.OK);
        csv.Content.Headers.ContentType!.MediaType.Should().Be("text/csv");
        var text = await csv.Content.ReadAsStringAsync();
        text.TrimStart('\uFEFF').Should().StartWith("id,occurredAt,kind,userId,userPrincipalName,result");
        text.Should().Contain("bad_password").And.Contain("'=HYPERLINK", "a cell that starts like a formula is defused");
        (await (await api.SendAsync(Get("/admin/v1/sign-in-logs/export.csv?result=SUCCESS"))).Content.ReadAsStringAsync()).Should().NotContain("bad_password");
        var audit = await (await api.SendAsync(Get("/admin/v1/audit-logs/export.csv?action=logs."))).Content.ReadAsStringAsync();
        audit.Should().Contain("logs.exported", "taking a copy of the logs is itself recorded");

        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/sign-in-logs/retention")).Body.GetProperty("data").GetProperty("days").ValueKind
            .Should().Be(System.Text.Json.JsonValueKind.Null);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/sign-in-logs/retention", new { days = 7 })).Status.Should().Be(HttpStatusCode.BadRequest);
        var retention = stack.Web.Services.GetRequiredService<BlueID.Application.Features.Admin.SignInLogRetention>();
        await retention.RunOnceAsync(default);
        (await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.TenantId == tenantId && l.FailureCode == "bad_password")))
            .Should().Be(1, "nothing is removed while the organisation keeps its logs");

        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/sign-in-logs/retention", new { days = 90 })).Status.Should().Be(HttpStatusCode.OK);
        await retention.RunOnceAsync(default);
        (await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.TenantId == tenantId && l.FailureCode == "bad_password")))
            .Should().Be(0);
        (await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.TenantId == tenantId))).Should().BeGreaterThan(0,
            "the owner's own recent sign-in stays");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/sign-in-logs/retention", new { days = (int?)null })).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Sign_in_pages_show_the_organisations_texts_in_the_chosen_language()
    {
        // docs/13 row 16b, docs/00 D89 (contract 1.40).
        var slug = "brand-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Harbour Ltd", localized = new { fr = new { displayName = "Port SARL" } } }))
            .Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("branding_language_invalid");
        var (saved, body) = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/branding", new
        {
            displayName = "Harbour Ltd", signInMessage = "Use your work account.",
            localized = new { vi = new { displayName = "Công ty Bến Cảng", signInMessage = "Dùng tài khoản công việc." } },
        });
        saved.Should().Be(HttpStatusCode.OK, body.ToString());

        async Task<string> PageAsync(string language)
        {
            using var browser = new Browser(stack);
            await browser.GetAsync($"/login?ui_locales={language}");
            await browser.PostAsync($"/login?handler=Name&ui_locales={language}", ("UserName", admin));
            return browser.Html;
        }

        (await PageAsync("vi")).Should().Contain("Công ty Bến Cảng").And.Contain("Dùng tài khoản công việc.").And.NotContain("Harbour Ltd");
        (await PageAsync("en")).Should().Contain("Harbour Ltd").And.Contain("Use your work account.").And.NotContain("Bến Cảng");

        // A client that sends no "localized" (BlueAdmin before 1.40) keeps the texts; {} removes them.
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Harbour Ltd", signInMessage = "Use your work account." })).Status
            .Should().Be(HttpStatusCode.OK);
        (await PageAsync("vi")).Should().Contain("Công ty Bến Cảng");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Harbour Ltd", localized = new { } })).Status.Should().Be(HttpStatusCode.OK);
        (await PageAsync("vi")).Should().Contain("Harbour Ltd");
    }

    [Fact]
    public async Task Refreshes_and_applications_acting_as_themselves_are_logged_apart_from_interactive_sign_ins()
    {
        // docs/13 row 13b, docs/00 D90 (contract 1.40).
        var person = await PersonAsync("refresher");
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var tokens = await oauth.SignInAndGetTokensAsync(cookie);
        var first = await oauth.RefreshAsync(tokens.RefreshToken!);
        first.AccessToken.Should().NotBeNull(first.Body.ToString());
        var second = await oauth.RefreshAsync(first.RefreshToken!);
        second.AccessToken.Should().NotBeNull();

        var rows = await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.UserId == person.Id).ToListAsync());
        rows.Where(l => l.Kind == BlueID.Domain.SignInKind.NonInteractive).Should().ContainSingle("two refreshes within the hour are one row")
            .Which.ClientId.Should().Be("t-spa");
        rows.Should().Contain(l => l.Kind == BlueID.Domain.SignInKind.Interactive);

        // The person's own list and the administrators' default list stay interactive; the filter shows the rest.
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/sign-ins?top=50")).Body.GetProperty("data").GetArrayLength()
            .Should().Be(rows.Count(l => l.Kind == BlueID.Domain.SignInKind.Interactive), "My Sign-ins shows only where the person signed in");
        var admin = await stack.CookieOfAsync("admin@bluemail.test");
        var list = (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}")).Body.GetProperty("data").EnumerateArray().ToList();
        list.Should().OnlyContain(x => x.GetProperty("kind").GetString() == "INTERACTIVE");
        var refreshes = (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}&kind=non_interactive")).Body.GetProperty("data")
            .EnumerateArray().ToList();
        refreshes.Should().ContainSingle().Which.GetProperty("kind").GetString().Should().Be("NON_INTERACTIVE");
        (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/sign-in-logs?kind=sideways")).Status.Should().Be(HttpStatusCode.BadRequest);

        // An application acting as itself (client credentials) is an APPLICATION row of its organisation.
        var conf = await oauth.TokenAsync(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["resource"] = OAuthHelper.Api }, ("t-conf", OAuthHelper.Secret));
        conf.AccessToken.Should().NotBeNull(conf.Body.ToString());
        (await new DirectoryWorld(stack).DbAsync(db => db.SignInLogs.IgnoreQueryFilters().AnyAsync(l => l.ClientId == "t-conf" && l.Kind == BlueID.Domain.SignInKind.Application
            && l.UserId == null))).Should().BeTrue();
    }

    [Fact]
    public async Task A_temporary_access_pass_signs_the_person_in_once_as_multi_factor()
    {
        // docs/13 row 5h, docs/00 D91 (contract 1.40).
        var person = await PersonAsync("tap");
        var admin = await stack.CookieOfAsync("admin@bluemail.test");
        var path = $"/admin/v1/users/{person.Id}/access-pass";
        (await stack.ApiAsync(admin, HttpMethod.Get, path)).Body.GetProperty("data").ValueKind.Should().Be(System.Text.Json.JsonValueKind.Null);
        (await stack.ApiAsync(admin, HttpMethod.Post, path, new { lifetimeMinutes = 5 })).Status.Should().Be(HttpStatusCode.BadRequest);

        var first = (await stack.ApiAsync(admin, HttpMethod.Post, path, new { lifetimeMinutes = 60 })).Body.GetProperty("data").GetProperty("code").GetString()!;
        var created = await stack.ApiAsync(admin, HttpMethod.Post, path, new { lifetimeMinutes = 60, oneTime = true });
        created.Status.Should().Be(HttpStatusCode.OK, created.Body.ToString());
        var code = created.Body.GetProperty("data").GetProperty("code").GetString()!;
        code.Should().HaveLength(16).And.NotBe(first);
        var shown = (await stack.ApiAsync(admin, HttpMethod.Get, path)).Body.GetProperty("data");
        shown.GetProperty("usable").GetBoolean().Should().BeTrue();
        shown.TryGetProperty("code", out _).Should().BeFalse("the code is shown once");

        // The replaced pass no longer works; the new one signs in without the password, as multi-factor.
        using (var old = new Browser(stack))
        {
            await old.PasswordAsync(person.UserPrincipalName, first);
            old.Session.Should().BeNull();
        }

        using (var b = new Browser(stack))
        {
            await b.PasswordAsync(person.UserPrincipalName, code);
            b.Session.Should().NotBeNull();
        }

        var amr = await new DirectoryWorld(stack).DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(x => x.UserId == person.Id).OrderByDescending(x => x.CreatedAt)
            .Select(x => x.Amr).FirstAsync());
        amr.Should().Contain("\"tap\"").And.Contain("\"mfa\"");

        // One-time: spent.
        using (var again = new Browser(stack))
        {
            await again.PasswordAsync(person.UserPrincipalName, code);
            again.Session.Should().BeNull();
        }

        (await stack.ApiAsync(admin, HttpMethod.Get, path)).Body.GetProperty("data").GetProperty("usable").GetBoolean().Should().BeFalse();
        (await stack.ApiAsync(admin, HttpMethod.Delete, path)).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Delete, path)).Status.Should().Be(HttpStatusCode.NotFound);
        (await new DirectoryWorld(stack).DbAsync(db => db.AuditLogs.IgnoreQueryFilters().CountAsync(a => a.EntityId == person.Id.ToString("D") &&
            (a.Action == "user.access_pass_created" || a.Action == "user.access_pass_deleted")))).Should().Be(3);
    }

    [Fact]
    public async Task A_registration_campaign_asks_people_without_a_second_factor_and_they_may_put_it_off()
    {
        // docs/13 row 4c, docs/00 D92 (contract 1.40). A tenant of its own: the policy changes here.
        var slug = "nudge-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        async Task<string?> SignInAsync()
        {
            using var b = new Browser(stack);
            await b.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
            b.Session.Should().NotBeNull();
            return b.Location;
        }

        (await SignInAsync()).Should().NotContain("/login/nudge", "no campaign yet");

        var cookie = await stack.CookieOfAsync(admin);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/mfa", new
        {
            required = false, emailOtpAllowed = true, rememberDeviceDays = 14, passkeyAttestation = "none", registrationNudgeDays = 15,
        })).Status.Should().Be(HttpStatusCode.BadRequest);
        var set = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/mfa", new
        {
            required = false, emailOtpAllowed = true, rememberDeviceDays = 14, passkeyAttestation = "none", registrationNudgeDays = 3,
        });
        set.Status.Should().Be(HttpStatusCode.OK, set.Body.ToString());
        // An older client that does not know the field keeps it.
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/mfa", new
        {
            required = false, emailOtpAllowed = true, rememberDeviceDays = 14, passkeyAttestation = "none",
        })).Body.GetProperty("data").GetProperty("registrationNudgeDays").GetInt32().Should().Be(3);

        using (var b = new Browser(stack))
        {
            await b.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
            b.Location.Should().Contain("/login/nudge");
            await b.FollowAsync();
            b.Html.Should().Contain("nudge-later").And.Contain("/portal/security");
            await b.PostAsync("/login/nudge", ("ReturnUrl", "/portal/"));
            b.Location.Should().Be("/portal/");
        }

        var until = await new DirectoryWorld(stack).DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == person.Id).Select(u => u.MfaNudgeSnoozedUntil).FirstAsync());
        until.Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(3), TimeSpan.FromMinutes(5));
        (await SignInAsync()).Should().NotContain("/login/nudge", "put off for three days");
    }

    [Fact]
    public async Task Members_join_and_leave_public_groups_and_owners_manage_their_groups()
    {
        // docs/13 row 3d, docs/00 D93 (contract 1.40). A tenant of its own.
        var slug = "mygrp-" + Guid.NewGuid().ToString("N")[..8];
        var ownerName = "owner@" + slug + ".test";
        BlueID.Domain.User member, other;
        BlueID.Domain.Group open, closed, privileged, dynamic;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var sys = BlueID.Application.Directory.Actor.System;
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var groupOwner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(ownerName, "Group Owner", Password: StackFixture.UserPassword), sys, default);
            member = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword), sys, default);
            other = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("other@" + slug + ".test", "Other", Password: StackFixture.UserPassword), sys, default);
            open = await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Open club", Visibility: BlueID.Domain.GroupVisibility.Public), sys, default);
            closed = await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Closed club"), sys, default);
            privileged = await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Role holders", Visibility: BlueID.Domain.GroupVisibility.Public), sys, default);
            dynamic = await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Everyone", Membership: BlueID.Domain.GroupMembership.Dynamic,
                DynamicRule: "accountType eq \"MEMBER\"", Visibility: BlueID.Domain.GroupVisibility.Public), sys, default);
            await w.AddOwnerAsync(tenant.Id, closed.Id, groupOwner.Id, sys, default);
            await w.AddOwnerAsync(tenant.Id, privileged.Id, groupOwner.Id, sys, default);
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var resource = await db.ApiResources.IgnoreQueryFilters().Select(x => x.Id).FirstAsync();
            db.AppRoleAssignments.Add(new BlueID.Domain.AppRoleAssignment { TenantId = tenant.Id, ResourceId = resource, Role = "Reader", GroupId = privileged.Id });
            await db.SaveChangesAsync();
        }

        var me = await stack.CookieOfAsync(member.UserPrincipalName);
        var joinable = (await stack.ApiAsync(me, HttpMethod.Get, "/me/v1/groups/joinable")).Body.GetProperty("data").EnumerateArray()
            .Select(x => x.GetProperty("id").GetGuid()).ToList();
        joinable.Should().Equal(open.Id);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{open.Id}/join")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{closed.Id}/join")).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("group_not_joinable");
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{privileged.Id}/join")).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("group_privileged");
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{dynamic.Id}/join")).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(me, HttpMethod.Get, "/me/v1/groups/joinable")).Body.GetProperty("data").GetArrayLength().Should().Be(0);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{open.Id}/leave")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{open.Id}/leave")).Status.Should().Be(HttpStatusCode.NotFound);

        // Owners manage the people of their own groups only, and never of a group that hands out roles.
        (await stack.ApiAsync(me, HttpMethod.Get, $"/me/v1/groups/{closed.Id}/members")).Status.Should().Be(HttpStatusCode.NotFound);
        var owner = await stack.CookieOfAsync(ownerName);
        (await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/groups/{closed.Id}/members", new { userId = member.Id })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/groups/{closed.Id}/members", new { userPrincipalName = other.UserPrincipalName.ToUpperInvariant() }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/groups/{closed.Id}/members", new { userPrincipalName = "nobody@elsewhere.test" }))
            .Status.Should().Be(HttpStatusCode.NotFound);
        (await stack.ApiAsync(owner, HttpMethod.Get, $"/me/v1/groups/{closed.Id}/members")).Body.GetProperty("data").EnumerateArray()
            .Select(x => x.GetProperty("userId").GetGuid()).Should().BeEquivalentTo([member.Id, other.Id]);
        (await stack.ApiAsync(owner, HttpMethod.Delete, $"/me/v1/groups/{closed.Id}/members/{other.Id}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/groups/{privileged.Id}/members", new { userId = member.Id })).Status
            .Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(owner, HttpMethod.Post, $"/me/v1/groups/{open.Id}/members", new { userId = member.Id })).Status.Should().Be(HttpStatusCode.NotFound);
        (await new DirectoryWorld(stack).DbAsync(db => db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == closed.Id && m.DeletedAt == null)
            .Select(m => m.MemberUserId).ToListAsync())).Should().Equal(member.Id);
    }

    [Fact]
    public async Task An_administrator_registers_a_hardware_oath_token_proved_by_its_code()
    {
        // docs/13 row 5j, docs/00 D94 (contract 1.40): an 8-digit, 60-second token.
        var person = await PersonAsync("oath");
        var admin = await stack.CookieOfAsync("admin@bluemail.test");
        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(20);
        var base32 = BlueID.Infrastructure.Security.Base32.Encode(secret);
        var serial = "HW-" + Guid.NewGuid().ToString("N")[..10];
        string CodeAt(int offset) => BlueID.Infrastructure.Security.Totp.Code(secret, BlueID.Infrastructure.Security.Totp.StepAt(DateTimeOffset.UtcNow, 60) + offset, 8);
        var path = $"/admin/v1/users/{person.Id}/oath-tokens";

        (await stack.ApiAsync(admin, HttpMethod.Post, path, new { serial, secret = base32, period = 60, digits = 8, code = "12345678" })).Status
            .Should().Be(HttpStatusCode.BadRequest, "a code the token does not show proves a mistyped secret");
        (await stack.ApiAsync(admin, HttpMethod.Post, path, new { serial, secret = base32, period = 45, digits = 8, code = CodeAt(0) })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        (await stack.ApiAsync(admin, HttpMethod.Post, path, new { serial, secret = "not*base32", period = 60, digits = 8, code = CodeAt(0) })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        var ok = await stack.ApiAsync(admin, HttpMethod.Post, path, new { serial, secret = base32.ToLowerInvariant(), period = 60, digits = 8, code = CodeAt(0) });
        ok.Status.Should().Be(HttpStatusCode.OK, ok.Body.ToString());
        ok.Body.GetProperty("data").GetProperty("serial").GetString().Should().Be(serial);

        var other = await PersonAsync("oath.other");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{other.Id}/oath-tokens", new { serial, secret = base32, period = 60, digits = 8, code = CodeAt(0) }))
            .Status.Should().Be(HttpStatusCode.Conflict, "one token, one person");

        // The token works as the second step (8 digits, 60-second steps; the code used to register it is spent).
        await using var scope = stack.WebScope();
        var mfa = scope.ServiceProvider.GetRequiredService<BlueID.Application.Auth.MfaService>();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().FirstAsync(u => u.Id == person.Id);
        (await mfa.VerifyTotpAsync(user, CodeAt(0), default)).Ok.Should().BeFalse();
        (await mfa.VerifyTotpAsync(user, CodeAt(1), default)).Ok.Should().BeTrue();
        (await db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == person.Id && m.Type == BlueID.Domain.MfaMethodType.RecoveryCodes))
            .Should().BeFalse("the administrator never sees recovery codes");
    }

    [Fact]
    public async Task Access_policies_can_target_device_platforms()
    {
        // docs/13 row 12c, docs/00 D95 (contract 1.40): the platform comes from the User-Agent.
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36").Should().Be("android");
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148").Should().Be("ios");
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1").Should().Be("ios");
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0").Should().Be("windows");
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0").Should().Be("macos");
        BlueID.Application.Access.DevicePlatforms.Of("Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0").Should().Be("linux");
        BlueID.Application.Access.DevicePlatforms.Of("curl/8.5.0").Should().Be("other");
        BlueID.Application.Access.DevicePlatforms.Of(null).Should().Be("other");

        var slug = "plat-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person, ownerUser;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = ownerUser = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { ownerUser.Id } })).Status.Should().Be(HttpStatusCode.OK);
        object Policy(object platforms) => new
        {
            name = "Phones only", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { all = true }, platforms },
            grant = new { block = true },
        };
        var bad = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(new { include = new[] { "beos" } }));
        bad.Status.Should().Be(HttpStatusCode.BadRequest);
        bad.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("policy_condition_invalid");
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(new { exclude = new[] { "any" } }))).Status.Should().Be(HttpStatusCode.BadRequest);

        // Block every platform except Android and iOS.
        var saved = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(new { include = new[] { "any" }, exclude = new[] { "android", "ios" } }));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());
        async Task<string> ResultOn(string? platform)
        {
            var r = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, platform });
            r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
            return r.Body.GetProperty("data").GetProperty("policies")[0].GetProperty("result").GetString()!;
        }

        (await ResultOn("android")).Should().Be("notApplied");
        (await ResultOn("ios")).Should().Be("notApplied");
        (await ResultOn("windows")).Should().Be("blocked");
        (await ResultOn(null)).Should().Be("blocked", "an unknown platform is \"other\"");
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, platform = "beos" })).Status.Should().Be(HttpStatusCode.BadRequest);

        // A real sign-in without a known User-Agent counts as "other": blocked.
        var signIn = await stack.SignInAsync(person.UserPrincipalName, StackFixture.UserPassword);
        signIn.Cookie.Should().BeNull();
    }

    [Fact]
    public async Task A_policy_requires_terms_of_use_accepted_per_version_before_an_application_opens()
    {
        // docs/13 rows 1g, 12h, docs/00 D96 (contract 1.40).
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var slug = "tou-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person, ownerUser;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            ownerUser = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, ownerUser.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { ownerUser.Id } })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/terms", new { name = "", text = "x" })).Status.Should().Be(HttpStatusCode.BadRequest);
        var created = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/terms", new { name = "Acceptable use", text = "Be kind.\n\nNo sharing passwords." });
        created.Status.Should().Be(HttpStatusCode.OK, created.Body.ToString());
        var termsId = created.Body.GetProperty("data").GetProperty("id").GetGuid();
        created.Body.GetProperty("data").GetProperty("version").GetInt32().Should().Be(1);

        object Policy(Guid terms) => new
        {
            name = "Terms for the SPA", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-spa" } } },
            grant = new { requireTermsOfUse = terms },
        };
        var unknown = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(Guid.NewGuid()));
        unknown.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("terms_not_found");
        var saved = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(termsId));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/access/terms/{termsId}")).Body.GetProperty("errors")[0].GetProperty("code").GetString()
            .Should().Be("terms_in_use");
        var whatIf = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, clientId = "t-spa" });
        whatIf.Body.GetProperty("data").GetProperty("policies")[0].GetProperty("result").GetString().Should().Be("termsRequired");

        // Signing in to BlueID itself is not covered; the application sends the person to /terms first.
        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        browser.Session.Should().NotBeNull();
        var (_, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest("t-spa", "openid", null, challenge);
        var silent = new Dictionary<string, string?>(request) { ["prompt"] = "none" };
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(browser.Session, silent)).Should().Be("interaction_required");
        var url = Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/connect/authorize", request);
        await browser.GetAsync(url);
        browser.Location.Should().StartWith("/terms?id=" + termsId.ToString("D"));
        await browser.FollowAsync();
        browser.Html.Should().Contain("No sharing passwords.");

        // Declining lets nothing through; accepting continues the same request with a code.
        await browser.PostAsync("/terms?handler=Decline", ("Id", termsId.ToString()), ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Version", "1"));
        browser.Html.Should().Contain("terms-declined");
        await browser.GetAsync(url);
        await browser.FollowAsync();
        var back = browser.Hidden("ReturnUrl");
        back.Should().StartWith("/connect/authorize");
        await browser.PostAsync("/terms?handler=Accept", ("Id", termsId.ToString()), ("ReturnUrl", back), ("Version", "1"));
        browser.Html.Should().Contain("http-equiv=\"refresh\" content=\"0;url=/connect/authorize", "a page POST continues the protocol by meta refresh (BUG-122)");
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(browser.Session, request)).Should().Be("none");

        var accepted = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/access/terms/{termsId}/acceptances");
        accepted.Body.GetProperty("data")[0].GetProperty("userId").GetGuid().Should().Be(person.Id);
        var mine = await stack.ApiAsync(browser.Session!, HttpMethod.Get, "/me/v1/terms");
        mine.Body.GetProperty("data")[0].GetProperty("version").GetInt32().Should().Be(1);

        // A new text is a new version: accept again (an acceptance of the old version is refused as changed).
        var changed = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/access/terms/{termsId}", new { name = "Acceptable use", text = "Be kind. Version two." });
        changed.Body.GetProperty("data").GetProperty("version").GetInt32().Should().Be(2);
        changed.Body.GetProperty("data").GetProperty("acceptedCurrentVersion").GetInt32().Should().Be(0);
        (await oauth.AuthorizeAsync(browser.Session, request)).Location.Should().StartWith("/terms?id=");
        await browser.GetAsync(url);
        await browser.FollowAsync();
        await browser.PostAsync("/terms?handler=Accept", ("Id", termsId.ToString()), ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Version", "1"));
        browser.Html.Should().Contain("Version two.", "the page shows the new version instead");
        await browser.PostAsync("/terms?handler=Accept", ("Id", termsId.ToString()), ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Version", "2"));
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(browser.Session, request)).Should().Be("none");
    }

    [Fact]
    public async Task Low_risk_consent_lets_people_approve_only_classified_permissions_of_verified_publishers()
    {
        // docs/13 rows 11a, 11d, docs/00 D97 (contract 1.40).
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var slug = "lrc-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        var ownApp = "own-" + slug;
        var foreignApp = "foreign-" + slug;
        BlueID.Domain.User person;
        Guid tenantId, foreignAppId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var reg = scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            string[] grants = [OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.AuthorizationCode];
            string[] scopes = [.. BlueID.Application.OAuth.ApplicationRegistry.OidcScopes, "t.read", "t.write"];
            await reg.EnsureClientAsync(tenant.Id, new BlueID.Application.OAuth.ClientDefinition(ownApp, "Own " + slug, BlueID.Domain.ApplicationKind.Public,
                [OAuthHelper.Redirect], [], grants, [OAuthHelper.Api], scopes), default);
            // Another organisation's multi-tenant application this tenant added: not a verified publisher.
            var other = await w.CreateTenantAsync("P " + slug, "p" + slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await reg.EnsureClientAsync(other.Id, new BlueID.Application.OAuth.ClientDefinition(foreignApp, "Foreign " + slug, BlueID.Domain.ApplicationKind.Public,
                [OAuthHelper.Redirect], [], grants, [OAuthHelper.Api], scopes, MultiTenant: true), default);
            foreignAppId = await db.ClientApplications.IgnoreQueryFilters().Where(a => a.ClientId == foreignApp).Select(a => a.Id).FirstAsync();
            db.TenantAppLinks.Add(new BlueID.Domain.TenantAppLink { TenantId = tenant.Id, ApplicationId = foreignAppId });
            await db.SaveChangesAsync();
        }

        var cookie = await stack.CookieOfAsync(admin);
        var bad = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/consent/permission-classifications", new { low = new[] { "no.such.scope" } });
        bad.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("permission_unknown");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/consent/permission-classifications", new { low = new[] { "t.read" } })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Patch, "/admin/v1/tenant", new { userConsent = "SOMETIMES" })).Status.Should().Be(HttpStatusCode.BadRequest);
        var set = await stack.ApiAsync(cookie, HttpMethod.Patch, "/admin/v1/tenant", new { userConsent = "LOW_RISK_VERIFIED" });
        set.Body.GetProperty("data").GetProperty("userConsent").GetString().Should().Be("LOW_RISK_VERIFIED");
        set.Body.GetProperty("data").GetProperty("usersMayConsent").GetBoolean().Should().BeTrue();

        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        async Task<bool> RequestModeAsync(string clientId, string scope)
        {
            var (_, challenge) = OAuthHelper.Pkce();
            var a = await oauth.AuthorizeAsync(browser.Session, OAuthHelper.CodeRequest(clientId, scope, OAuthHelper.Api, challenge));
            a.Location.Should().StartWith("/consent?ReturnUrl=", a.Body);
            await browser.GetAsync(a.Location! + "&ui_locales=en");
            return browser.Html.Contains("name=\"Reason\"");
        }

        (await RequestModeAsync(ownApp, "openid t.read")).Should().BeFalse("a low-risk permission of the organisation's own application");
        (await RequestModeAsync(ownApp, "openid t.read t.write")).Should().BeTrue("t.write is not classified");
        (await RequestModeAsync(foreignApp, "openid t.read")).Should().BeTrue("not a verified publisher");

        // Approved in the platform catalog: a verified publisher.
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            db.CatalogListings.Add(new BlueID.Domain.CatalogListing { TenantId = db.ClientApplications.IgnoreQueryFilters().First(a => a.Id == foreignAppId).TenantId,
                ApplicationId = foreignAppId, Listed = true, Status = BlueID.Domain.CatalogListingStatus.Listed,
                Approved = System.Text.Json.JsonSerializer.Serialize(new BlueID.Application.Apps.CatalogSnapshot("Foreign " + slug, null, "Test listing", null, null, null, null,
                    ["openid", "t.read"], [OAuthHelper.Redirect]), System.Text.Json.JsonSerializerOptions.Web) });
            return await db.SaveChangesAsync();
        });
        (await RequestModeAsync(foreignApp, "openid t.read")).Should().BeFalse();

        (await stack.ApiAsync(cookie, HttpMethod.Patch, "/admin/v1/tenant", new { userConsent = "NONE" })).Body.GetProperty("data").GetProperty("usersMayConsent")
            .GetBoolean().Should().BeFalse();
        (await RequestModeAsync(ownApp, "openid t.read")).Should().BeTrue();
    }

    [Fact]
    public async Task A_policy_requires_a_custom_authentication_strength()
    {
        // docs/13 row 12n, docs/00 D98 (contract 1.40).
        var slug = "str-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person, ownerUser;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            ownerUser = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, ownerUser.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { ownerUser.Id } })).Status.Should().Be(HttpStatusCode.OK);
        var bad = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/authentication-strengths", new { name = "Odd", combinations = new[] { "smoke-signals" } });
        bad.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("strength_combinations_invalid");
        async Task<Guid> StrengthAsync(string name, params string[] combinations)
        {
            var r = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/authentication-strengths", new { name, combinations });
            r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
            return r.Body.GetProperty("data").GetProperty("id").GetGuid();
        }

        var passkeys = await StrengthAsync("Passkeys only", "passkey");
        var passes = await StrengthAsync("Access passes only", "temporaryAccessPass");
        var list = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/access/authentication-strengths");
        list.Body.GetProperty("data").GetProperty("combinations").GetArrayLength().Should().Be(5);

        async Task<Guid> PolicyAsync(string name, Guid strength)
        {
            var r = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", new
            {
                name, state = "ON",
                conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-spa" } } },
                grant = new { requireAuthenticationStrength = strength },
            });
            r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
            return r.Body.GetProperty("data").GetProperty("id").GetGuid();
        }

        async Task<(string Result, string? Acr)> WhatIfAsync(params string[] amr)
        {
            var r = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, clientId = "t-spa", amr });
            r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
            var d = r.Body.GetProperty("data");
            var acr = d.GetProperty("requiredAcr");
            return (d.GetProperty("policies")[0].GetProperty("result").GetString()!, acr.ValueKind == System.Text.Json.JsonValueKind.Null ? null : acr.GetString());
        }

        var first = await PolicyAsync("Passkeys for the SPA", passkeys);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/access/authentication-strengths/{passkeys}")).Body.GetProperty("errors")[0].GetProperty("code")
            .GetString().Should().Be("strength_in_use");
        (await WhatIfAsync("pwd")).Should().Be(("authenticationStrengthRequired", "phr"));
        (await WhatIfAsync("pwd", "otp", "mfa")).Should().Be(("authenticationStrengthRequired", "phr"), "a passkey step-up can still bring it");
        (await WhatIfAsync("hwk", "user", "mfa")).Should().Be(("granted", null));

        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/access/policies/{first}")).Status.Should().Be(HttpStatusCode.OK);
        await PolicyAsync("Passes for the SPA", passes);
        (await WhatIfAsync("pwd")).Should().Be(("authenticationStrengthRequired", "mfa"));
        (await WhatIfAsync("pwd", "otp", "mfa")).Result.Should().Be("blocked", "no step-up turns an app code into an access pass");
        (await WhatIfAsync("tap", "mfa")).Should().Be(("granted", null));
    }

    [Fact]
    public async Task Risky_users_are_detected_confirmed_dismissed_and_remediated_and_policies_can_target_them()
    {
        // docs/13 row 14b, docs/00 D99 (contract 1.40).
        var slug = "rsk-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person, ownerUser;
        Guid tenantId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            ownerUser = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, ownerUser.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        async Task<System.Text.Json.JsonElement> RiskyAsync(bool all = false) =>
            (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/access/risky-users" + (all ? "?all=true" : ""))).Body.GetProperty("data");
        (await RiskyAsync()).GetArrayLength().Should().Be(0);

        // A burst of wrong passwords in the last hour (high sign-in risk), then the right one: medium user risk.
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var now = DateTimeOffset.UtcNow;
            for (var k = 0; k < 10; k++)
            {
                db.SignInLogs.Add(new BlueID.Domain.SignInLog { TenantId = tenantId, UserId = person.Id, Result = BlueID.Domain.SignInResult.Failure,
                    FailureCode = "bad_password", OccurredAt = now.AddMinutes(-5 - k) });
            }

            return await db.SaveChangesAsync();
        });
        using (var browser = new Browser(stack))
        {
            await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        }

        var risky = await RiskyAsync();
        risky.GetArrayLength().Should().Be(1);
        risky[0].GetProperty("level").GetString().Should().Be("MEDIUM");
        risky[0].GetProperty("state").GetString().Should().Be("AT_RISK");
        risky[0].GetProperty("reason").GetString().Should().Be("success_after_failures");

        // A policy for medium and high user risk.
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { ownerUser.Id } })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "Odd", state = "ON", conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-spa" } }, userRisk = new[] { "extreme" } },
            grant = new { block = true },
        })).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("policy_condition_invalid");
        var created = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "Risky people", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-spa" } }, userRisk = new[] { "medium", "high" } },
            grant = new { block = true },
        });
        created.Status.Should().Be(HttpStatusCode.OK, created.Body.ToString());
        async Task<string> WhatIfAsync()
        {
            var r = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = person.Id, clientId = "t-spa", amr = new[] { "pwd" } });
            return r.Body.GetProperty("data").GetProperty("policies")[0].GetProperty("result").GetString()!;
        }

        (await WhatIfAsync()).Should().Be("blocked");

        // The person changes the password: remediated, the policy no longer applies.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>()
                .ChangePasswordAsync(tenantId, person.Id, "Lantern-orbit-" + slug + "-41", false, "self_service", BlueID.Application.Directory.Actor.System, default);
        }

        (await RiskyAsync()).GetArrayLength().Should().Be(0);
        (await RiskyAsync(all: true))[0].GetProperty("state").GetString().Should().Be("REMEDIATED");
        (await WhatIfAsync()).Should().Be("notApplied");

        // An administrator confirms the account compromised: high risk, sessions end, the password must change at the next sign-in.
        using var signedIn = new Browser(stack);
        await signedIn.PasswordAsync(person.UserPrincipalName, "Lantern-orbit-" + slug + "-41");
        signedIn.Session.Should().NotBeNull();
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access/risky-users/{person.Id}/confirm-compromised")).Status.Should().Be(HttpStatusCode.OK);
        (await RiskyAsync())[0].GetProperty("state").GetString().Should().Be("CONFIRMED_COMPROMISED");
        (await RiskyAsync())[0].GetProperty("level").GetString().Should().Be("HIGH");
        (await WhatIfAsync()).Should().Be("blocked");
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            (await db.Sessions.IgnoreQueryFilters().CountAsync(x => x.UserId == person.Id && x.RevokedAt == null)).Should().Be(0);
            (await db.Passwords.IgnoreQueryFilters().AnyAsync(x => x.UserId == person.Id && x.DeletedAt == null && x.MustChange)).Should().BeTrue();
            return 0;
        });

        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access/risky-users/{person.Id}/dismiss")).Status.Should().Be(HttpStatusCode.OK);
        (await RiskyAsync()).GetArrayLength().Should().Be(0);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access/risky-users/{person.Id}/dismiss")).Body.GetProperty("errors")[0].GetProperty("code")
            .GetString().Should().Be("user_risk_not_found");
    }

    [Fact]
    public async Task Custom_admin_roles_grant_only_their_permissions_and_never_hand_out_roles()
    {
        // docs/13 row 18b, docs/00 D100 (contract 1.40).
        var slug = "crl-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person;
        Guid tenantId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("helper@" + slug + ".test", "Helper", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        var allowed = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/custom-admin-roles/permissions");
        allowed.Body.GetProperty("data").EnumerateArray().Select(x => x.GetString()).Should().NotContain(["roles.write", "platform.tenants.write"]);
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/custom-admin-roles", new { name = "Escalator", permissions = new[] { "roles.write" } }))
            .Should().Be("admin_role_permissions_invalid");

        var created = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/custom-admin-roles",
            new { name = "Sign-in helpers", description = "Reads people and resets their sign-in methods.", permissions = new[] { "directory.users.read", "directory.users.security" } });
        created.Status.Should().Be(HttpStatusCode.OK, created.Body.ToString());
        var code = created.Body.GetProperty("data").GetProperty("code").GetString()!;
        code.Should().StartWith("CUSTOM_");
        created.Body.GetProperty("data").GetProperty("scopes").EnumerateArray().Select(x => x.GetString()).Should().Contain("ORG_UNIT");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/custom-admin-roles", new { name = "Sign-in helpers", permissions = new[] { "audit.read" } }))
            .Should().Be("admin_role_name_taken");
        var auditors = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/custom-admin-roles", new { name = "Log readers", permissions = new[] { "audit.read" } });
        var auditorsCode = auditors.Body.GetProperty("data").GetProperty("code").GetString()!;

        var catalog = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/admin-roles");
        catalog.Body.GetProperty("data").EnumerateArray().Should().Contain(x => x.GetProperty("code").GetString() == code && x.GetProperty("custom").GetBoolean());

        var personCookie = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = person.Id, role = code, scope = "TENANT" }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(personCookie, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Nope " + slug })).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(personCookie, HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = person.Id, role = "GLOBAL_ADMIN", scope = "TENANT" }))
            .Status.Should().Be(HttpStatusCode.Forbidden);

        // Products never see custom roles in bid_admin_roles.
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.DirectoryClaims>().AdminRolesAsync(person, default)).Should().BeEmpty();
        }

        // A role with tenant-only permissions is not given for one organizational unit.
        var unit = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/org-units", new { name = "Branch " + slug });
        var unitId = unit.Body.GetProperty("data").GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = person.Id, role = auditorsCode, scope = "ORG_UNIT", orgUnitId = unitId }))
            .Should().Be("admin_role_tenant_only");

        Code(await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/custom-admin-roles/{code}")).Should().Be("admin_role_in_use");
        var assignments = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/admin-role-assignments");
        var assignment = assignments.Body.GetProperty("data").EnumerateArray().First(x => x.GetProperty("role").GetString() == code).GetProperty("id").GetGuid();
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/admin-role-assignments/{assignment}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/custom-admin-roles/{code}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-assignments", new { userId = person.Id, role = code, scope = "TENANT" }))
            .Should().Be("admin_role_unknown");

        // Another tenant cannot use this tenant's role.
        (await stack.ApiAsync(await stack.CookieOfAsync("admin@acme.test"), HttpMethod.Put, $"/admin/v1/custom-admin-roles/{auditorsCode}",
            new { name = "Hijack", permissions = new[] { "audit.read" } })).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Log_streams_push_the_organisations_logs_to_its_collector_in_order_and_retry_failures()
    {
        // docs/13 row 13g, docs/00 D101 (contract 1.40).
        var slug = "lgs-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        Guid tenantId;
        BlueID.Domain.User owner;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/log-streams", new { name = "Bad", targetUrl = "ftp://siem.example/x", format = "JSON_LINES", auditLogs = true }))
            .Should().Be("log_stream_url_invalid");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/log-streams", new { name = "Bad", targetUrl = "https://siem.example/x", format = "JSON_LINES" }))
            .Should().Be("log_stream_categories_invalid");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/log-streams",
            new { name = "Bad", targetUrl = "https://siem.example/x", format = "JSON_LINES", auditLogs = true, headerName = "Host", headerValue = "x" })).Should().Be("log_stream_header_invalid");
        var created = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/log-streams", new
        {
            name = "Splunk", targetUrl = "https://siem.example/services/collector", format = "SPLUNK_HEC", auditLogs = true, signInLogs = true,
            headerName = "Authorization", headerValue = "Splunk 11111111-2222-3333-4444-555555555555",
        });
        created.Status.Should().Be(HttpStatusCode.OK, created.Body.ToString());
        var stream = created.Body.GetProperty("data");
        var streamId = stream.GetProperty("id").GetGuid();
        stream.GetProperty("headerValueSet").GetBoolean().Should().BeTrue();
        created.Body.ToString().Should().NotContain("11111111-2222");

        // New rows after the stream exists: an audited change and a settled sign-in row.
        (await stack.ApiAsync(cookie, HttpMethod.Patch, "/admin/v1/tenant", new { name = "Renamed " + slug })).Status.Should().Be(HttpStatusCode.OK);
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            db.SignInLogs.Add(new BlueID.Domain.SignInLog { TenantId = tenantId, UserId = owner.Id, Result = BlueID.Domain.SignInResult.Failure, FailureCode = "bad_password",
                Ip = "203.0.113.7", OccurredAt = DateTimeOffset.UtcNow.AddMinutes(-2) });
            return await db.SaveChangesAsync();
        });

        var received = new List<(string? Auth, string Body)>();
        var status = HttpStatusCode.InternalServerError;
        stack.LogStreamTarget = new RecordingCollector(async req =>
        {
            received.Add((req.Headers.TryGetValues("Authorization", out var v) ? v.Single() : null, await req.Content!.ReadAsStringAsync()));
            return new HttpResponseMessage(status);
        });
        var pusher = stack.Web.Services.GetRequiredService<BlueID.Application.Monitoring.LogStreamPusher>();
        try
        {
            // The collector fails: nothing moves, the error and a later attempt are recorded.
            (await pusher.RunAsync(streamId, default)).Should().Be(0);
            var failed = (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/log-streams")).Body.GetProperty("data")[0];
            failed.GetProperty("lastError").GetString().Should().Be("HTTP 500");
            failed.GetProperty("nextAttemptAt").ValueKind.Should().NotBe(System.Text.Json.JsonValueKind.Null);

            status = HttpStatusCode.OK;
            received.Clear();
            (await pusher.RunAsync(streamId, default)).Should().BeGreaterThanOrEqualTo(2);
            received.Should().ContainSingle();
            received[0].Auth.Should().Be("Splunk 11111111-2222-3333-4444-555555555555");
            var events = received[0].Body.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => System.Text.Json.JsonDocument.Parse(l).RootElement).ToList();
            events.Should().OnlyContain(e => e.GetProperty("event").GetProperty("tenantId").GetString() == tenantId.ToString());
            events.Should().Contain(e => e.GetProperty("sourcetype").GetString() == "blueid:auditlogs" &&
                                         e.GetProperty("event").GetProperty("action").GetString() == "tenant.settings_changed");
            events.Should().Contain(e => e.GetProperty("sourcetype").GetString() == "blueid:signinlogs" &&
                                         e.GetProperty("event").GetProperty("ip").GetString() == "203.0.113.7");
            events.Select(e => e.GetProperty("time").GetDouble()).Should().BeInAscendingOrder();

            // Caught up: nothing is sent twice.
            received.Clear();
            (await pusher.RunAsync(streamId, default)).Should().Be(0);
            received.Should().BeEmpty();
        }
        finally
        {
            stack.LogStreamTarget = null;
        }

        // The stored credential never follows the stream to another address.
        Code(await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/log-streams/{streamId}", new
        {
            name = "Splunk", targetUrl = "https://elsewhere.example/collector", format = "SPLUNK_HEC", auditLogs = true, signInLogs = true, headerName = "Authorization",
        })).Should().Be("log_stream_header_required_for_new_url");
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/log-streams/{streamId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/log-streams")).Body.GetProperty("data").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Eligible_admin_roles_are_activated_just_in_time_with_mfa_and_a_reason_and_end_by_themselves()
    {
        // docs/13 row 18d, docs/00 D102 (contract 1.40).
        var slug = "pim-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        BlueID.Domain.User person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, BlueID.Application.Directory.Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("standby@" + slug + ".test", "Standby", Password: StackFixture.UserPassword),
                BlueID.Application.Directory.Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        var settings = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/role-activation-settings");
        settings.Body.GetProperty("data").GetProperty("maxHours").GetInt32().Should().Be(8);
        settings.Body.GetProperty("data").GetProperty("requireMfa").GetBoolean().Should().BeTrue();
        Code(await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/role-activation-settings", new { maxHours = 48, requireMfa = true, requireJustification = true }))
            .Should().Be("role_activation_settings_invalid");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/role-activation-settings", new { maxHours = 4, requireMfa = true, requireJustification = true }))
            .Status.Should().Be(HttpStatusCode.OK);

        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-eligibilities", new { userId = person.Id, role = "PLATFORM_ADMIN", scope = "TENANT" }))
            .Should().Be("admin_role_unknown");
        var added = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-eligibilities", new { userId = person.Id, role = "USER_ADMIN", scope = "TENANT" });
        added.Status.Should().Be(HttpStatusCode.OK, added.Body.ToString());
        var eligibilityId = added.Body.GetProperty("data").GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/admin-role-eligibilities", new { userId = person.Id, role = "USER_ADMIN", scope = "TENANT" }))
            .Should().Be("role_eligibility_exists");

        // Eligible is not holding: no permission, no role claim, until activated.
        var personCookie = await stack.CookieOfAsync(person.UserPrincipalName);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        var mine = await stack.ApiAsync(personCookie, HttpMethod.Get, "/me/v1/roles");
        mine.Body.GetProperty("data").GetProperty("eligible")[0].GetProperty("role").GetString().Should().Be("USER_ADMIN");
        mine.Body.GetProperty("data").GetProperty("eligible")[0].GetProperty("activationId").ValueKind.Should().Be(System.Text.Json.JsonValueKind.Null);

        var activate = $"/me/v1/roles/{eligibilityId}/activate";
        Code(await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 2, justification = "Ticket 4711: unlock accounts" }))
            .Should().Be("role_activation_mfa_required");
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var s = await db.Sessions.IgnoreQueryFilters().Where(x => x.UserId == person.Id && x.RevokedAt == null).OrderByDescending(x => x.CreatedAt).FirstAsync();
            s.Amr = "[\"pwd\",\"otp\",\"mfa\"]";
            await db.SaveChangesAsync();
            return true;
        });
        Code(await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 5, justification = "Ticket 4711" })).Should().Be("role_activation_hours_invalid");
        Code(await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 2, justification = "  " })).Should().Be("role_activation_justification_required");
        var on = await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 2, justification = "Ticket 4711: unlock accounts" });
        on.Status.Should().Be(HttpStatusCode.OK, on.Body.ToString());
        var activationId = on.Body.GetProperty("data").GetProperty("activationId").GetGuid();
        on.Body.GetProperty("data").GetProperty("activeUntil").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddHours(2), TimeSpan.FromMinutes(2));
        Code(await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 1, justification = "again" })).Should().Be("role_already_active");
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.OK);
        var assignments = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/admin-role-assignments");
        assignments.Body.GetProperty("data").EnumerateArray().Should().Contain(a => a.GetProperty("id").GetGuid() == activationId &&
                                                                                    a.GetProperty("expiresAt").ValueKind == System.Text.Json.JsonValueKind.String);
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.DirectoryClaims>().AdminRolesAsync(person, default)).Should().Contain("USER_ADMIN");
        }

        // The person can end an activation early.
        (await stack.ApiAsync(personCookie, HttpMethod.Post, $"/me/v1/roles/activations/{activationId}/deactivate")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);

        // Time runs out: the permission goes at once, the monitor closes the row.
        on = await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 1, justification = "Ticket 4712" });
        on.Status.Should().Be(HttpStatusCode.OK, on.Body.ToString());
        activationId = on.Body.GetProperty("data").GetProperty("activationId").GetGuid();
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var a = await db.AdminRoleAssignments.IgnoreQueryFilters().FirstAsync(x => x.Id == activationId);
            a.ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1);
            await db.SaveChangesAsync();
            return true;
        });
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.Web.Services.GetRequiredService<BlueID.Application.Directory.RoleActivationMonitor>().RunOnceAsync(default)).Should().BeGreaterThan(0);

        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            (await db.AdminRoleAssignments.IgnoreQueryFilters().FirstAsync(x => x.Id == activationId)).DeletedAt.Should().NotBeNull();
            (await db.AuditLogs.IgnoreQueryFilters().AnyAsync(x => x.Action == "admin_role.activation_ended" && x.EntityId == person.Id.ToString())).Should().BeTrue();
            return true;
        });

        // Removing the eligibility ends a live activation with it.
        (await stack.ApiAsync(personCookie, HttpMethod.Post, activate, new { hours = 1, justification = "Ticket 4713" })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/admin-role-eligibilities/{eligibilityId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(personCookie, HttpMethod.Get, "/me/v1/roles")).Body.GetProperty("data").GetProperty("eligible").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Access_reviews_let_reviewers_decide_and_carry_out_denials_and_the_default_when_they_end()
    {
        // docs/13 row 18e, docs/00 D103 (contract 1.40).
        var slug = "arv-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        var sys = BlueID.Application.Directory.Actor.System;
        Guid tenantId, groupId;
        BlueID.Domain.User keeper, leaver, silent, groupOwner, helper, secAdmin;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
            async Task<BlueID.Domain.User> Person(string n) =>
                await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(n + "@" + slug + ".test", n, Password: StackFixture.UserPassword), sys, default);
            keeper = await Person("keeper");
            leaver = await Person("leaver");
            silent = await Person("silent");
            groupOwner = await Person("steward");
            helper = await Person("helper");
            secAdmin = await Person("guard");
            await w.AssignAdminRoleAsync(tenant.Id, helper.Id, BlueID.Application.Security.AdminRoles.UserAdmin, sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, secAdmin.Id, BlueID.Application.Security.AdminRoles.SecurityAdmin, sys, default);
            var group = await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Project " + slug), sys, default);
            groupId = group.Id;
            foreach (var p in new[] { keeper, leaver, silent, groupOwner })
            {
                await w.AddMemberAsync(tenant.Id, group.Id, p.Id, null, sys, default);
            }

            await w.AddOwnerAsync(tenant.Id, group.Id, groupOwner.Id, sys, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews",
                new { name = "Roles", kind = "ADMIN_ROLES", reviewers = "OWNERS", defaultDecision = "KEEP", durationDays = 7 }))
            .Should().Be("access_review_reviewers_invalid");
        // A security administrator may start reviews but not one that would remove admin roles they cannot remove by hand.
        Code(await stack.ApiAsync(await stack.CookieOfAsync(secAdmin.UserPrincipalName), HttpMethod.Post, "/admin/v1/access-reviews",
                new { name = "Roles", kind = "ADMIN_ROLES", reviewers = "SELECTED", reviewerIds = new[] { secAdmin.Id }, defaultDecision = "KEEP", durationDays = 7 }))
            .Should().Be("access_review_permission");

        var started = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews",
            new { name = "Project members " + slug, kind = "GROUP_MEMBERS", groupId, reviewers = "OWNERS", defaultDecision = "REMOVE", durationDays = 14 });
        started.Status.Should().Be(HttpStatusCode.OK, started.Body.ToString());
        var reviewId = started.Body.GetProperty("data").GetProperty("id").GetGuid();
        started.Body.GetProperty("data").GetProperty("total").GetInt32().Should().Be(4);
        (await stack.MailToAsync(groupOwner.UserPrincipalName)).Should().Contain(m => m.Subject.Contains("Project members " + slug));

        // The owner reviews everybody but themselves.
        var ownerCookie = await stack.CookieOfAsync(groupOwner.UserPrincipalName);
        var mine = (await stack.ApiAsync(ownerCookie, HttpMethod.Get, "/me/v1/access-reviews")).Body.GetProperty("data").EnumerateArray().ToList();
        mine.Select(x => x.GetProperty("userId").GetGuid()).Should().BeEquivalentTo([keeper.Id, leaver.Id, silent.Id]);
        Guid Item(Guid user) => mine.First(x => x.GetProperty("userId").GetGuid() == user).GetProperty("itemId").GetGuid();
        var items = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/access-reviews/{reviewId}/items")).Body.GetProperty("data").EnumerateArray().ToList();
        var ownItem = items.First(x => x.GetProperty("userId").GetGuid() == groupOwner.Id).GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{ownItem}/decision", new { decision = "APPROVE" }))
            .Should().Be("access_review_item_not_found");
        Code(await stack.ApiAsync(await stack.CookieOfAsync(keeper.UserPrincipalName), HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(leaver.Id)}/decision",
            new { decision = "APPROVE" })).Should().Be("access_review_item_not_found");
        Code(await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(keeper.Id)}/decision", new { decision = "MAYBE" }))
            .Should().Be("access_review_decision_invalid");
        (await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(keeper.Id)}/decision", new { decision = "APPROVE", justification = "Still on the project" }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(leaver.Id)}/decision", new { decision = "DENY", justification = "Left in May" }))
            .Status.Should().Be(HttpStatusCode.OK);

        var done = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-reviews/{reviewId}/complete");
        done.Status.Should().Be(HttpStatusCode.OK, done.Body.ToString());
        done.Body.GetProperty("data").GetProperty("status").GetString().Should().Be("COMPLETED");
        done.Body.GetProperty("data").GetProperty("removed").GetInt32().Should().Be(3);
        Code(await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(silent.Id)}/decision", new { decision = "APPROVE" }))
            .Should().Be("access_review_not_active");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-reviews/{reviewId}/complete")).Should().Be("access_review_not_active");
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var members = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == groupId && m.DeletedAt == null).Select(m => m.MemberUserId).ToListAsync();
            members.Should().BeEquivalentTo(new Guid?[] { keeper.Id });
            return true;
        });

        // Admin roles, reviewed by a selected person and ended by the monitor: denials are carried out, the last global administrator stays.
        var roles = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews",
            new { name = "Admin roles " + slug, kind = "ADMIN_ROLES", reviewers = "SELECTED", reviewerIds = new[] { keeper.Id }, defaultDecision = "KEEP", durationDays = 7 });
        roles.Status.Should().Be(HttpStatusCode.OK, roles.Body.ToString());
        var rolesId = roles.Body.GetProperty("data").GetProperty("id").GetGuid();
        var keeperCookie = await stack.CookieOfAsync(keeper.UserPrincipalName);
        var toReview = (await stack.ApiAsync(keeperCookie, HttpMethod.Get, "/me/v1/access-reviews")).Body.GetProperty("data").EnumerateArray().ToList();
        toReview.Should().HaveCount(3);
        foreach (var x in toReview.Where(x => x.GetProperty("roleCode").GetString() is "GLOBAL_ADMIN" or "USER_ADMIN"))
        {
            (await stack.ApiAsync(keeperCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{x.GetProperty("itemId").GetGuid()}/decision", new { decision = "DENY" }))
                .Status.Should().Be(HttpStatusCode.OK);
        }

        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var r = await db.AccessReviews.IgnoreQueryFilters().FirstAsync(x => x.Id == rolesId);
            r.EndsAt = DateTimeOffset.UtcNow.AddSeconds(-1);
            await db.SaveChangesAsync();
            return true;
        });
        (await stack.Web.Services.GetRequiredService<BlueID.Application.Directory.AccessReviewMonitor>().RunOnceAsync(default)).Should().BeGreaterThan(0);
        var outcomes = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/access-reviews/{rolesId}/items")).Body.GetProperty("data").EnumerateArray()
            .ToDictionary(x => x.GetProperty("roleCode").GetString()!, x => x.GetProperty("outcome").GetString());
        outcomes["GLOBAL_ADMIN"].Should().Be("KEPT_LAST_ADMIN");
        outcomes["USER_ADMIN"].Should().Be("REMOVED");
        outcomes["SECURITY_ADMIN"].Should().Be("KEPT");
        (await stack.ApiAsync(await stack.CookieOfAsync(helper.UserPrincipalName), HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);

        // Cancelling changes nothing.
        var third = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews",
            new { name = "Again " + slug, kind = "GROUP_MEMBERS", groupId, reviewers = "SELF", defaultDecision = "REMOVE", durationDays = 1 });
        var thirdId = third.Body.GetProperty("data").GetProperty("id").GetGuid();
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-reviews/{thirdId}/cancel")).Status.Should().Be(HttpStatusCode.OK);
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            (await db.GroupMembers.IgnoreQueryFilters().CountAsync(m => m.GroupId == groupId && m.DeletedAt == null)).Should().Be(1);
            return true;
        });
    }

    [Fact]
    public async Task Access_packages_are_requested_approved_delivered_and_taken_back_only_for_what_they_added()
    {
        // docs/13 rows 18f, 3c, 10g, docs/00 D104 (contract 1.40).
        var slug = "apk-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        var sys = BlueID.Application.Directory.Actor.System;
        Guid sales, already, appId;
        BlueID.Domain.User requester, boss, secAdmin;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var owner = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
            async Task<BlueID.Domain.User> Person(string n) =>
                await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(n + "@" + slug + ".test", n, Password: StackFixture.UserPassword), sys, default);
            requester = await Person("asker");
            boss = await Person("chief");
            secAdmin = await Person("guard");
            await w.SetManagerAsync(tenant.Id, requester.Id, boss.Id, sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, secAdmin.Id, BlueID.Application.Security.AdminRoles.SecurityAdmin, sys, default);
            sales = (await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Sales tools " + slug), sys, default)).Id;
            already = (await w.CreateGroupAsync(tenant.Id, new BlueID.Application.Directory.NewGroup("Already " + slug), sys, default)).Id;
            await w.AddMemberAsync(tenant.Id, already, requester.Id, null, sys, default);
            appId = (await w.SaveSamlApplicationAsync(tenant.Id, null, "CRM " + slug, "https://crm-" + slug + ".example", "https://crm-" + slug + ".example/acs",
                BlueID.Domain.SamlNameIdFormat.Email, "[]", true, true, sys, default)).Id;
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        object Package(string name, Guid[] groups, Guid[] apps, bool approval) => new
        {
            name, description = "Tools for the sales team", groupIds = groups, appIds = apps, requestable = true, requestorGroupIds = Array.Empty<Guid>(),
            approvalRequired = approval, approvers = "MANAGER", approverIds = Array.Empty<Guid>(), requireJustification = approval, durationDays = 30,
        };
        Code(await stack.ApiAsync(await stack.CookieOfAsync(secAdmin.UserPrincipalName), HttpMethod.Post, "/admin/v1/access-packages",
            Package("Nope", [sales], [], true))).Should().Be("access_package_permission");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-packages", Package("Empty", [], [], true))).Should().Be("access_package_resources_invalid");
        var p1 = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-packages", Package("Sales starter", [sales, already], [appId], true));
        p1.Status.Should().Be(HttpStatusCode.OK, p1.Body.ToString());
        var p1Id = p1.Body.GetProperty("data").GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-packages", Package("Sales starter", [sales], [], true))).Should().Be("access_package_name_taken");

        var askCookie = await stack.CookieOfAsync(requester.UserPrincipalName);
        var catalog = (await stack.ApiAsync(askCookie, HttpMethod.Get, "/me/v1/access-packages")).Body.GetProperty("data").EnumerateArray().ToList();
        catalog.Should().ContainSingle(p => p.GetProperty("id").GetGuid() == p1Id);
        catalog[0].GetProperty("applications")[0].GetString().Should().Be("CRM " + slug);
        Code(await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-packages/{p1Id}/request", new { justification = "" }))
            .Should().Be("access_package_justification_required");
        var asked = await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-packages/{p1Id}/request", new { justification = "Joining the sales team" });
        asked.Status.Should().Be(HttpStatusCode.OK, asked.Body.ToString());
        asked.Body.GetProperty("data").GetProperty("status").GetString().Should().Be("PENDING");
        Code(await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-packages/{p1Id}/request", new { justification = "again" }))
            .Should().Be("access_package_already_requested");
        (await stack.MailToAsync(boss.UserPrincipalName)).Should().Contain(m => m.Subject.Contains("Sales starter") && m.Body.Contains("Joining the sales team"));

        // Only the manager decides; the requester never approves their own request.
        var assignmentId = asked.Body.GetProperty("data").GetProperty("assignmentId").GetGuid();
        (await stack.ApiAsync(askCookie, HttpMethod.Get, "/me/v1/access-package-approvals")).Body.GetProperty("data").GetArrayLength().Should().Be(0);
        Code(await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-package-approvals/{assignmentId}", new { approve = true }))
            .Should().Be("access_package_request_not_found");
        var bossCookie = await stack.CookieOfAsync(boss.UserPrincipalName);
        (await stack.ApiAsync(bossCookie, HttpMethod.Get, "/me/v1/access-package-approvals")).Body.GetProperty("data").GetArrayLength().Should().Be(1);
        (await stack.ApiAsync(bossCookie, HttpMethod.Post, $"/me/v1/access-package-approvals/{assignmentId}", new { approve = true, note = "Welcome" }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await stack.MailToAsync(requester.UserPrincipalName)).Should().Contain(m => m.Subject.Contains("Access granted"));

        async Task<(bool Sales, bool Already, bool App)> HoldsAsync() => await new DirectoryWorld(stack).DbAsync(async db =>
        (
            await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == sales && m.MemberUserId == requester.Id && m.DeletedAt == null),
            await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == already && m.MemberUserId == requester.Id && m.DeletedAt == null),
            await db.AppAssignments.IgnoreQueryFilters().AnyAsync(a => a.AppId == appId && a.UserId == requester.Id && a.DeletedAt == null)
        ));
        (await HoldsAsync()).Should().Be((true, true, true));

        // A second package without approval delivers at once; what both give stays until the last one ends.
        var p2 = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-packages", Package("Sales lite", [sales], [], false));
        var p2Id = p2.Body.GetProperty("data").GetProperty("id").GetGuid();
        var second = await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-packages/{p2Id}/request", new { justification = (string?)null });
        second.Body.GetProperty("data").GetProperty("status").GetString().Should().Be("DELIVERED", second.Body.ToString());
        Code(await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/access-packages/{p1Id}")).Should().Be("access_package_in_use");

        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var a = await db.AccessPackageAssignments.IgnoreQueryFilters().FirstAsync(x => x.Id == assignmentId);
            a.ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1);
            await db.SaveChangesAsync();
            return true;
        });
        (await stack.Web.Services.GetRequiredService<BlueID.Application.Directory.AccessReviewMonitor>().RunOnceAsync(default)).Should().BeGreaterThan(0);
        (await HoldsAsync()).Should().Be((true, true, false));

        var secondId = second.Body.GetProperty("data").GetProperty("assignmentId").GetGuid();
        (await stack.ApiAsync(askCookie, HttpMethod.Post, $"/me/v1/access-packages/assignments/{secondId}/end")).Status.Should().Be(HttpStatusCode.OK);
        (await HoldsAsync()).Should().Be((false, true, false));

        var history = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/access-packages/{p1Id}/assignments")).Body.GetProperty("data");
        history[0].GetProperty("status").GetString().Should().Be("EXPIRED");
        history[0].GetProperty("decidedBy").GetString().Should().Be(boss.UserPrincipalName);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/access-packages/{p1Id}")).Status.Should().Be(HttpStatusCode.OK);

        // Administrators can also hand a package out directly.
        var direct = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-packages/{p2Id}/assignments", new { userId = boss.Id });
        direct.Body.GetProperty("data").GetProperty("status").GetString().Should().Be("DELIVERED", direct.Body.ToString());
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-packages/assignments/{direct.Body.GetProperty("data").GetProperty("id").GetGuid()}/end"))
            .Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Application_owners_keep_their_app_running_without_an_admin_role_and_nothing_more()
    {
        // docs/13 row 9h, docs/00 D105 (contract 1.41).
        var slug = "own-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "chief@" + slug + ".test";
        var sys = BlueID.Application.Directory.Actor.System;
        BlueID.Domain.User keeper, other, gone;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var a = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Chief", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, a.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
            async Task<BlueID.Domain.User> Person(string n) =>
                await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(n + "@" + slug + ".test", n, Password: StackFixture.UserPassword), sys, default);
            keeper = await Person("keeper");
            other = await Person("bystander");
            gone = await Person("leaver");
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        var (created, reg) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Payroll " + slug, kind = "confidential", redirectUris = new[] { "https://payroll-" + slug + ".example/cb" }, scopes = new[] { "openid" },
        });
        created.Should().Be(HttpStatusCode.Created, reg.ToString());
        var appId = reg.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();

        // Only enabled members become owners; another tenant's application is not found.
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var u = await db.Users.IgnoreQueryFilters().FirstAsync(x => x.Id == gone.Id);
            u.Status = BlueID.Domain.UserStatus.Disabled;
            await db.SaveChangesAsync();
            return true;
        });
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/owners", new { userId = gone.Id })).Should().Be("app_owner_not_member");
        var (_, acmeReg) = await stack.ApiAsync(await stack.CookieOfAsync("admin@acme.test"), HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Acme tool " + slug, kind = "public", redirectUris = new[] { "https://acme-" + slug + ".example/cb" }, scopes = new[] { "openid" },
        });
        var acmeApp = new { Id = acmeReg.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid() };
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{acmeApp.Id}/owners", new { userId = keeper.Id }))
            .Should().Be("application_not_found");

        var added = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/owners", new { userId = keeper.Id });
        added.Status.Should().Be(HttpStatusCode.OK, added.Body.ToString());
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/owners", new { userId = keeper.Id })).Status.Should().Be(HttpStatusCode.OK);
        var owners = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/applications/{appId}/owners")).Body.GetProperty("data");
        owners.GetArrayLength().Should().Be(1);
        owners[0].GetProperty("userPrincipalName").GetString().Should().Be(keeper.UserPrincipalName);

        // The owner sees and keeps the application running.
        var mine = await stack.CookieOfAsync(keeper.UserPrincipalName);
        var list = (await stack.ApiAsync(mine, HttpMethod.Get, "/me/v1/owned-applications")).Body.GetProperty("data");
        list.GetArrayLength().Should().Be(1);
        list[0].GetProperty("id").GetGuid().Should().Be(appId);
        var rotated = await stack.ApiAsync(mine, HttpMethod.Post, $"/me/v1/owned-applications/{appId}/secret", new { secretDays = 90, keepPreviousDays = 7 });
        rotated.Status.Should().Be(HttpStatusCode.OK, rotated.Body.ToString());
        rotated.Body.GetProperty("data").GetProperty("clientSecret").GetString().Should().NotBeNullOrEmpty();
        (await stack.ApiAsync(mine, HttpMethod.Delete, $"/me/v1/owned-applications/{appId}/secret/previous")).Status.Should().Be(HttpStatusCode.OK);
        var moved = await stack.ApiAsync(mine, HttpMethod.Put, $"/me/v1/owned-applications/{appId}/redirect-uris",
            new { redirectUris = new[] { "https://payroll-" + slug + ".example/signin" }, postLogoutRedirectUris = Array.Empty<string>() });
        moved.Status.Should().Be(HttpStatusCode.OK, moved.Body.ToString());
        moved.Body.GetProperty("data").GetProperty("redirectUris")[0].GetString().Should().EndWith("/signin");
        (await stack.ApiAsync(mine, HttpMethod.Put, $"/me/v1/owned-applications/{appId}/home-page", new { homePageUrl = "https://payroll-" + slug + ".example/" }))
            .Status.Should().Be(HttpStatusCode.OK);
        var audited = await new DirectoryWorld(stack).DbAsync(async db => await db.AuditLogs.IgnoreQueryFilters()
            .Where(x => x.EntityId == appId.ToString("D") && x.ActorId == keeper.Id).Select(x => x.Action).ToListAsync());
        audited.Should().Contain(["app.secret_rotated", "app.previous_secret_ended", "app.home_page_changed"]);

        // Nothing more: no admin API, no deleting, and nobody else acts as owner.
        (await stack.ApiAsync(mine, HttpMethod.Delete, $"/admin/v1/applications/{appId}")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(mine, HttpMethod.Post, $"/admin/v1/applications/{appId}/owners", new { userId = other.Id })).Status.Should().Be(HttpStatusCode.Forbidden);
        var stranger = await stack.CookieOfAsync(other.UserPrincipalName);
        (await stack.ApiAsync(stranger, HttpMethod.Get, "/me/v1/owned-applications")).Body.GetProperty("data").GetArrayLength().Should().Be(0);
        Code(await stack.ApiAsync(stranger, HttpMethod.Post, $"/me/v1/owned-applications/{appId}/secret", new { secretDays = 30 })).Should().Be("application_not_found");

        // Removing the owner ends it at once.
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}/owners/{keeper.Id}")).Status.Should().Be(HttpStatusCode.OK);
        Code(await stack.ApiAsync(mine, HttpMethod.Post, $"/me/v1/owned-applications/{appId}/secret", new { secretDays = 30 })).Should().Be("application_not_found");
        Code(await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}/owners/{keeper.Id}")).Should().Be("app_owner_not_found");

        // Deleting the application takes its owners with it.
        await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/owners", new { userId = other.Id });
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}")).Status.Should().Be(HttpStatusCode.OK);
        (await new DirectoryWorld(stack).DbAsync(async db => await db.AppOwners.IgnoreQueryFilters().CountAsync(o => o.ApplicationId == appId))).Should().Be(0);
    }

    [Fact]
    public async Task Guest_reviews_turn_off_the_guests_nobody_keeps_and_leave_members_alone()
    {
        // docs/13 row 15e, docs/00 D106 (contract 1.41).
        var slug = "grv-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "head@" + slug + ".test";
        var sys = BlueID.Application.Directory.Actor.System;
        BlueID.Domain.User sponsor, wanted, unwanted, forgotten, member, helper;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var a = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Head", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, a.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
            async Task<BlueID.Domain.User> Person(string n) =>
                await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(n + "@" + slug + ".test", n, Password: StackFixture.UserPassword), sys, default);
            sponsor = await Person("sponsor");
            member = await Person("member");
            helper = await Person("helper");
            await w.AssignAdminRoleAsync(tenant.Id, helper.Id, BlueID.Application.Security.AdminRoles.SecurityAdmin, sys, default);
            wanted = await Person("partner-a");
            unwanted = await Person("partner-b");
            forgotten = await Person("partner-c");
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var guestIds = new[] { wanted.Id, unwanted.Id, forgotten.Id };
            await db.Users.IgnoreQueryFilters().Where(u => guestIds.Contains(u.Id)).ExecuteUpdateAsync(u => u
                .SetProperty(x => x.AccountType, BlueID.Domain.AccountType.Guest).SetProperty(x => x.InvitationState, BlueID.Application.Guests.GuestStates.Accepted));
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        object Review(string reviewers, Guid[] ids) => new { name = "Partners " + slug, kind = "GUESTS", reviewers, reviewerIds = ids, defaultDecision = "REMOVE", durationDays = 30 };
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews", Review("OWNERS", []))).Should().Be("access_review_reviewers_invalid");
        // Turning guests off is a user administrator's job: a security administrator cannot start this review.
        Code(await stack.ApiAsync(await stack.CookieOfAsync(helper.UserPrincipalName), HttpMethod.Post, "/admin/v1/access-reviews", Review("SELECTED", [helper.Id])))
            .Should().Be("access_review_permission");
        var started = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access-reviews", Review("SELECTED", [sponsor.Id]));
        started.Status.Should().Be(HttpStatusCode.OK, started.Body.ToString());
        var reviewId = started.Body.GetProperty("data").GetProperty("id").GetGuid();
        started.Body.GetProperty("data").GetProperty("total").GetInt32().Should().Be(3, "only the guests are reviewed");

        var sponsorCookie = await stack.CookieOfAsync(sponsor.UserPrincipalName);
        var mine = (await stack.ApiAsync(sponsorCookie, HttpMethod.Get, "/me/v1/access-reviews")).Body.GetProperty("data").EnumerateArray().ToList();
        mine.Select(x => x.GetProperty("userId").GetGuid()).Should().BeEquivalentTo([wanted.Id, unwanted.Id, forgotten.Id]);
        mine[0].GetProperty("kind").GetString().Should().Be("GUESTS");
        Guid Item(Guid user) => mine.First(x => x.GetProperty("userId").GetGuid() == user).GetProperty("itemId").GetGuid();
        (await stack.ApiAsync(sponsorCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(wanted.Id)}/decision", new { decision = "APPROVE", justification = "Ongoing project" }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(sponsorCookie, HttpMethod.Post, $"/me/v1/access-reviews/items/{Item(unwanted.Id)}/decision", new { decision = "DENY" }))
            .Status.Should().Be(HttpStatusCode.OK);

        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/access-reviews/{reviewId}/complete")).Status.Should().Be(HttpStatusCode.OK);
        var outcomes = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/access-reviews/{reviewId}/items")).Body.GetProperty("data").EnumerateArray()
            .ToDictionary(x => x.GetProperty("userId").GetGuid(), x => x.GetProperty("outcome").GetString());
        outcomes[wanted.Id].Should().Be("KEPT");
        outcomes[unwanted.Id].Should().Be("DISABLED");
        outcomes[forgotten.Id].Should().Be("DISABLED", "the default decision applies to guests nobody decided about");
        var states = await new DirectoryWorld(stack).DbAsync(async db => await db.Users.IgnoreQueryFilters()
            .Where(u => new[] { wanted.Id, unwanted.Id, forgotten.Id, member.Id }.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => (u.Status, u.DeletedAt)));
        states[wanted.Id].Should().Be((BlueID.Domain.UserStatus.Active, (DateTimeOffset?)null));
        states[unwanted.Id].Should().Be((BlueID.Domain.UserStatus.Disabled, (DateTimeOffset?)null), "turned off, not deleted");
        states[forgotten.Id].Status.Should().Be(BlueID.Domain.UserStatus.Disabled);
        states[member.Id].Status.Should().Be(BlueID.Domain.UserStatus.Active);
    }

    [Fact]
    public async Task Extension_attributes_are_typed_values_on_people_that_go_away_with_their_definition()
    {
        // docs/13 row 7l, docs/00 D107 (contract 1.41).
        var slug = "ext-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "lead@" + slug + ".test";
        var sys = BlueID.Application.Directory.Actor.System;
        BlueID.Domain.User person, other;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var a = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser(admin, "Tenant Lead", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, a.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
            person = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("worker@" + slug + ".test", "Worker"), sys, default);
            other = await w.CreateUserAsync(tenant.Id, new BlueID.Application.Directory.NewUser("second@" + slug + ".test", "Second"), sys, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;
        async Task Define(string name, string type) =>
            (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/extension-attributes", new { name, displayName = name + " label", type })).Status.Should().Be(HttpStatusCode.OK);
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/extension-attributes", new { name = "Cost-Center", displayName = "x", type = "STRING" }))
            .Should().Be("extension_name_invalid");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/extension-attributes", new { name = "costCenter", displayName = "x", type = "MONEY" }))
            .Should().Be("extension_type_invalid");
        await Define("costCenter", "STRING");
        await Define("badgeNumber", "INTEGER");
        await Define("contractor", "BOOLEAN");
        await Define("startDate", "DATE");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/extension-attributes", new { name = "costCenter", displayName = "again", type = "STRING" }))
            .Should().Be("extension_name_taken");

        var patched = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{person.Id}",
            new { extensions = new Dictionary<string, object?> { ["costCenter"] = "  CC-42 ", ["badgeNumber"] = 1207, ["contractor"] = true, ["startDate"] = "2026-03-01" } });
        patched.Status.Should().Be(HttpStatusCode.OK, patched.Body.ToString());
        var ext = patched.Body.GetProperty("data").GetProperty("extensions");
        ext.GetProperty("costCenter").GetString().Should().Be("CC-42");
        ext.GetProperty("badgeNumber").GetInt64().Should().Be(1207);
        ext.GetProperty("contractor").GetBoolean().Should().BeTrue();
        ext.GetProperty("startDate").GetString().Should().Be("2026-03-01");

        // Wrong types and unknown names are refused, field by field; nothing is half written.
        var bad = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{person.Id}",
            new { extensions = new Dictionary<string, object?> { ["badgeNumber"] = "twelve", ["startDate"] = "01/03/2026", ["shoeSize"] = 42 } });
        bad.Status.Should().Be(HttpStatusCode.BadRequest);
        bad.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()).Should()
            .BeEquivalentTo(["extension_value_invalid", "extension_value_invalid", "extension_not_found"]);

        // null removes one value and leaves the others; products hear about it as a normal profile change.
        var removed = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{person.Id}", new { extensions = new Dictionary<string, object?> { ["contractor"] = null } });
        removed.Body.GetProperty("data").GetProperty("extensions").EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo(["badgeNumber", "costCenter", "startDate"]);
        await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{other.Id}", new { extensions = new Dictionary<string, object?> { ["costCenter"] = "CC-7" } });
        var list = (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/extension-attributes")).Body.GetProperty("data").EnumerateArray()
            .ToDictionary(x => x.GetProperty("name").GetString()!, x => x.GetProperty("inUse").GetInt32());
        list.Should().BeEquivalentTo(new Dictionary<string, int> { ["badgeNumber"] = 1, ["contractor"] = 0, ["costCenter"] = 2, ["startDate"] = 1 });

        // Deleting the definition erases the value from everybody and tells products per person.
        (await stack.ApiAsync(cookie, HttpMethod.Delete, "/admin/v1/extension-attributes/costCenter")).Status.Should().Be(HttpStatusCode.OK);
        var after = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{other.Id}")).Body.GetProperty("data");
        after.TryGetProperty("extensions", out var none).Should().BeTrue();
        none.ValueKind.Should().Be(System.Text.Json.JsonValueKind.Null);
        (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{person.Id}")).Body.GetProperty("data").GetProperty("extensions")
            .EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo(["badgeNumber", "startDate"]);
        var events = await new DirectoryWorld(stack).DbAsync(async db => await db.Outbox.IgnoreQueryFilters().AsNoTracking()
            .Where(e => e.SubjectId == other.Id && e.EventType == "user.updated").Select(e => e.Payload).ToListAsync());
        events.Should().HaveCount(2).And.OnlyContain(p => p.Contains("extensions"));
        Code(await stack.ApiAsync(cookie, HttpMethod.Delete, "/admin/v1/extension-attributes/costCenter")).Should().Be("extension_not_found");
    }

    [Fact]
    public async Task Optional_claims_put_chosen_profile_fields_in_the_id_token_of_the_organisations_own_app_only()
    {
        // docs/13 row 9i, docs/00 D108 (contract 1.41).
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var admin = await stack.CookieOfAsync("admin@acme.test");
        var upn = "claims." + Guid.NewGuid().ToString("N")[..8] + "@acme.test";
        var attribute = "badge" + Guid.NewGuid().ToString("N")[..6];
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var acme = await db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == "acme").Select(t => t.Id).SingleAsync();
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(acme,
                new NewUser(upn, "Claims Person", Password: StackFixture.UserPassword, Department: "Finance", JobTitle: "Controller"), Actor.System, default);
        }

        var person = (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users?search={Uri.EscapeDataString(upn)}")).Body.GetProperty("data").GetProperty("items")[0]
            .GetProperty("id").GetString();
        var third = (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/applications")).Body.GetProperty("data").EnumerateArray()
            .Single(a => a.GetProperty("clientId").GetString() == "t-third").GetProperty("id").GetString();
        string? consentId = null;
        try
        {
            (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/extension-attributes", new { name = attribute, displayName = "Badge", type = "INTEGER" })).Status
                .Should().Be(HttpStatusCode.OK);
            (await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/users/{person}", new { extensions = new Dictionary<string, object> { [attribute] = 77 } })).Status
                .Should().Be(HttpStatusCode.OK);

            var bad = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{third}/optional-claims", new { claims = new[] { "department", "shoe_size", "ext.nothing" } });
            bad.Status.Should().Be(HttpStatusCode.BadRequest);
            bad.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()).Should().Equal("optional_claim_unknown", "optional_claim_unknown");
            var set = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{third}/optional-claims",
                new { claims = new[] { "job_title", "department", "ext." + attribute, "department" } });
            set.Status.Should().Be(HttpStatusCode.OK, set.Body.ToString());
            set.Body.GetProperty("data").GetProperty("optionalClaims").EnumerateArray().Select(e => e.GetString()).Should()
                .Equal("department", "ext." + attribute, "job_title");

            var (granted, grant) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents", new { applicationId = third, scopes = new[] { "openid", "profile", "t.read" } });
            granted.Should().Be(HttpStatusCode.OK, grant.ToString());
            consentId = grant.GetProperty("data").GetProperty("id").GetString();

            var cookie = await stack.CookieOfAsync(upn);
            var tokens = await oauth.SignInAndGetTokensAsync(cookie, "openid profile t.read", OAuthHelper.Api, "t-third");
            tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
            var id = OAuthHelper.Read(tokens.IdToken!);
            id.GetClaim("department").Value.Should().Be("Finance");
            id.GetClaim("job_title").Value.Should().Be("Controller");
            id.TryGetClaim("employee_id", out _).Should().BeFalse("the person has none");
            System.Text.Json.JsonDocument.Parse(id.GetClaim("bid_ext").Value).RootElement.GetProperty(attribute).GetInt32().Should().Be(77);
            // The access token's audience is the API, not the application: nothing extra there.
            var access = OAuthHelper.Read(tokens.AccessToken!);
            access.TryGetClaim("department", out _).Should().BeFalse();
            access.TryGetClaim("bid_ext", out _).Should().BeFalse();

            // Without the profile scope the application gets none of them.
            var narrow = await oauth.SignInAndGetTokensAsync(cookie, "openid t.read", OAuthHelper.Api, "t-third");
            OAuthHelper.Read(narrow.IdToken!).TryGetClaim("department", out _).Should().BeFalse();

            // Deleting the attribute drops it from the next tokens; the application's list is checked against what exists.
            (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/extension-attributes/{attribute}")).Status.Should().Be(HttpStatusCode.OK);
            var after = await oauth.SignInAndGetTokensAsync(cookie, "openid profile t.read", OAuthHelper.Api, "t-third");
            var afterId = OAuthHelper.Read(after.IdToken!);
            afterId.TryGetClaim("bid_ext", out _).Should().BeFalse();
            afterId.GetClaim("department").Value.Should().Be("Finance");
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/applications/{third}/optional-claims", new { claims = Array.Empty<string>() });
            await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/extension-attributes/{attribute}");
            if (consentId is not null)
            {
                await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/consents/{consentId}");
            }
        }
    }

    [Fact]
    public async Task App_collections_group_the_launcher_and_show_people_only_what_they_can_open()
    {
        // docs/13 row 3b, docs/00 D109 (contract 1.41).
        var slug = "col-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "lead@" + slug + ".test";
        var sys = Actor.System;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var a = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Lead", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, a.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        async Task<Guid> AppAsync(string name, string? home)
        {
            var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
                new { name, kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
            var id = body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
            if (home is not null)
            {
                (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{id}/home-page", new { homePageUrl = home })).Status.Should().Be(HttpStatusCode.OK);
            }

            return id;
        }

        var payroll = await AppAsync("Payroll", "https://payroll.example/");
        var expenses = await AppAsync("Expenses", "https://expenses.example/");
        var hidden = await AppAsync("Back office", null);
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections", new { name = " ", position = 0, applicationIds = new[] { payroll } }))
            .Should().Be("app_collection_name_invalid");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections", new { name = "Finance", position = 0, applicationIds = new[] { payroll, Guid.NewGuid() } }))
            .Should().Be("app_collection_app_unknown");
        var platformApp = await new DirectoryWorld(stack).DbAsync(async db => await db.ClientApplications.IgnoreQueryFilters().Where(x => x.FirstParty).Select(x => x.Id).FirstAsync());
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections", new { name = "Finance", position = 0, applicationIds = new[] { platformApp } }))
            .Should().Be("app_collection_app_unknown", "only the organisation's own applications");

        var finance = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections",
            new { name = "Finance", description = "Money matters", position = 1, applicationIds = new[] { expenses, payroll, hidden, expenses } });
        finance.Status.Should().Be(HttpStatusCode.OK, finance.Body.ToString());
        var financeId = finance.Body.GetProperty("data").GetProperty("id").GetGuid();
        finance.Body.GetProperty("data").GetProperty("applicationIds").EnumerateArray().Select(x => x.GetGuid()).Should().Equal(expenses, payroll, hidden);
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections", new { name = "Finance", position = 2, applicationIds = Array.Empty<Guid>() }))
            .Should().Be("app_collection_name_taken");
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-collections", new { name = "Office", position = 0, applicationIds = new[] { hidden } })).Status
            .Should().Be(HttpStatusCode.OK);

        // The person sees a collection with only what the launcher would open; a collection with nothing to open is not shown.
        var mine = (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/launch/collections")).Body.GetProperty("data");
        mine.GetArrayLength().Should().Be(1);
        mine[0].GetProperty("name").GetString().Should().Be("Finance");
        mine[0].GetProperty("applicationIds").EnumerateArray().Select(x => x.GetGuid()).Should().Equal(expenses, payroll);

        // Order follows position; removing an application drops it from every collection.
        var renamed = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/app-collections/{financeId}",
            new { name = "Finance & HR", position = -1, applicationIds = new[] { payroll, expenses } });
        renamed.Status.Should().Be(HttpStatusCode.OK, renamed.Body.ToString());
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{payroll}")).Status.Should().Be(HttpStatusCode.OK);
        var all = (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/app-collections")).Body.GetProperty("data");
        all.EnumerateArray().Select(x => x.GetProperty("name").GetString()).Should().Equal("Finance & HR", "Office");
        all[0].GetProperty("applicationIds").EnumerateArray().Select(x => x.GetGuid()).Should().Equal(expenses);

        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/app-collections/{financeId}")).Status.Should().Be(HttpStatusCode.OK);
        Code(await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/app-collections/{financeId}")).Should().Be("app_collection_not_found");
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/launch/collections")).Body.GetProperty("data").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Custom_security_attributes_are_for_the_attribute_roles_only_not_even_the_global_administrator()
    {
        // docs/13 row 7k, docs/00 D110 (contract 1.41).
        var slug = "csa-" + Guid.NewGuid().ToString("N")[..8];
        string Upn(string who) => who + "@" + slug + ".test";
        var sys = Actor.System;
        BlueID.Domain.User target;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            foreach (var (who, role) in new[] { ("lead", BlueID.Application.Security.AdminRoles.GlobalAdmin), ("keeper", BlueID.Application.Security.AdminRoles.AttributeAssignmentAdmin),
                         ("viewer", BlueID.Application.Security.AdminRoles.AttributeAssignmentReader) })
            {
                var u = await w.CreateUserAsync(tenant.Id, new NewUser(Upn(who), who, Password: StackFixture.UserPassword), sys, default);
                await w.AssignAdminRoleAsync(tenant.Id, u.Id, role, sys, default);
            }

            target = await w.CreateUserAsync(tenant.Id, new NewUser(Upn("agent"), "Field Agent"), sys, default);
        }

        var lead = await stack.CookieOfAsync(Upn("lead"));
        var keeper = await stack.CookieOfAsync(Upn("keeper"));
        var viewer = await stack.CookieOfAsync(Upn("viewer"));
        string Code((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

        (await stack.ApiAsync(lead, HttpMethod.Get, "/admin/v1/security-attributes")).Status.Should().Be(HttpStatusCode.Forbidden, "the global administrator only assigns the roles");
        (await stack.ApiAsync(keeper, HttpMethod.Post, "/admin/v1/security-attributes", new { name = "clearance", displayName = "Clearance", type = "STRING" })).Status
            .Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(viewer, HttpMethod.Post, "/admin/v1/security-attributes", new { name = "level", displayName = "Level", type = "INTEGER" })).Status
            .Should().Be(HttpStatusCode.Forbidden);
        // One name space with extension attributes, so a name never means two things; but the two lists are apart.
        Code(await stack.ApiAsync(lead, HttpMethod.Post, "/admin/v1/extension-attributes", new { name = "clearance", displayName = "x", type = "STRING" }))
            .Should().Be("extension_name_taken");
        (await stack.ApiAsync(lead, HttpMethod.Get, "/admin/v1/extension-attributes")).Body.GetProperty("data").GetArrayLength().Should().Be(0);

        var events = () => new DirectoryWorld(stack).DbAsync(async db => await db.Outbox.IgnoreQueryFilters().CountAsync(e => e.SubjectId == target.Id && e.EventType == "user.updated"));
        var eventsBefore = await events();
        var set = await stack.ApiAsync(keeper, HttpMethod.Patch, $"/admin/v1/users/{target.Id}/security-attributes", new Dictionary<string, object> { ["clearance"] = "TOP-7" });
        set.Status.Should().Be(HttpStatusCode.OK, set.Body.ToString());
        set.Body.GetProperty("data").GetProperty("clearance").GetString().Should().Be("TOP-7");
        Code(await stack.ApiAsync(keeper, HttpMethod.Patch, $"/admin/v1/users/{target.Id}/security-attributes", new Dictionary<string, object> { ["level"] = 3 }))
            .Should().Be("extension_not_found");
        (await stack.ApiAsync(viewer, HttpMethod.Get, $"/admin/v1/users/{target.Id}/security-attributes")).Body.GetProperty("data").GetProperty("clearance").GetString()
            .Should().Be("TOP-7");
        (await stack.ApiAsync(viewer, HttpMethod.Patch, $"/admin/v1/users/{target.Id}/security-attributes", new Dictionary<string, object?> { ["clearance"] = null })).Status
            .Should().Be(HttpStatusCode.Forbidden);

        // Nowhere else: not in the user object, not writable as an extension, no event, the audit names the attribute but never the value.
        (await stack.ApiAsync(lead, HttpMethod.Get, $"/admin/v1/users/{target.Id}/security-attributes")).Status.Should().Be(HttpStatusCode.Forbidden);
        var user = (await stack.ApiAsync(lead, HttpMethod.Get, $"/admin/v1/users/{target.Id}")).Body;
        user.ToString().Should().NotContain("TOP-7");
        Code(await stack.ApiAsync(lead, HttpMethod.Patch, $"/admin/v1/users/{target.Id}", new { extensions = new Dictionary<string, object> { ["clearance"] = "x" } }))
            .Should().Be("extension_not_found");
        (await events()).Should().Be(eventsBefore);
        var audits = await new DirectoryWorld(stack).DbAsync(async db => await db.AuditLogs.AsNoTracking()
            .Where(a => a.EntityId == target.Id.ToString("D") && a.Action == "user.security_attributes_changed").Select(a => new { a.OldValue, a.NewValue }).ToListAsync());
        audits.Should().ContainSingle();
        (audits[0].OldValue + audits[0].NewValue).Should().Contain("clearance").And.NotContain("TOP-7");
        var (_, app) = await stack.ApiAsync(lead, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Gate", kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        Code(await stack.ApiAsync(lead, HttpMethod.Put, $"/admin/v1/applications/{app.GetProperty("data").GetProperty("app").GetProperty("id").GetString()}/optional-claims",
            new { claims = new[] { "ext.clearance" } })).Should().Be("optional_claim_unknown", "never in tokens");

        var list = (await stack.ApiAsync(viewer, HttpMethod.Get, "/admin/v1/security-attributes")).Body.GetProperty("data");
        list[0].GetProperty("inUse").GetInt32().Should().Be(1);
        (await stack.ApiAsync(keeper, HttpMethod.Delete, "/admin/v1/security-attributes/clearance")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(keeper, HttpMethod.Get, $"/admin/v1/users/{target.Id}/security-attributes")).Body.GetProperty("data").EnumerateObject().Should().BeEmpty();
    }

    [Fact]
    public async Task The_manifest_shows_the_whole_registration_and_changes_it_all_or_nothing()
    {
        // docs/13 row 9g, docs/00 D111 (contract 1.41).
        var slug = "man-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "lead@" + slug + ".test";
        var sys = Actor.System;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, BlueID.Domain.TenantType.Customer, "en", "UTC", sys, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, sys, default);
            var a = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Lead", Password: StackFixture.UserPassword), sys, default);
            await w.AssignAdminRoleAsync(tenant.Id, a.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, sys, default);
        }

        var cookie = await stack.CookieOfAsync(admin);
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Ledger", kind = "confidential", redirectUris = new[] { "https://ledger.example/cb" }, scopes = new[] { "openid", "profile" } });
        var id = body.GetProperty("data").GetProperty("app").GetProperty("id").GetString();
        var got = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/applications/{id}/manifest");
        got.Status.Should().Be(HttpStatusCode.OK, got.Body.ToString());
        var manifest = System.Text.Json.Nodes.JsonNode.Parse(got.Body.GetProperty("data").GetRawText())!.AsObject();
        manifest["manifestVersion"]!.GetValue<int>().Should().Be(1);
        manifest["kind"]!.GetValue<string>().Should().Be("confidential");
        manifest["api"]!["identifier"]!.GetValue<string>().Should().StartWith("api://");

        // The document as read, edited, sent back whole.
        manifest["redirectUris"] = new System.Text.Json.Nodes.JsonArray("https://ledger.example/signin", "https://ledger.example/cb");
        manifest["homePageUrl"] = "https://ledger.example/";
        manifest["optionalClaims"] = new System.Text.Json.Nodes.JsonArray("department");
        var put = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{id}/manifest", manifest);
        put.Status.Should().Be(HttpStatusCode.OK, put.Body.ToString());
        var saved = put.Body.GetProperty("data");
        saved.GetProperty("redirectUris").EnumerateArray().Select(x => x.GetString()).Should().Equal("https://ledger.example/signin", "https://ledger.example/cb");
        saved.GetProperty("homePageUrl").GetString().Should().Be("https://ledger.example/");
        saved.GetProperty("optionalClaims").EnumerateArray().Select(x => x.GetString()).Should().Equal("department");

        string[] Codes((HttpStatusCode Status, System.Text.Json.JsonElement Body) r) => [.. r.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()!)];
        var readOnly = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{id}/manifest", new { clientId = "mine-now", kind = "public", color = "blue" });
        readOnly.Status.Should().Be(HttpStatusCode.BadRequest);
        Codes(readOnly).Should().BeEquivalentTo(["manifest_read_only", "manifest_read_only", "manifest_property_unknown"]);

        // A valid change followed by an invalid one leaves everything as it was.
        var bad = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{id}/manifest",
            new { redirectUris = new[] { "https://ledger.example/other" }, homePageUrl = "javascript:alert(1)" });
        bad.Status.Should().Be(HttpStatusCode.BadRequest);
        Codes(bad).Should().Equal("home_page_url_invalid");
        var after = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/applications/{id}/manifest")).Body.GetProperty("data");
        after.GetProperty("redirectUris").EnumerateArray().Select(x => x.GetString()).Should().Equal("https://ledger.example/signin", "https://ledger.example/cb");

        // Left-out writable fields are kept.
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{id}/manifest", new { homePageUrl = (string?)null })).Status.Should().Be(HttpStatusCode.OK);
        var last = (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/applications/{id}/manifest")).Body.GetProperty("data");
        last.GetProperty("homePageUrl").ValueKind.Should().Be(System.Text.Json.JsonValueKind.Null);
        last.GetProperty("optionalClaims").GetArrayLength().Should().Be(1);
        (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/applications/{Guid.NewGuid()}/manifest")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    private sealed class RecordingCollector(Func<HttpRequestMessage, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => answer(request);
    }
}
