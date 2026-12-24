using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Auth;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.WebAuthn;
using BlueID.Tests.Shared;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

[Collection(StackCollection.Name)]
public sealed partial class Phase3Tests(StackFixture stack)
{
    private const string RpId = "id.test";
    private const string Origin = "http://id.test";

    [Fact]
    public async Task Totp_enrolment_then_sign_in_needs_the_code_and_each_code_works_once()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "totp.one");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var (_, begin) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/totp", new { name = "Phone" });
        var data = begin.GetProperty("data");
        data.GetProperty("otpAuthUri").GetString().Should().StartWith("otpauth://totp/BlueID:totp.one%40mfa.test?secret=");
        data.GetProperty("qrDataUri").GetString().Should().StartWith("data:image/svg+xml;base64,");
        var secret = Base32.Decode(data.GetProperty("secret").GetString()!);
        var id = data.GetProperty("methodId").GetString();

        // A wrong first code does not enrol; the right one does and returns ten recovery codes, once.
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/security/totp/{id}/confirm", new { code = "000000" })).Status.Should().Be(HttpStatusCode.BadRequest);
        var (st, confirm) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/security/totp/{id}/confirm",
            new { code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)) });
        st.Should().Be(HttpStatusCode.OK, confirm.ToString());
        confirm.GetProperty("data").GetProperty("recoveryCodes").GetArrayLength().Should().Be(10);
        var (_, info) = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/security");
        info.GetProperty("data").GetProperty("methods").EnumerateArray().Select(m => m.GetProperty("type").GetString()).Should().Equal("totp");
        info.GetProperty("data").GetProperty("recoveryCodesLeft").GetInt32().Should().Be(10);

        // Event in the same transaction, and a notice to the person.
        await using (var scope = stack.WebScope())
        {
            var outbox = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox
                .Where(e => e.SubjectId == user.Id && e.EventType == "user.credentials_changed").Select(e => e.Payload).ToListAsync();
            outbox.Should().ContainSingle().Which.Should().Contain("mfa_added");
        }

        (await stack.MailToAsync(user.UserPrincipalName)).Select(m => m.Subject).Should().Contain("A sign-in method was added");

        // Sign-in: the password alone gives no session.
        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        b.Status.Should().Be(HttpStatusCode.Redirect);
        b.Location.Should().StartWith("/login/mfa?t=");
        b.Session.Should().BeNull();
        await b.FollowAsync();
        b.Html.Should().Contain("Code from your authenticator app");
        var mfaUrl = "/login/mfa?handler=Totp&ui_locales=en";
        var t = b.Hidden("t");
        var code = Phase3Tenant.NextCode(secret);
        await b.PostAsync(mfaUrl, ("t", t), ("Code", code));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Location.Should().Be("/portal/");
        b.Session.Should().NotBeNull();
        await using (var scope = stack.WebScope())
        {
            var s = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
                .Where(x => x.UserId == user.Id).OrderByDescending(x => x.CreatedAt).FirstAsync();
            JsonSerializer.Deserialize<string[]>(s.Amr).Should().BeEquivalentTo(["pwd", "otp", "mfa"]);
            var log = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().SignInLogs.IgnoreQueryFilters()
                .Where(l => l.UserId == user.Id && l.Result == Domain.SignInResult.Success).OrderByDescending(l => l.Id).FirstAsync();
            log.MfaUsed.Should().BeTrue();
        }

        // The same code a second time (another browser, same password): refused.
        using var b2 = new Browser(stack);
        await b2.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        await b2.FollowAsync();
        await b2.PostAsync(mfaUrl, ("t", b2.Hidden("t")), ("Code", code));
        b2.Status.Should().Be(HttpStatusCode.OK);
        b2.Session.Should().BeNull();
        b2.Html.Should().Contain("That did not work.");
    }

    [Fact]
    public async Task Same_code_used_twice_in_parallel_has_exactly_one_winner()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "totp.race");
        var secret = await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));
        var code = Phase3Tenant.NextCode(secret);
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            return (await scope.ServiceProvider.GetRequiredService<MfaService>().VerifyTotpAsync(user, code, default)).Ok;
        })));
        results.Count(ok => ok).Should().Be(1);

        // Recovery codes: likewise one use each, also in parallel.
        await Phase3Tenant.ClearLimitsAsync(stack, user.Id);
        IReadOnlyList<string> codes;
        await using (var scope = stack.WebScope())
        {
            codes = await scope.ServiceProvider.GetRequiredService<MfaService>().RegenerateRecoveryCodesAsync(user, Application.Directory.Actor.System, default);
        }

        var uses = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            return (await scope.ServiceProvider.GetRequiredService<MfaService>().UseRecoveryCodeAsync(user, codes[0].ToUpperInvariant(), default)).Ok;
        })));
        uses.Count(ok => ok).Should().Be(1, "a recovery code works once, case and dashes do not matter");
        (await stack.MailToAsync(user.UserPrincipalName)).Select(m => m.Subject).Should().Contain("A recovery code was used");
    }

    [Fact]
    public async Task Wrong_codes_slow_the_account_down_and_recovery_codes_finish_the_sign_in()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "totp.guess");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        await Phase3Tenant.EnrolTotpAsync(stack, cookie);
        IReadOnlyList<string> codes;
        await using (var scope = stack.WebScope())
        {
            codes = await scope.ServiceProvider.GetRequiredService<MfaService>().RegenerateRecoveryCodesAsync(user, Application.Directory.Actor.System, default);
        }

        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        await b.FollowAsync();
        var t = b.Hidden("t");
        for (var i = 0; i < 8; i++)
        {
            await b.PostAsync("/login/mfa?handler=Totp&ui_locales=en", ("t", t), ("Code", "123456"));
        }

        b.Html.Should().Contain("Too many attempts.");
        // While the delay runs even a correct recovery code waits. The first delay is one second: made longer here, so that a slow machine does not
        // outlast it.
        await using (var scope = stack.WebScope())
        {
            var until = DateTimeOffset.UtcNow.AddMinutes(5);
            var id = user.Id.ToString("N");
            (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Lockouts.Where(l => l.Key.Contains(id) && l.Until != null)
                .ExecuteUpdateAsync(s => s.SetProperty(l => l.Until, until))).Should().BePositive();
        }

        await b.PostAsync("/login/mfa?handler=Recovery&ui_locales=en", ("t", t), ("Code", codes[1]));
        b.Session.Should().BeNull();

        await Phase3Tenant.ClearLimitsAsync(stack, user.Id);
        await b.PostAsync("/login/mfa?handler=Recovery&ui_locales=en", ("t", t), ("Code", codes[1]));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Session.Should().NotBeNull();
    }

    [Fact]
    public async Task Passkey_registers_and_signs_in_without_a_password_and_replays_are_refused()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "passkey.one");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        using var key = new SoftAuthenticator();

        var (_, opt) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys/options");
        var publicKey = opt.GetProperty("data").GetProperty("publicKey");
        publicKey.GetProperty("rp").GetProperty("id").GetString().Should().Be(RpId);
        publicKey.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString().Should().Be("required");
        publicKey.GetProperty("pubKeyCredParams").EnumerateArray().Select(p => p.GetProperty("alg").GetInt32()).Should().Equal(-7, -257);
        var state = opt.GetProperty("data").GetProperty("state").GetString();
        var (cd, att) = key.Register(RpId, Origin, SoftAuthenticator.ChallengeOf(publicKey));
        var credential = JsonDocument.Parse(key.RegistrationJson(cd, att)).RootElement;
        var (st, reg) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys", new { state, credential, name = "Laptop" });
        st.Should().Be(HttpStatusCode.OK, reg.ToString());
        reg.GetProperty("data").GetProperty("recoveryCodes").GetArrayLength().Should().Be(10);
        // The same state cannot register twice (single-use challenge), nor can the same credential (unique in the system).
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys", new { state, credential, name = "Again" })).Status
            .Should().Be(HttpStatusCode.UnprocessableEntity);
        var (_, opt2) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys/options");
        opt2.GetProperty("data").GetProperty("publicKey").GetProperty("excludeCredentials").GetArrayLength().Should().Be(1);
        var (cd2, att2) = key.Register(RpId, Origin, SoftAuthenticator.ChallengeOf(opt2.GetProperty("data").GetProperty("publicKey")));
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/passkeys",
            new { state = opt2.GetProperty("data").GetProperty("state").GetString(), credential = JsonDocument.Parse(key.RegistrationJson(cd2, att2)).RootElement })).Status
            .Should().Be(HttpStatusCode.Conflict);

        // Passwordless: discoverable credential, the user comes from the credential and its user handle.
        using var b = new Browser(stack);
        await b.GetAsync("/login?ui_locales=en");
        b.Html.Should().Contain("Sign in with a passkey");
        var o = await b.GetJsonAsync("/login?handler=PasskeyOptions");
        o.GetProperty("publicKey").GetProperty("userVerification").GetString().Should().Be("required");
        o.GetProperty("publicKey").GetProperty("allowCredentials").GetArrayLength().Should().Be(0);
        var (acd, aad, sig) = key.Assert(RpId, Origin, SoftAuthenticator.ChallengeOf(o.GetProperty("publicKey")));
        var assertion = key.AssertionJson(acd, aad, sig, user.Id.ToByteArray(bigEndian: true));
        await b.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o.GetProperty("state").GetString()), ("Credential", assertion));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Session.Should().NotBeNull();
        await using (var scope = stack.WebScope())
        {
            var s = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
                .Where(x => x.UserId == user.Id).OrderByDescending(x => x.CreatedAt).FirstAsync();
            JsonSerializer.Deserialize<string[]>(s.Amr).Should().BeEquivalentTo(["hwk", "user", "mfa"]);
            TokenClaims.AcrOf(JsonSerializer.Deserialize<string[]>(s.Amr)!).Should().Be(TokenClaims.AcrPhishingResistant);
        }

        // Replaying the same assertion: refused (challenge used, counter not moving).
        using var b2 = new Browser(stack);
        await b2.GetAsync("/login?ui_locales=en");
        await b2.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o.GetProperty("state").GetString()), ("Credential", assertion));
        b2.Session.Should().BeNull();
        b2.Html.Should().Contain("The passkey could not be used.");

        // A counter going backwards (cloned key): refused even with a fresh challenge.
        var o3 = await b2.GetJsonAsync("/login?handler=PasskeyOptions");
        var (c3, a3, s3) = key.Assert(RpId, Origin, SoftAuthenticator.ChallengeOf(o3.GetProperty("publicKey")), counter: 1);
        await b2.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o3.GetProperty("state").GetString()),
            ("Credential", key.AssertionJson(c3, a3, s3, user.Id.ToByteArray(bigEndian: true))));
        b2.Session.Should().BeNull();

        // Wrong user handle for the credential: refused.
        var o4 = await b2.GetJsonAsync("/login?handler=PasskeyOptions");
        var (c4, a4, s4) = key.Assert(RpId, Origin, SoftAuthenticator.ChallengeOf(o4.GetProperty("publicKey")));
        await b2.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o4.GetProperty("state").GetString()),
            ("Credential", key.AssertionJson(c4, a4, s4, Guid.NewGuid().ToByteArray(bigEndian: true))));
        b2.Session.Should().BeNull();

        // After the password the passkey is also a second factor (user verification optional there).
        using var b3 = new Browser(stack);
        await b3.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        b3.Location.Should().StartWith("/login/mfa?t=");
        await b3.FollowAsync();
        var t = b3.Hidden("t");
        var o5 = await b3.GetJsonAsync("/login/mfa?handler=PasskeyOptions&t=" + Uri.EscapeDataString(t));
        o5.GetProperty("publicKey").GetProperty("allowCredentials").GetArrayLength().Should().Be(1);
        var (c5, a5, s5) = key.Assert(RpId, Origin, SoftAuthenticator.ChallengeOf(o5.GetProperty("publicKey")), flags: SoftAuthenticator.Up);
        await b3.PostAsync("/login/mfa?handler=Passkey&ui_locales=en", ("t", t), ("State", o5.GetProperty("state").GetString()),
            ("Credential", key.AssertionJson(c5, a5, s5, null)));
        b3.Status.Should().Be(HttpStatusCode.Redirect, b3.Html);
        b3.Session.Should().NotBeNull();
    }

    [Fact]
    public async Task Required_mfa_makes_people_enrol_right_after_the_password()
    {
        await Phase3Tenant.EnsureAsync(stack);
        var user = await Phase3Tenant.NewUserAsync(stack, "must.enrol");
        var admin = await stack.CookieOfAsync(Phase3Tenant.Admin);
        try
        {
            var (st, p) = await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = true, emailOtpAllowed = false, rememberDeviceDays = 7, passkeyAttestation = "none" });
            st.Should().Be(HttpStatusCode.OK, p.ToString());

            using var b = new Browser(stack);
            await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
            b.Location.Should().StartWith("/login/enrol?t=");
            b.Session.Should().BeNull();
            await b.FollowAsync();
            WebUtility.HtmlDecode(b.Html).Should().Contain("Set up a second sign-in method").And.Contain("src=\"data:image/svg+xml;base64,");
            var secret = Base32.Decode(Regex.Match(b.Html, "id=\"totp-secret\">([A-Z2-7]+)<").Groups[1].Value);
            await b.PostAsync("/login/enrol?handler=Totp&ui_locales=en", ("t", b.Hidden("t")), ("MethodId", b.Hidden("MethodId")),
                ("Code", Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow))));
            b.Status.Should().Be(HttpStatusCode.OK);
            b.Html.Should().Contain("id=\"recovery-codes\"");
            Regex.Count(b.Html, "<li>[a-z2-9]{5}-[a-z2-9]{5}</li>").Should().Be(10);
            await b.PostAsync("/login/enrol?handler=Continue&ui_locales=en", ("c", b.Hidden("c")));
            b.Status.Should().Be(HttpStatusCode.Redirect);
            b.Session.Should().NotBeNull();

            // The next sign-in asks for the code, offering "remember this device" for the policy's 7 days.
            using var b2 = new Browser(stack);
            await b2.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
            await b2.FollowAsync();
            b2.Html.Should().Contain("for 7 days");
            await b2.PostAsync("/login/mfa?handler=Totp&ui_locales=en", ("t", b2.Hidden("t")), ("Code", Phase3Tenant.NextCode(secret)), ("Remember", "true"));
            b2.Session.Should().NotBeNull();
            // Same device: remembered, no second step...
            await b2.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword, "&fresh=true");
            b2.Location.Should().Be("/portal/");
            // ...until the administrator turns remembering off: effective at once (lesson 5).
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = true, emailOtpAllowed = false, rememberDeviceDays = 0, passkeyAttestation = "none" })).Status.Should().Be(HttpStatusCode.OK);
            await b2.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword, "&fresh=true");
            b2.Location.Should().StartWith("/login/mfa?t=");
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = false, emailOtpAllowed = false, rememberDeviceDays = 14, passkeyAttestation = "none" });
        }
    }

    [Fact]
    public async Task Email_codes_only_when_the_tenant_allows_them()
    {
        await Phase3Tenant.EnsureAsync(stack);
        var user = await Phase3Tenant.NewUserAsync(stack, "mail.codes");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var admin = await stack.CookieOfAsync(Phase3Tenant.Admin);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/email", new { email = "private.box@example.org" })).Status.Should().Be(HttpStatusCode.Forbidden);
        try
        {
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = false, emailOtpAllowed = true, rememberDeviceDays = 14, passkeyAttestation = "none" })).Status.Should().Be(HttpStatusCode.OK);
            var (st, begin) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/email", new { email = "Private.Box@Example.org" });
            st.Should().Be(HttpStatusCode.OK, begin.ToString());
            var mail = (await stack.MailToAsync("private.box@example.org")).Last();
            var code = Regex.Match(mail.Body, @"\b(\d{6})\b").Groups[1].Value;
            mail.Subject.Should().Be($"Your sign-in code: {code}");
            (await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/security/email/{begin.GetProperty("data").GetString()}/confirm", new { code })).Status
                .Should().Be(HttpStatusCode.OK);

            using var b = new Browser(stack);
            await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
            await b.FollowAsync();
            b.Html.Should().Contain("We will send a code to Private.Box@example.org.", "the local part keeps its case (RFC 5321), the domain is lower case");
            // A new code goes out at most every 30 seconds: let the enrolment code be older than that.
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().EmailTokens.IgnoreQueryFilters().Where(x => x.UserId == user.Id)
                    .ExecuteUpdateAsync(x => x.SetProperty(v => v.CreatedAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
            }

            await b.PostAsync("/login/mfa?handler=SendEmail&ui_locales=en", ("t", b.Hidden("t")));
            var signInCode = Regex.Match((await stack.MailToAsync("private.box@example.org")).Last().Body, @"\b(\d{6})\b").Groups[1].Value;
            signInCode.Should().NotBe(code);
            await b.PostAsync("/login/mfa?handler=Email&ui_locales=en", ("t", b.Hidden("t")), ("Code", signInCode));
            b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
            b.Session.Should().NotBeNull();

            // Policy off again: the e-mail method stops counting at once.
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = false, emailOtpAllowed = false, rememberDeviceDays = 14, passkeyAttestation = "none" })).Status.Should().Be(HttpStatusCode.OK);
            using var b2 = new Browser(stack);
            await b2.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
            b2.Location.Should().Be("/portal/");
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/mfa",
                new { required = false, emailOtpAllowed = false, rememberDeviceDays = 14, passkeyAttestation = "none" });
        }
    }

    [Fact]
    public async Task Self_service_reset_hides_accounts_uses_single_links_and_ends_every_session()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "reset.one");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        using var b = new Browser(stack);
        await b.GetAsync("/password/forgot?ui_locales=en");
        var started = DateTimeOffset.UtcNow;
        await b.PostAsync("/password/forgot?ui_locales=en", ("UserName", user.UserPrincipalName));
        var known = b.Html;
        (DateTimeOffset.UtcNow - started).Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(380));
        await b.GetAsync("/password/forgot?ui_locales=en");
        await b.PostAsync("/password/forgot?ui_locales=en", ("UserName", "nobody.at.all@mfa.test"));
        static string Strip(string html) => Regex.Replace(html, "value=\"CfDJ8[^\"]+\"", "");
        Strip(b.Html).Should().Be(Strip(known), "the answer must not tell whether the account exists");

        var mail = (await stack.MailToAsync(user.UserPrincipalName)).Last(m => m.Subject == "Choose a new password");
        var link = Regex.Match(mail.Body, @"http://id\.test(/password/reset\?token=[A-Za-z0-9_-]+)").Groups[1].Value;
        link.Should().NotBeEmpty();

        await b.GetAsync(link + "&ui_locales=en");
        b.Html.Should().Contain("Choose a new password").And.Contain("name=\"NewPassword\"");
        var token = b.Hidden("token");
        await b.PostAsync("/password/reset?handler=Password&ui_locales=en", ("token", token), ("NewPassword", "Password2026!!"), ("ConfirmPassword", "Password2026!!"));
        b.Html.Should().Contain("too common", "the tenant policy applies; the link stays usable");
        const string fresh = "Lantern-Orchid-Seventeen";
        await b.PostAsync("/password/reset?handler=Password&ui_locales=en", ("token", token), ("NewPassword", fresh), ("ConfirmPassword", fresh));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Location.Should().Be("/login?reset=true");

        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized, "every session ends");
        (await stack.SignInAsync(user.UserPrincipalName, fresh)).Cookie.Should().NotBeNull();
        (await stack.MailToAsync(user.UserPrincipalName)).Select(m => m.Subject).Should().Contain("Your password was changed");

        await b.GetAsync(link + "&ui_locales=en");
        b.Html.Should().Contain("id=\"reset-invalid\"", "a link works once");
        await using var scope = stack.WebScope();
        var events = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox
            .Where(e => e.SubjectId == user.Id && e.EventType == "user.credentials_changed").Select(e => e.Payload).ToListAsync();
        events.Should().ContainSingle(e => e.Contains("password"));
    }

    [Fact]
    public async Task Reset_for_someone_with_an_authenticator_also_needs_the_authenticator()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "reset.mfa");
        var secret = await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<PasswordResetService>().RequestAsync(user.UserPrincipalName, default);
        }

        var link = Regex.Match((await stack.MailToAsync(user.UserPrincipalName)).Last(m => m.Subject == "Choose a new password").Body,
            @"http://id\.test(/password/reset\?token=[A-Za-z0-9_-]+)").Groups[1].Value;
        using var b = new Browser(stack);
        await b.GetAsync(link + "&ui_locales=en");
        b.Html.Should().Contain("Code from your authenticator app").And.NotContain("name=\"NewPassword\"");
        var token = b.Hidden("token");
        // Skipping the factor does nothing.
        await b.PostAsync("/password/reset?handler=Password&ui_locales=en", ("token", token), ("NewPassword", "Lantern-Orchid-Eighteen"),
            ("ConfirmPassword", "Lantern-Orchid-Eighteen"));
        b.Status.Should().Be(HttpStatusCode.OK);
        (await stack.SignInAsync(user.UserPrincipalName, "Lantern-Orchid-Eighteen")).Cookie.Should().BeNull();

        await b.PostAsync("/password/reset?handler=Totp&ui_locales=en", ("token", token), ("Code", Phase3Tenant.NextCode(secret)));
        b.Html.Should().Contain("name=\"NewPassword\"");
        await b.PostAsync("/password/reset?handler=Password&ui_locales=en", ("token", token), ("Proof", b.Hidden("Proof")),
            ("NewPassword", "Lantern-Orchid-Eighteen"), ("ConfirmPassword", "Lantern-Orchid-Eighteen"));
        b.Location.Should().Be("/login?reset=true", b.Html);
    }

    [Fact]
    public async Task Password_policy_is_read_at_once_and_history_is_kept()
    {
        await Phase3Tenant.EnsureAsync(stack);
        var user = await Phase3Tenant.NewUserAsync(stack, "policy.one");
        var admin = await stack.CookieOfAsync(Phase3Tenant.Admin);
        try
        {
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/password",
                new { minLength = 4, requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5 })).Status.Should().Be(HttpStatusCode.BadRequest);
            var (st, body) = await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/password",
                new { minLength = 16, requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 3 });
            st.Should().Be(HttpStatusCode.OK, body.ToString());
            await using var scope = stack.WebScope();
            var writer = scope.ServiceProvider.GetRequiredService<Application.Directory.IDirectoryWriter>();
            var ex = await FluentActions.Awaiting(() => writer.ChangePasswordAsync(user.TenantId, user.Id, "Fifteen-chars-x", false, "test", Application.Directory.Actor.System, default))
                .Should().ThrowAsync<Application.Common.ValidationFailedException>();
            ex.Which.Errors[0].Code.Should().Be("password_too_short");
            ex.Which.Errors[0].Args!["min"].Should().Be(16);
            await writer.ChangePasswordAsync(user.TenantId, user.Id, "Lantern-Orchid-Nineteen-A", false, "test", Application.Directory.Actor.System, default);
            await writer.ChangePasswordAsync(user.TenantId, user.Id, "Lantern-Orchid-Nineteen-B", false, "test", Application.Directory.Actor.System, default);
            (await FluentActions.Awaiting(() => writer.ChangePasswordAsync(user.TenantId, user.Id, "Lantern-Orchid-Nineteen-A", false, "test",
                Application.Directory.Actor.System, default)).Should().ThrowAsync<Application.Common.ValidationFailedException>())
                .Which.Errors[0].Code.Should().Be("password_reused");

            // Maximum age: an old password must be changed at the next sign-in.
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/password",
                new { minLength = 12, requireClasses = 0, blocklistEnabled = true, maxAgeDays = 30, history = 3 })).Status.Should().Be(HttpStatusCode.OK);
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.Users.IgnoreQueryFilters().Where(u => u.Id == user.Id)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.PasswordLastChangedAt, DateTimeOffset.UtcNow.AddDays(-31)));
            var r = await stack.SignInAsync(user.UserPrincipalName, "Lantern-Orchid-Nineteen-B");
            r.Location.Should().Be("/password/change");
            r.Cookie.Should().BeNull();
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/password",
                new { minLength = 12, requireClasses = 0, blocklistEnabled = true, maxAgeDays = (int?)null, history = 5 });
        }
    }

    [Fact]
    public async Task Mass_guessing_from_one_ip_brings_an_extra_challenge_and_strangers_cannot_lock_the_owner_out()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "spray.target");
        const string sprayer = "198.51.100.77";
        await Task.WhenAll(Enumerable.Range(0, SignInService.MassGuessAccounts).Select(i => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<SignInService>()
                .PasswordSignInAsync(new SignInRequest($"sprayed.{i}@mfa.test", "Winter-2026-guess", sprayer, "spray"), default);
        })));
        await using (var scope = stack.WebScope())
        {
            var svc = scope.ServiceProvider.GetRequiredService<SignInService>();
            var fromSprayer = await svc.PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, sprayer, "spray"), default);
            fromSprayer.Status.Should().Be(SignInStatus.Success);
            fromSprayer.Next.Should().Be(SignInNext.SecondFactor);
            fromSprayer.ExtraChallenge.Should().BeTrue();
            fromSprayer.Session.Should().BeNull("a correct password from a spraying IP is not enough");
            (await scope.ServiceProvider.GetRequiredService<MfaService>().SendSignInCodeAsync(user, null, default)).Should().BeTrue();
            var elsewhere = await svc.PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, "203.0.113.9", "owner"), default);
            elsewhere.Next.Should().Be(SignInNext.Done);
        }

        (await stack.MailToAsync(user.UserPrincipalName)).Should().Contain(m => m.Subject.StartsWith("Your sign-in code: ", StringComparison.Ordinal));

        // Account-wide: many wrong guesses from many IPs on unknown devices delay unknown devices only.
        var ownDevice = SignInService.DeviceHash("owner-device-cookie-value-000000000000000000");
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<SignInService>().PasswordSignInAsync(
                new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, "203.0.113.10", "owner", DeviceHash: ownDevice), default)).Session.Should().NotBeNull();
        }

        await Task.WhenAll(Enumerable.Range(0, SignInService.FreeAccountFailures + 3).Select(i => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<SignInService>()
                .PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, "wrong-guess-" + i, $"192.0.2.{i + 1}", "botnet"), default);
        })));
        await using (var scope = stack.WebScope())
        {
            var svc = scope.ServiceProvider.GetRequiredService<SignInService>();
            (await svc.PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, "203.0.113.11", "stranger"), default))
                .Status.Should().Be(SignInStatus.Failed, "an unknown device waits");
            (await svc.PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, "203.0.113.12", "owner", DeviceHash: ownDevice), default))
                .Session.Should().NotBeNull("the owner's own browser is never locked out by strangers");
        }
    }

    [Fact]
    public async Task New_devices_send_a_notice_and_sign_in_method_changes_need_a_recent_sign_in()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "notice.one");
        using var first = new Browser(stack);
        await first.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        (await stack.MailToAsync(user.UserPrincipalName)).Should().NotContain(m => m.Subject == "New sign-in to your account", "not on the very first sign-in");
        await first.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        using var second = new Browser(stack);
        await second.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        var notices = (await stack.MailToAsync(user.UserPrincipalName)).Where(m => m.Subject == "New sign-in to your account").ToList();
        notices.Should().ContainSingle("the same browser again is not new; the second one is");
        notices[0].Body.Should().Contain("(Asia/Ho_Chi_Minh)", "times are in the person's zone (tenant default here)");

        // An old session cannot change sign-in methods.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters().Where(s => s.UserId == user.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddHours(-2)));
        }

        var (st, body) = await stack.ApiAsync(second.Session!, HttpMethod.Post, "/me/v1/security/totp", new { name = "Phone" });
        st.Should().Be(HttpStatusCode.Forbidden);
        body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("recent_sign_in_required");
        var (_, info) = await stack.ApiAsync(second.Session!, HttpMethod.Get, "/me/v1/security");
        info.GetProperty("data").GetProperty("recentSignIn").GetBoolean().Should().BeFalse();
        // /login?fresh=true asks a signed-in person to sign in again instead of skipping the page.
        await second.GetAsync("/login?fresh=true&ui_locales=en");
        second.Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Discovery_lists_the_three_assurance_levels_of_contract_1_2()
    {
        using var c = stack.Web.CreateClient();
        var doc = JsonDocument.Parse(await c.GetStringAsync("/.well-known/openid-configuration")).RootElement;
        doc.GetProperty("acr_values_supported").EnumerateArray().Select(v => v.GetString()).Should()
            .Equal(TokenClaims.AcrSingleFactor, TokenClaims.AcrMultiFactor, TokenClaims.AcrPhishingResistant);
    }

    [Fact]
    public async Task Acr_values_mfa_steps_up_a_password_session_and_the_token_tells_the_truth()
    {
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var user = await Phase3Tenant.NewUserAsync(stack, "acr.one");
        var secret = await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));
        using var b = new Browser(stack);
        var (verifier, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest("t-spa", "openid profile t.read", OAuthHelper.Api, challenge);
        request["acr_values"] = TokenClaims.AcrMultiFactor;
        // A password-only session does not meet acr mfa: the person signs in again, with that level.
        var oneFactor = await stack.CookieOfAsync(Phase3Tenant.Admin);
        var a = await oauth.AuthorizeAsync(oneFactor, request);
        a.Status.Should().Be(HttpStatusCode.Redirect);
        a.Location.Should().StartWith("/login?ReturnUrl=").And.EndWith("&acr=mfa");

        // Sign in with password + code through the pages, then the authorize request completes with acr mfa.
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword, "&acr=mfa");
        b.Location.Should().StartWith("/login/mfa?t=");
        await b.FollowAsync();
        await b.PostAsync("/login/mfa?handler=Totp&ui_locales=en", ("t", b.Hidden("t")), ("Code", Phase3Tenant.NextCode(secret)));
        b.Session.Should().NotBeNull();
        var a2 = await oauth.AuthorizeAsync(b.Session, request);
        var code = OAuthHelper.QueryOf(a2.Location!)["code"];
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = OAuthHelper.Redirect, ["client_id"] = "t-spa", ["code_verifier"] = verifier,
            ["resource"] = OAuthHelper.Api,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        var id = OAuthHelper.Read(tokens.IdToken!);
        id.GetClaim("acr").Value.Should().Be(TokenClaims.AcrMultiFactor);
        id.Claims.Where(c => c.Type == "amr").Select(c => c.Value).Should().BeEquivalentTo(["pwd", "otp", "mfa"]);
        OAuthHelper.Read(tokens.AccessToken!).GetClaim("acr").Value.Should().Be(TokenClaims.AcrMultiFactor);

        // acr_values are in order of preference: 1fa first is satisfied by any session (OIDC Core 3.1.2.1).
        var lenient = OAuthHelper.CodeRequest("t-spa", "openid profile t.read", OAuthHelper.Api, OAuthHelper.Pkce().Challenge);
        lenient["acr_values"] = $"{TokenClaims.AcrSingleFactor} {TokenClaims.AcrMultiFactor} {TokenClaims.AcrPhishingResistant}";
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(oneFactor, lenient)).Should().Be("none");

        // A person without a second factor who must reach acr mfa enrols first.
        var plain = await Phase3Tenant.NewUserAsync(stack, "acr.none");
        using var b2 = new Browser(stack);
        await b2.PasswordAsync(plain.UserPrincipalName, StackFixture.UserPassword, "&acr=mfa");
        b2.Location.Should().StartWith("/login/enrol?t=");
    }
}
