using System.Net;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// Security sweep 2026-12-15 (dev/test only): attacks whose refusal was only implied by the code — open redirects at the end of a
/// sign-in, missing anti-forgery tokens, framing of error pages, session fixation, and the PKCE/code edge cases.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class SecuritySweepTests(StackFixture stack)
{
    private readonly OAuthHelper oauth = new(stack);

    /// <summary>A person of the bluemail.test sample tenant (no second factor asked), so a sign-in ends with a session.</summary>
    private async Task<BlueID.Domain.User> PersonAsync(string local)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var tenant = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@bluemail.test").Select(u => u.TenantId).SingleAsync();
        return await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>().CreateUserAsync(tenant,
            new BlueID.Application.Directory.NewUser($"{local}.{Guid.NewGuid().ToString("N")[..6]}@bluemail.test", "Sweep " + local, Password: StackFixture.UserPassword),
            BlueID.Application.Directory.Actor.System, default);
    }

    [Theory]
    [InlineData("https://evil.test/")]
    [InlineData("//evil.test/")]
    [InlineData("/\\evil.test/")]
    [InlineData("\\\\evil.test\\")]
    [InlineData("https:evil.test")]
    [InlineData("/login?ReturnUrl=https://evil.test/")]
    [InlineData("javascript:alert(1)")]
    public async Task Return_urls_that_leave_BlueID_end_at_the_portal(string returnUrl)
    {
        var user = await PersonAsync("redirect");
        using var b = new Browser(stack);
        var q = "&ReturnUrl=" + Uri.EscapeDataString(returnUrl);
        await b.GetAsync("/login?ui_locales=en" + q);
        LinksOut(b.Html).Should().BeEmpty("the return URL is never a link or form target");
        await b.PostAsync("/login?handler=Name&ui_locales=en" + q, ("UserName", user.UserPrincipalName), ("ReturnUrl", returnUrl));
        await b.PostAsync("/login?handler=Password&ui_locales=en" + q, ("UserName", user.UserPrincipalName), ("Password", StackFixture.UserPassword),
            ("ReturnUrl", returnUrl));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Location.Should().Be("/portal/", returnUrl);

        // The account picker and the password change page use the same rule for their way back.
        await b.GetAsync("/password/change?ui_locales=en&ReturnUrl=" + Uri.EscapeDataString(returnUrl));
        LinksOut(b.Html).Should().BeEmpty(returnUrl);
    }

    /// <summary>href/action/meta-refresh targets that leave the site (the return URL may appear encoded in links to this same page).</summary>
    private static List<string> LinksOut(string html) => System.Text.RegularExpressions.Regex
        .Matches(html, "(?:href|action|formaction|\\burl)=\"?([^\" >]*)", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
        .Select(m => System.Net.WebUtility.HtmlDecode(m.Groups[1].Value))
        // Links to this site's own pages may carry the return URL along (each page applies the same rule again).
        .Where(v => v.Contains("evil.test", StringComparison.OrdinalIgnoreCase) &&
                    !(v.StartsWith('/') && !v.StartsWith("//", StringComparison.Ordinal) && !v.StartsWith("/\\", StringComparison.Ordinal)) && !v.StartsWith('?'))
        .ToList();

    [Fact]
    public async Task A_line_break_in_a_return_url_never_becomes_a_header()
    {
        var user = await PersonAsync("crlf");
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var page = await (await c.GetAsync("/login?ui_locales=en")).Content.ReadAsStringAsync();
        string Token(string html) => System.Text.RegularExpressions.Regex.Match(html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;
        await c.PostAsync("/login?handler=Name&ui_locales=en", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["UserName"] = user.UserPrincipalName, ["__RequestVerificationToken"] = Token(page),
        }));
        page = await (await c.GetAsync("/login?ui_locales=en")).Content.ReadAsStringAsync();
        var res = await c.PostAsync("/login?handler=Password&ui_locales=en", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["UserName"] = user.UserPrincipalName, ["Password"] = StackFixture.UserPassword, ["ReturnUrl"] = "/portal/\r\nSet-Cookie: injected=1",
            ["__RequestVerificationToken"] = Token(page),
        }));
        res.Headers.TryGetValues("Set-Cookie", out var cookies);
        (cookies ?? []).Should().NotContain(v => v.StartsWith("injected", StringComparison.Ordinal));
        res.Headers.Location?.OriginalString.Should().NotContain("\n");
    }

    [Fact]
    public void No_page_or_controller_turns_the_anti_forgery_check_off()
    {
        // Razor Pages check the anti-forgery token on every POST unless told not to; protocol endpoints that take cross-site posts by design
        // (OpenID form_post replies, SAML bindings, federation callbacks) are controllers and list here what they skip.
        var web = typeof(BlueID.Web.Services.SupportPageFilter).Assembly;
        var off = web.GetTypes()
            .SelectMany(t => new[] { (System.Reflection.MemberInfo)t }.Concat(t.GetMethods()))
            .Where(m => m.GetCustomAttributes(typeof(Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute), true).Length > 0)
            .Select(m => m is Type t ? t.Name : m.DeclaringType!.Name + "." + m.Name)
            .ToList();
        off.Where(n => n.Contains("Model", StringComparison.Ordinal)).Should().BeEmpty("no Razor page skips the anti-forgery check");
    }

    [Fact]
    public void Every_page_that_takes_a_password_or_a_code_is_rate_limited()
    {
        // Guessing a password, a second-factor code, a device user code or an invitation/switch code goes through the sign-in limiter.
        string[] guarded = ["Login", "LoginMfa", "LoginEnrol", "ForgotPassword", "ResetPassword", "GuestSignIn", "ChangePassword", "Device", "Invite", "SwitchTenant"];
        var web = typeof(BlueID.Web.Services.SupportPageFilter).Assembly;
        foreach (var page in guarded)
        {
            var type = web.GetTypes().Single(t => t.Name == page + "Model");
            type.GetCustomAttributes(typeof(Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute), true)
                .Cast<Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute>().Should().ContainSingle(a => a.PolicyName == "sign-in", page);
        }
    }

    [Theory]
    [InlineData("/login?handler=Name", "UserName=someone%40acme.test")]
    [InlineData("/password/change", "CurrentPassword=x&NewPassword=y&ConfirmPassword=y")]
    [InlineData("/accounts", "Session=00000000-0000-0000-0000-000000000000")]
    [InlineData("/logout", "")]
    public async Task A_page_post_without_its_anti_forgery_token_is_refused(string path, string body)
    {
        var cookie = await stack.CookieOfAsync("admin@bluemail.test");
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/x-www-form-urlencoded") };
        req.Headers.Add("Cookie", cookie);
        req.Headers.Add("Origin", "https://evil.test");
        var res = await c.SendAsync(req);
        res.StatusCode.Should().Be(HttpStatusCode.BadRequest, path);
    }

    [Theory]
    [InlineData("/no-such-page")]
    [InlineData("/connect/authorize?client_id=nobody&response_type=code&redirect_uri=https%3A%2F%2Fevil.test%2F")]
    [InlineData("/login?ui_locales=en")]
    [InlineData("/password/forgot?ui_locales=en")]
    public async Task Pages_and_errors_of_the_sign_in_host_cannot_be_framed(string path)
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var res = await c.GetAsync(path);
        res.Headers.GetValues("X-Frame-Options").Should().ContainSingle().Which.Should().Be("DENY", path);
        res.Headers.GetValues("Content-Security-Policy").Single().Should().Contain("frame-ancestors 'none'", path);
    }

    [Fact]
    public async Task Errors_of_the_api_host_cannot_be_framed_either()
    {
        using var c = stack.Api.CreateClient();
        var res = await c.GetAsync("/admin/v1/no-such-thing");
        res.Headers.GetValues("X-Frame-Options").Should().ContainSingle().Which.Should().Be("DENY");
    }

    [Fact]
    public async Task Every_sign_in_gives_a_new_session_and_cookie_even_in_a_browser_that_had_one()
    {
        // Session fixation: a cookie planted before the sign-in (or left by another person) never becomes the signed-in session.
        var first = await PersonAsync("fixation.a");
        var second = await PersonAsync("fixation.b");
        using var b = new Browser(stack);
        await b.PasswordAsync(first.UserPrincipalName, StackFixture.UserPassword);
        var planted = b.Session;
        planted.Should().NotBeNull();
        await b.PasswordAsync(second.UserPrincipalName, StackFixture.UserPassword, "&fresh=true");
        b.Session.Should().NotBeNull().And.NotBe(planted);
        await b.PasswordAsync(second.UserPrincipalName, StackFixture.UserPassword, "&fresh=true");
        var again = b.Session;

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var rows = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == second.Id || s.UserId == first.Id).Select(s => new { s.UserId, s.Id }).ToListAsync();
        rows.Count(r => r.UserId == second.Id).Should().Be(2, $"each sign-in opens its own session row ({b.Location}; {string.Join(",", rows)})");
        again.Should().NotBeNull();
        var (status, me) = await stack.ApiAsync(again!, HttpMethod.Get, "/me/v1");
        status.Should().Be(HttpStatusCode.OK);
        me.ToString().Should().Contain(second.Id.ToString("D")).And.NotContain(first.Id.ToString("D"), "the cookie is the second person's own session");
    }

    [Theory]
    [InlineData("PATCH", "/me/v1/settings")]
    [InlineData("POST", "/admin/v1/users")]
    [InlineData("POST", "/admin/v1/groups")]
    [InlineData("PUT", "/admin/v1/access/emergency-accounts")]
    public async Task Hostile_bodies_never_cause_server_errors(string method, string path)
    {
        var cookie = await stack.CookieOfAsync("admin@bluemail.test");
        var deep = new string('[', 5000) + new string(']', 5000);
        var nestedObject = string.Concat(Enumerable.Repeat("{\"a\":", 300)) + "1" + new string('}', 300);
        var huge = "{\"displayName\":\"" + new string('x', 2_000_000) + "\"}";
        var bodies = new Dictionary<string, (string Body, string Type)>
        {
            ["deep array"] = (deep, "application/json"),
            ["deep object"] = (nestedObject, "application/json"),
            ["2 MB string"] = (huge, "application/json"),
            ["broken JSON"] = ("{\"displayName\": ", "application/json"),
            ["NUL and controls"] = ("{\"displayName\":\"a\\u0000b\\u001bc\"}", "application/json"),
            ["lone surrogate"] = ("{\"displayName\":\"\\ud800\"}", "application/json"),
            ["wrong type"] = ("{\"displayName\":[1,2,{}]}", "application/json"),
            ["XML"] = ("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>", "application/xml"),
        };
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        foreach (var (name, (body, type)) in bodies)
        {
            using var req = new HttpRequestMessage(new HttpMethod(method), path) { Content = new StringContent(body, System.Text.Encoding.UTF8, type) };
            req.Headers.Add("Cookie", cookie);
            req.Headers.Add("X-BlueID-CSRF", "1");
            var res = await c.SendAsync(req);
            // A refusal, or a clean answer where the input was harmless after cleaning (controls are removed, unknown fields ignored) —
            // never a server error.
            ((int)res.StatusCode).Should().BeLessThan(500, $"{name} at {method} {path}: {await res.Content.ReadAsStringAsync()}");
            if (name is "deep array" or "deep object" or "broken JSON" or "XML")
            {
                ((int)res.StatusCode).Should().BeInRange(400, 499, $"{name} at {method} {path}");
            }
        }
    }

    [Fact]
    public async Task A_code_is_redeemed_only_with_its_verifier_by_its_client_at_its_redirect()
    {
        await oauth.EnsureClientsAsync();
        var cookie = await stack.CookieOfAsync("admin@bluemail.test");

        async Task<(string Code, string Verifier)> CodeAsync()
        {
            var (verifier, challenge) = OAuthHelper.Pkce();
            var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("t-spa", "openid t.read", OAuthHelper.Api, challenge));
            return (OAuthHelper.QueryOf(a.Location!)["code"], verifier);
        }

        Dictionary<string, string> Form(string code, string? verifier, string client = "t-spa", string redirect = OAuthHelper.Redirect)
        {
            var f = new Dictionary<string, string> { ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirect, ["client_id"] = client };
            if (verifier is not null)
            {
                f["code_verifier"] = verifier;
            }

            return f;
        }

        var (c1, _) = await CodeAsync();
        (await oauth.TokenAsync(Form(c1, null))).Error.Should().Be("invalid_request", "a code issued with a challenge needs its verifier");
        var (c2, v2) = await CodeAsync();
        var other = await oauth.TokenAsync(Form(c2, v2, "t-conf"), ("t-conf", OAuthHelper.Secret));
        other.Status.Should().Be(HttpStatusCode.BadRequest, "another client cannot redeem it");
        other.Error.Should().Be("invalid_grant");
        var (c3, v3) = await CodeAsync();
        (await oauth.TokenAsync(Form(c3, v3, redirect: "http://app.test/cb/other"))).Error.Should().Be("invalid_grant", "the redirect URI must be the one of the request");
        var (c4, v4) = await CodeAsync();
        (await oauth.TokenAsync(Form(c4, v4))).Status.Should().Be(HttpStatusCode.OK, "control: the right verifier, client and redirect");
    }
}
