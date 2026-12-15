using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// A browser for the Razor pages: keeps cookies (session, device, anti-forgery) between requests, does not follow
/// redirects, and fills the anti-forgery token of the last page into every form it posts.
/// </summary>
public sealed class Browser(StackFixture stack) : IDisposable
{
    private readonly HttpClient _c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    public string Html { get; private set; } = "";
    public HttpStatusCode Status { get; private set; }
    public string? Location { get; private set; }
    /// <summary>The session cookie as a Cookie header value, once one was set.</summary>
    public string? Session { get; private set; }
    /// <summary>The whole Set-Cookie line of the last session cookie (attributes included).</summary>
    public string? SessionCookieLine { get; private set; }

    public async Task GetAsync(string url) => await Read(await _c.GetAsync(url));

    public async Task<JsonElement> GetJsonAsync(string url)
    {
        var res = await _c.GetAsync(url);
        res.StatusCode.Should().Be(HttpStatusCode.OK, url);
        return JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    public async Task PostAsync(string url, params (string Name, string? Value)[] fields)
    {
        var all = fields.Where(f => f.Value is not null).Select(f => new KeyValuePair<string, string>(f.Name, f.Value!)).ToList();
        all.Add(new("__RequestVerificationToken", Regex.Match(Html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value));
        await Read(await _c.PostAsync(url, new FormUrlEncodedContent(all)));
    }

    /// <summary>Value of a hidden input on the current page.</summary>
    public string Hidden(string name) => WebUtility.HtmlDecode(Regex.Match(Html, $"name=\"{name}\" value=\"([^\"]*)\"").Groups[1].Value);

    /// <summary>Name, then password, on /login. Leaves the browser on the answer of the password step.</summary>
    public async Task PasswordAsync(string user, string password, string query = "")
    {
        await GetAsync("/login?ui_locales=en" + query);
        await PostAsync("/login?handler=Name&ui_locales=en" + query, ("UserName", user));
        await PostAsync("/login?handler=Password&ui_locales=en" + query, ("UserName", user), ("Password", password));
    }

    /// <summary>Follows a local redirect once (GET).</summary>
    public async Task FollowAsync()
    {
        Location.Should().NotBeNull();
        await GetAsync(Location!);
    }

    private async Task Read(HttpResponseMessage res)
    {
        Status = res.StatusCode;
        Location = res.Headers.Location?.ToString();
        Html = await res.Content.ReadAsStringAsync();
        if (res.Headers.TryGetValues("Set-Cookie", out var cookies) &&
            cookies.Select(v => v.Split(';')[0]).FirstOrDefault(v => v.StartsWith("bid_session=", StringComparison.Ordinal)) is { } s)
        {
            Session = s.EndsWith('=') ? null : s;
            SessionCookieLine = cookies.First(v => v.StartsWith("bid_session=", StringComparison.Ordinal));
        }
    }

    public void Dispose() => _c.Dispose();
}

/// <summary>A tenant of its own for Phase 3 tests, so policy changes never reach other tests.</summary>
public static class Phase3Tenant
{
    public const string Domain = "mfa.test";
    public const string Admin = "admin@mfa.test";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static Guid _id;

    public static async Task<Guid> EnsureAsync(StackFixture stack)
    {
        await Lock.WaitAsync();
        try
        {
            if (_id != Guid.Empty)
            {
                return _id;
            }

            await using var scope = stack.WebScope();
            var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await writer.CreateTenantAsync("MFA Test", "mfa-test", TenantType.Customer, "en", "Asia/Ho_Chi_Minh", Actor.System, default);
            await writer.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            var admin = await writer.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await writer.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            _id = t.Id;
            return _id;
        }
        finally
        {
            Lock.Release();
        }
    }

    public static async Task<User> NewUserAsync(StackFixture stack, string local, string? password = null)
    {
        var tenant = await EnsureAsync(stack);
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
            .CreateUserAsync(tenant, new NewUser($"{local}@{Domain}", "Tester " + local.Split('.')[0].ToUpperInvariant(), Password: password ?? StackFixture.UserPassword),
                Actor.System, default);
    }

    /// <summary>Enrols an authenticator app for a user through the API; returns the secret.</summary>
    public static async Task<byte[]> EnrolTotpAsync(StackFixture stack, string cookie)
    {
        var (st, begin) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/totp", new { name = "Phone" });
        st.Should().Be(HttpStatusCode.OK, begin.ToString());
        var secret = Base32.Decode(begin.GetProperty("data").GetProperty("secret").GetString()!);
        var id = begin.GetProperty("data").GetProperty("methodId").GetString();
        var code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));
        var (st2, confirm) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/security/totp/{id}/confirm", new { code });
        st2.Should().Be(HttpStatusCode.OK, confirm.ToString());
        return secret;
    }

    /// <summary>A TOTP code for a later step than any accepted so far (codes are single-use).</summary>
    public static string NextCode(byte[] secret, int ahead = 1) => Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow) + ahead);

    public static async Task ClearLimitsAsync(StackFixture stack, Guid userId)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var k = userId.ToString("N");
        await db.Lockouts.Where(l => l.Key.Contains(k)).ExecuteDeleteAsync();
    }
}
