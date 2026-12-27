using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// BUG-218: a pushed request (PAR) keeps its prompt and max_age for good, so the pages between the sign-in and the code (consent, account picker,
/// organisation switch) must bring back what was already done; otherwise the person is asked for ever.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class ReauthenticationLoopTests(StackFixture stack)
{
    private readonly OAuthHelper oauth = new(stack);

    [Theory]
    [InlineData(true, "consent", null)]
    [InlineData(false, "consent", null)]
    [InlineData(true, "login consent", "0")]
    [InlineData(false, "login consent", "0")]
    [InlineData(true, "login", "0")]
    [InlineData(true, "select_account login", null)]
    [InlineData(true, "select_account", "0")]
    [InlineData(false, "select_account login", "0")]
    public async Task Everything_asked_for_is_asked_once(bool pushed, string prompt, string? maxAge)
    {
        await oauth.EnsureClientsAsync();
        User person;
        await using (var scope = stack.WebScope())
        {
            var acme = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().IgnoreQueryFiltersBySlug("acme");
            person = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(acme,
                new NewUser($"loop-{Guid.NewGuid().ToString("N")[..8]}@acme.test", "Loop Tester", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var (_, challenge) = OAuthHelper.Pkce();
        var q = OAuthHelper.CodeRequest("t-third", "openid t.read", OAuthHelper.Api, challenge);
        (q["prompt"], q["max_age"]) = (prompt, maxAge);
        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        await Task.Delay(1100);
        await browser.GetAsync(await UrlAsync(q, pushed));

        var seen = new List<string>();
        while (browser.Location is { } at && !at.StartsWith(OAuthHelper.Redirect, StringComparison.Ordinal))
        {
            seen.Count.Should().BeLessThan(12, string.Join(" → ", seen));
            if (at.StartsWith("/login", StringComparison.Ordinal))
            {
                seen.Add("login");
                await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword, "&" + at[(at.IndexOf('?') + 1)..]);
            }
            else if (at.StartsWith("/consent", StringComparison.Ordinal))
            {
                seen.Add("consent");
                await browser.GetAsync(at + "&ui_locales=en");
                browser.Html.Should().Contain("Read test data", "the person sees what the application asks for");
                await browser.PostAsync(at + "&ui_locales=en", ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Scope", browser.Hidden("Scope")), ("decision", "allow"));
                // A page that forwards, not a redirect of the form post (BUG-122).
                await browser.GetAsync(WebUtility.HtmlDecode(System.Text.RegularExpressions.Regex.Match(browser.Html, "content=\"0;url=([^\"]+)\"").Groups[1].Value));
            }
            else if (at.StartsWith("/accounts", StringComparison.Ordinal))
            {
                seen.Add("accounts");
                await browser.GetAsync(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(at[at.IndexOf('?')..])["ReturnUrl"].ToString());
            }
            else
            {
                await browser.GetAsync(at);
            }
        }

        OAuthHelper.QueryOf(browser.Location!).Should().ContainKey("code", string.Join(" → ", seen));
        // max_age=0 asks for a sign-in too; the first use of the application needs the consent anyway.
        seen.Count(s => s == "login").Should().Be(prompt.Contains("login") || maxAge is not null ? 1 : 0, string.Join(" → ", seen));
        seen.Count(s => s == "accounts").Should().Be(prompt.Contains("select_account") ? 1 : 0, string.Join(" → ", seen));
        seen.Count(s => s == "consent").Should().Be(1, string.Join(" → ", seen));
    }

    internal static async Task<string> PushAsync(StackFixture stack, IDictionary<string, string?> request)
    {
        using var http = stack.Web.CreateClient();
        var res = await http.PostAsync("/connect/par", new FormUrlEncodedContent(request.Where(kv => kv.Value is not null).ToDictionary(kv => kv.Key, kv => kv.Value!)));
        var body = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        res.StatusCode.Should().Be(HttpStatusCode.Created, body.ToString());
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = request["client_id"], ["request_uri"] = body.GetProperty("request_uri").GetString(),
        });
    }

    private async Task<string> UrlAsync(IDictionary<string, string?> request, bool pushed) =>
        pushed ? await PushAsync(stack, request) : Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/connect/authorize", request);
}
