using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 0.2: a page's language is ui_locales → the person's setting → the tenant default → Accept-Language.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12LocaleTests(StackFixture stack)
{
    [Fact]
    public async Task A_signed_in_page_speaks_the_tenant_language_over_the_browser_and_ui_locales_over_both()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        async Task<string> PageAsync(string path)
        {
            using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
            using var req = new HttpRequestMessage(HttpMethod.Get, path);
            req.Headers.Add("Cookie", cookie);
            req.Headers.AcceptLanguage.ParseAdd("en-US");
            var res = await c.SendAsync(req);
            res.StatusCode.Should().Be(HttpStatusCode.OK);
            return await res.Content.ReadAsStringAsync();
        }

        // acme.test's default language is Vietnamese; the browser asks for English.
        (await PageAsync("/accounts")).Should().Contain("<html lang=\"vi\"", "the tenant default beats Accept-Language");
        (await PageAsync("/accounts?ui_locales=en")).Should().Contain("<html lang=\"en\"", "ui_locales beats everything");
    }
}
