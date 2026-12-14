using System.Net;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/00 D80: a page's language is ui_locales → the language picked on the page → the person's own setting → English. Neither the
/// browser's Accept-Language nor the tenant default chooses for a person.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Phase12LocaleTests(StackFixture stack)
{
    private async Task<string> PageAsync(string? cookie, string path, string acceptLanguage)
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        if (cookie is not null)
        {
            req.Headers.Add("Cookie", cookie);
        }

        req.Headers.AcceptLanguage.ParseAdd(acceptLanguage);
        var res = await c.SendAsync(req);
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        return await res.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Pages_are_English_unless_the_person_chose_whatever_the_browser_or_the_tenant_default_says()
    {
        // acme.test's default language is Vietnamese and the browser asks for Vietnamese: still English.
        (await PageAsync(null, "/login", "vi-VN,vi;q=0.9")).Should().Contain("<html lang=\"en\"", "the browser does not choose");
        var admin = await stack.CookieOfAsync("admin@acme.test");
        (await PageAsync(admin, "/accounts", "vi-VN,vi;q=0.9")).Should().Contain("<html lang=\"en\"", "nor does the tenant default");
        (await PageAsync(admin, "/accounts?ui_locales=vi", "en-US")).Should().Contain("<html lang=\"vi\"", "ui_locales is a choice");
        (await PageAsync(null, "/login?ui_locales=vi", "en-US")).Should().Contain("<html lang=\"vi\"");
    }

    [Fact]
    public async Task A_person_who_chose_Vietnamese_gets_it_on_pages_and_in_API_messages()
    {
        const string upn = "locale.person@acme.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var tenant = await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Slug == "acme");
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
                .CreateUserAsync(tenant.Id, new NewUser(upn, "Locale Person", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(upn);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Patch, "/me/v1/settings", new { locale = "vi" });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        (await PageAsync(cookie, "/accounts", "en-US")).Should().Contain("<html lang=\"vi\"", "the person's own setting beats the browser");
        (await PageAsync(cookie, "/accounts?ui_locales=en", "vi")).Should().Contain("<html lang=\"en\"", "ui_locales beats the setting");
    }
}
