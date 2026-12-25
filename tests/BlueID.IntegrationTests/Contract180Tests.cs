using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.80 (docs/05 8.4, 10, 13.53; docs/00 D161): the organisation's short name, for addresses of its own at the products.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract180Tests(StackFixture stack)
{
    [Fact]
    public async Task A_new_short_name_reaches_products_and_the_old_one_stays_with_the_organisation()
    {
        var w = await WorldAsync();
        var other = await WorldAsync();
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var name = w.Slug + "-new";

        var detail = await RenameAsync(op, w, " " + name.ToUpperInvariant() + " ");
        detail.Status.Should().Be(HttpStatusCode.OK, detail.Body.ToString());
        var data = detail.Body.GetProperty("data");
        data.GetProperty("tenant").GetProperty("slug").GetString().Should().Be(name);
        Strings(data, "formerSlugs").Should().Equal(w.Slug);
        await RenameAsync(op, w, name);
        (await EventsAsync(w)).Should().Equal([$"{w.Slug} -> {name}"], "the same name again changes nothing");

        var seen = await AtProductAsync(w.Tenant);
        seen.GetProperty("slug").GetString().Should().Be(name);
        Strings(seen, "formerSlugs").Should().Equal(w.Slug);
        (await stack.ApiAsync(w.Chief, HttpMethod.Get, "/admin/v1/tenant")).Body.GetProperty("data").GetProperty("slug").GetString().Should().Be(name);
        (await stack.CookieOfAsync($"chief@{w.Slug}.test")).Should().NotBeNull("sign-in names and domains stay");

        // Neither the present nor a former name goes to somebody else: as a short name, a platform domain or a new organisation.
        foreach (var taken in new[] { name, w.Slug })
        {
            Code(await RenameAsync(op, other, taken)).Should().Be("tenant_slug_taken");
            Code(await stack.ApiAsync(other.Chief, HttpMethod.Post, "/admin/v1/domains/platform", new { name = taken })).Should().Be("domain_taken");
            Code(await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", new
            {
                name = "Late", slug = taken, domain = Guid.NewGuid().ToString("N")[..8] + ".test", domainVerified = true, defaultLocale = "en", defaultTimeZone = "UTC",
                adminUserPrincipalName = "x@" + taken + ".test", adminDisplayName = "Chief", adminPassword = StackFixture.UserPassword,
            })).Should().Be("tenant_slug_taken");
        }

        // Its own former name it may take back.
        Strings((await RenameAsync(op, w, w.Slug)).Body.GetProperty("data"), "formerSlugs").Should().Equal(name);
        Strings(await AtProductAsync(w.Tenant), "formerSlugs").Should().Equal(name);
    }

    /// <summary>BUG-207: during a rolling upgrade a node of the version before may still create organisations, without a row among the short names.</summary>
    [Fact]
    public async Task An_organisation_created_by_the_version_before_keeps_its_name_too()
    {
        var (w, other) = (await WorldAsync(), await WorldAsync());
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().TenantSlugs.IgnoreQueryFilters().Where(s => s.TenantId == w.Tenant).ExecuteDeleteAsync()).Should().Be(1);
        }

        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        Code(await RenameAsync(op, other, w.Slug)).Should().Be("tenant_slug_taken");
        Strings((await RenameAsync(op, w, w.Slug + "-new")).Body.GetProperty("data"), "formerSlugs").Should().Equal(w.Slug);
        Code(await RenameAsync(op, other, w.Slug)).Should().Be("tenant_slug_taken");
    }

    /// <summary>BUG-209: a renamed sample organisation still gets what later versions add to the sample data.</summary>
    [Fact]
    public async Task Sample_data_finds_an_organisation_by_its_former_name()
    {
        var w = await WorldAsync();
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        (await RenameAsync(op, w, w.Slug + "-new")).Status.Should().Be(HttpStatusCode.OK);
        await using var scope = stack.WebScope();
        var units = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().OrgUnits.IgnoreQueryFilters().Where(o => o.TenantId == w.Tenant);
        (await units.CountAsync()).Should().Be(0);
        await scope.ServiceProvider.GetRequiredService<BlueID.Application.Seeding.SampleDataSeeder>().SeedSampleOrgUnitsAsync([w.Slug], default);
        (await units.CountAsync()).Should().BePositive();
    }

    [Fact]
    public async Task Only_operators_rename_and_only_to_a_name_that_can_be_an_address()
    {
        var w = await WorldAsync();
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        (await RenameAsync(w.Chief, w, w.Slug + "-x")).Status.Should().Be(HttpStatusCode.Forbidden);
        foreach (var bad in new[] { null, "", "ab", "-abc", "abc-", "a--b", "xn--abc", "a.b.c", "a_bc", "tổchức", new string('a', 51) })
        {
            Code(await RenameAsync(op, w, bad)).Should().Be("slug_not_an_address", bad ?? "null");
        }

        foreach (var kept in new[] { "www", "admin", "login", "bluesite", "office" })
        {
            Code(await RenameAsync(op, w, kept)).Should().Be("slug_reserved", kept);
        }

        (await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{Guid.NewGuid()}/slug", new { slug = w.Slug + "-y" })).Status.Should().Be(HttpStatusCode.NotFound);
        (await EventsAsync(w)).Should().BeEmpty();
    }

    [Fact]
    public async Task Organisations_that_ask_for_one_name_at_the_same_moment_do_not_both_get_it()
    {
        var worlds = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => WorldAsync()));
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var name = "race" + Guid.NewGuid().ToString("N")[..8];
        var answers = await Task.WhenAll(worlds.Select((w, i) => i % 2 == 0
            ? RenameAsync(op, w, name)
            : stack.ApiAsync(w.Chief, HttpMethod.Post, "/admin/v1/domains/platform", new { name })));
        answers.Count(a => a.Status == HttpStatusCode.OK).Should().Be(1);
        answers.Where(a => a.Status != HttpStatusCode.OK).Select(Code).Should().OnlyContain(c => c == "tenant_slug_taken" || c == "domain_taken");
    }

    [Fact]
    public async Task The_launcher_opens_a_product_at_the_organisations_own_address()
    {
        var w = await WorldAsync();
        async Task<List<string>> TilesAsync() => [.. (await stack.ApiAsync(w.Chief, HttpMethod.Get, "/me/v1/launch")).Body.GetProperty("data").EnumerateArray()
            .Where(x => x.GetProperty("kind").GetString() == "product").Select(x => $"{x.GetProperty("name").GetString()} {x.GetProperty("launchUrl").GetString()}")];
        (await TilesAsync()).Should().BeEmpty("no licence");
        await WriterAsync(async x =>
        {
            await x.SetSubscriptionAsync(w.Tenant, "site.standard", 5, null, Actor.System, default);
            await x.AssignLicenseAsync(w.Tenant, w.ChiefId, null, "site.standard", Actor.System, default);
        });
        (await TilesAsync()).Should().Equal($"BlueSite https://{w.Slug}.site.test/");
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        await RenameAsync(op, w, w.Slug + "-hq");
        (await TilesAsync()).Should().Equal($"BlueSite https://{w.Slug}-hq.site.test/");
    }

    [Theory]
    [InlineData("https://{slug}.site.example/", true)]
    [InlineData("https://drive.example/app", true)]
    [InlineData("http://{slug}.site.example/", false)]
    [InlineData("https://site.example/{slug}", false)]
    [InlineData("https://x-{slug}.site.example/", false)]
    [InlineData("https://{slug}.{slug}.example/", false)]
    [InlineData("https://{slug}/", false)]
    [InlineData("https://{tid}.site.example/", false)]
    [InlineData("javascript:alert(1)", false)]
    public void A_tile_address_takes_the_short_name_as_one_label_of_the_host(string url, bool ok)
    {
        (LaunchTiles.Problem([new LaunchTile("Site", "site.standard", url)], allowPlainHttp: false) is null).Should().Be(ok);
        LaunchTiles.AddressFor(new LaunchTile("Site", "site.standard", "https://{slug}.site.example/"), "a--b").Should().BeNull("an older short name that is no address");
    }

    private sealed record World(Guid Tenant, string Slug, string Chief, Guid ChiefId);

    private async Task<World> WorldAsync()
    {
        var slug = "sn" + Guid.NewGuid().ToString("N")[..8];
        Guid tenant = default, chief = default;
        await WriterAsync(async x =>
        {
            tenant = (await x.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await x.AddDomainAsync(tenant, slug + ".test", true, true, Actor.System, default);
            chief = (await x.CreateUserAsync(tenant, new NewUser($"chief@{slug}.test", "P chief", Password: StackFixture.UserPassword), Actor.System, default)).Id;
            await x.AssignAdminRoleAsync(tenant, chief, AdminRoles.GlobalAdmin, Actor.System, default);
            await x.SetSubscriptionAsync(tenant, "drive.standard", 5, null, Actor.System, default);
        });
        return new World(tenant, slug, await stack.CookieOfAsync($"chief@{slug}.test"), chief);
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> RenameAsync(string cookie, World w, string? slug) =>
        stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/platform/tenants/{w.Tenant}/slug", new { slug });

    private static List<string?> Strings(JsonElement e, string name) => [.. e.GetProperty(name).EnumerateArray().Select(x => x.GetString())];

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Status == HttpStatusCode.OK ? null : r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<List<string>> EventsAsync(World w)
    {
        await using var scope = stack.WebScope();
        var rows = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox.IgnoreQueryFilters().AsNoTracking()
            .Where(o => o.TenantId == w.Tenant && o.EventType == "tenant.slug_changed").OrderBy(o => o.Id).Select(o => o.Payload).ToListAsync();
        return [.. rows.Select(p => JsonDocument.Parse(p).RootElement).Select(p => $"{p.GetProperty("previousSlug").GetString()} -> {p.GetProperty("slug").GetString()}")];
    }

    /// <summary>The organisation as the product finds it in <c>GET /internal/v1/tenants</c>.</summary>
    private async Task<JsonElement> AtProductAsync(Guid tenant)
    {
        var t = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Contract120Tests.Assertion(stack.DriveKey), ["scope"] = "internal.tenants.read",
            ["resource"] = StackFixture.Issuer.TrimEnd('/') + "/directory", ["client_id"] = "bluedrive",
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/tenants?top=1000");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", t.AccessToken);
        var root = JsonDocument.Parse(await (await api.SendAsync(req)).Content.ReadAsStringAsync()).RootElement;
        return root.GetProperty("data").GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == tenant.ToString("D")).Clone();
    }

    private async Task WriterAsync(Func<IDirectoryWriter, Task> work)
    {
        await using var scope = stack.WebScope();
        await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
