using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.55 (docs/05 8.7, 13.29; docs/00 D133), B-48 of BlueAdmin: names under the platform's domain, and the fallback among them.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract155Tests(StackFixture stack)
{
    private const string Suffix = "platform.test";
    private const string Path = "/admin/v1/domains";

    [Fact]
    public async Task A_name_under_the_platforms_domain_is_ready_at_once_and_one_is_the_fallback()
    {
        var w = await WorldAsync();
        var info = await DataAsync(w, HttpMethod.Get, Path + "/platform", null);
        (info.GetProperty("suffix").GetString(), info.GetProperty("max").GetInt32(), info.GetProperty("used").GetInt32()).Should().Be((Suffix, 5, 1));
        (await FlagsAsync(w)).Should().BeEquivalentTo(new Dictionary<string, string> { [w.Slug + ".test"] = "default", [$"{w.Slug}.{Suffix}"] = "platform fallback" });

        var extra = await DataAsync(w, HttpMethod.Post, Path + "/platform", new { name = w.Slug + "-Two " });
        extra.GetProperty("name").GetString().Should().Be($"{w.Slug}-two.{Suffix}");
        extra.GetProperty("verified").GetBoolean().Should().BeTrue();
        extra.GetProperty("isFallback").GetBoolean().Should().BeFalse();
        var first = await IdAsync(w, $"{w.Slug}.{Suffix}");
        Code(await SendAsync(w, HttpMethod.Delete, $"{Path}/{first}")).Should().Be("domain_is_fallback");
        await DataAsync(w, HttpMethod.Post, $"{Path}/{extra.GetProperty("id").GetGuid()}/fallback", null);
        (await FlagsAsync(w))[$"{w.Slug}-two.{Suffix}"].Should().Be("platform fallback");
        await DataAsync(w, HttpMethod.Delete, $"{Path}/{first}", null);
        Code(await SendAsync(w, HttpMethod.Post, $"{Path}/{await IdAsync(w, w.Slug + ".test")}/fallback")).Should().Be("domain_not_platform");

        // The organisation's own domain goes: people first, then the fallback takes its place.
        var own = await IdAsync(w, w.Slug + ".test");
        Code(await SendAsync(w, HttpMethod.Delete, $"{Path}/{own}?useFallback=true")).Should().Be("domain_in_use");
        var spare = await WriterAsync(x => x.AddDomainAsync(w.Tenant, w.Slug + "-spare.test", true, false, Actor.System, default));
        await DataAsync(w, HttpMethod.Post, $"{Path}/{spare.Id}/default", null);
        Code(await SendAsync(w, HttpMethod.Delete, $"{Path}/{spare.Id}")).Should().Be("domain_is_default");
        await DataAsync(w, HttpMethod.Delete, $"{Path}/{spare.Id}?useFallback=true", null);
        (await FlagsAsync(w)).Should().BeEquivalentTo(new Dictionary<string, string> { [w.Slug + ".test"] = "", [$"{w.Slug}-two.{Suffix}"] = "default platform fallback" });
    }

    [Fact]
    public async Task Names_of_others_and_of_the_service_are_refused_and_there_are_at_most_five()
    {
        var (w, other) = (await WorldAsync(), await WorldAsync());
        async Task<string?> Add(World by, string name) => Code(await SendAsync(by, HttpMethod.Post, Path + "/platform", new { name }));
        (await Add(w, "mail")).Should().Be("slug_reserved");
        (await Add(w, "not a name")).Should().Be("slug_invalid");
        (await Add(w, "a.b")).Should().Be("slug_invalid");
        (await Add(w, other.Slug)).Should().Be("domain_taken");
        (await Add(w, w.Slug)).Should().Be("domain_exists");

        // A name somebody gave up is not handed on, neither as a domain nor as a new organisation's slug.
        var name = other.Slug + "-old";
        var old = await DataAsync(other, HttpMethod.Post, Path + "/platform", new { name });
        await DataAsync(other, HttpMethod.Delete, $"{Path}/{old.GetProperty("id").GetGuid()}", null);
        (await Add(w, name)).Should().Be("domain_taken");
        await DataAsync(other, HttpMethod.Post, Path + "/platform", new { name });
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        Code(await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", new
        {
            name = "Late", slug = name, domain = name + ".test", domainVerified = true, defaultLocale = "en", defaultTimeZone = "UTC",
            adminUserPrincipalName = "chief@" + name + ".test", adminDisplayName = "Chief", adminPassword = StackFixture.UserPassword,
        })).Should().Be("tenant_slug_taken");

        // Two at the same moment do not pass the limit.
        foreach (var i in Enumerable.Range(2, 3))
        {
            await DataAsync(w, HttpMethod.Post, Path + "/platform", new { name = $"{w.Slug}-{i}" });
        }

        var last = await Task.WhenAll(SendAsync(w, HttpMethod.Post, Path + "/platform", new { name = w.Slug + "-x" }), SendAsync(w, HttpMethod.Post, Path + "/platform", new { name = w.Slug + "-y" }));
        last.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
        Code(last.Single(r => r.Status != HttpStatusCode.OK)).Should().Be("platform_domain_limit");
    }

    [Fact]
    public async Task Initial_domains_given_before_are_marked_at_start_and_products_see_the_flags()
    {
        var w = await WorldAsync();
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.Domains.IgnoreQueryFilters().Where(d => d.TenantId == w.Tenant).ExecuteUpdateAsync(d => d.SetProperty(x => x.IsPlatform, false).SetProperty(x => x.IsFallback, false));
            foreach (var _ in Enumerable.Range(0, 2))
            {
                await PlatformDomains.BackfillAsync(db, scope.ServiceProvider.GetRequiredService<IConfiguration>(), default);
            }
        }

        (await FlagsAsync(w)).Should().BeEquivalentTo(new Dictionary<string, string> { [w.Slug + ".test"] = "default", [$"{w.Slug}.{Suffix}"] = "platform fallback" });
        (await stack.ApiAsync(await stack.CookieOfAsync("ann@" + w.Slug + ".test"), HttpMethod.Post, Path + "/platform", new { name = w.Slug + "-n" })).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    private sealed record World(Guid Tenant, string Slug, string Admin);

    /// <summary>An organisation made as the platform's operator makes it (own domain + {slug}.{platform domain}).</summary>
    private async Task<World> WorldAsync()
    {
        var slug = "pd" + Guid.NewGuid().ToString("N")[..8];
        var tenant = await WriterAsync(async x =>
        {
            var t = await x.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await x.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
            await x.AddDomainAsync(t.Id, $"{slug}.{Suffix}", true, false, Actor.System, default, platform: true);
            var chief = await x.CreateUserAsync(t.Id, new NewUser($"chief@{slug}.test", "P chief", Password: StackFixture.UserPassword), Actor.System, default);
            await x.AssignAdminRoleAsync(t.Id, chief.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            await x.CreateUserAsync(t.Id, new NewUser($"ann@{slug}.test", "P ann", Password: StackFixture.UserPassword), Actor.System, default);
            return t;
        });
        return new World(tenant.Id, slug, await stack.CookieOfAsync($"chief@{slug}.test"));
    }

    private async Task<Dictionary<string, string>> FlagsAsync(World w) => (await DataAsync(w, HttpMethod.Get, Path, null)).EnumerateArray().ToDictionary(d => d.GetProperty("name").GetString()!,
        d => string.Join(' ', new[] { ("isDefault", "default"), ("isPlatform", "platform"), ("isFallback", "fallback") }.Where(f => d.GetProperty(f.Item1).GetBoolean()).Select(f => f.Item2)));

    private async Task<Guid> IdAsync(World w, string name) =>
        (await DataAsync(w, HttpMethod.Get, Path, null)).EnumerateArray().Single(d => d.GetProperty("name").GetString() == name).GetProperty("id").GetGuid();

    private Task<(HttpStatusCode Status, JsonElement Body)> SendAsync(World w, HttpMethod method, string path, object? body = null) => stack.ApiAsync(w.Admin, method, path, body);

    private async Task<JsonElement> DataAsync(World w, HttpMethod method, string path, object? body)
    {
        var (status, answer) = await SendAsync(w, method, path, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data").Clone();
    }

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Status == HttpStatusCode.OK ? null : r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
