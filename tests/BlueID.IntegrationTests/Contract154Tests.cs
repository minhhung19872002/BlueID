using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.54 (docs/05 3.1, 5.3, 8.7, 13.28; docs/00 D132), B-46 of BlueAdmin: the apps inside a SKU, on or off per assignment.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract154Tests(StackFixture stack)
{
    private const string Sku = "drive.standard";

    [Fact]
    public async Task An_app_inside_a_licence_is_turned_off_and_the_token_and_the_product_know()
    {
        var w = await WorldAsync();
        var plans = (await DataAsync(w.Admin, HttpMethod.Get, "/admin/v1/subscriptions", null)).EnumerateArray().Single(s => s.GetProperty("sku").GetString() == Sku).GetProperty("servicePlans");
        plans.EnumerateArray().Select(p => (p.GetProperty("id").GetString(), p.GetProperty("name").GetString())).Should().Equal(("drive.sync", "Sync"), ("drive.sites", "Sites"));
        (await PlansAsync(w)).Should().BeNull("no licence, so nothing to say about its apps");

        var licences = await DataAsync(w.Admin, HttpMethod.Post, $"/admin/v1/users/{w.Person}/licenses", new { sku = Sku, disabledPlans = new[] { "drive.sites" } });
        licences[0].GetProperty("disabledPlans").EnumerateArray().Select(p => p.GetString()).Should().Equal("drive.sites");
        Enabled(licences[0]).Should().Equal("drive.sync");
        (await PlansAsync(w)).Should().Equal("drive.sync");
        (await EventsAsync(w)).Should().Equal("+drive.standard -  =drive.sync");

        Enabled((await SetAsync(w, "drive.sync", "drive.sites", "drive.sync"))[0]).Should().BeEmpty();
        (await PlansAsync(w)).Should().BeEmpty("all off is an empty list, not a missing claim");
        Enabled((await SetAsync(w))[0]).Should().Equal("drive.sync", "drive.sites");
        await SetAsync(w); // nothing changes: no event
        (await PlansAsync(w)).Should().Equal("drive.sites", "drive.sync");
        (await EventsAsync(w)).Should().Equal("+drive.standard -  =drive.sync", "+ -  =", "+ -  =drive.sites,drive.sync");

        // Mistakes say what is wrong.
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Put, $"/admin/v1/users/{w.Person}/licenses/{Sku}", new { disabledPlans = new[] { "drive.mail" } })).Should().Be("service_plan_unknown");
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Put, $"/admin/v1/users/{w.Person}/licenses/sample.standard", new { disabledPlans = Array.Empty<string>() })).Should().Be("license_not_assigned");
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Post, $"/admin/v1/users/{w.Person}/licenses", new { sku = Sku, disabledPlans = new[] { "x.y" } })).Should().Be("service_plan_unknown");
        (await stack.ApiAsync(w.PersonCookie, HttpMethod.Put, $"/admin/v1/users/{w.Person}/licenses/{Sku}", new { disabledPlans = Array.Empty<string>() })).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task One_assignment_that_gives_the_app_is_enough()
    {
        var w = await WorldAsync();
        await DataAsync(w.Admin, HttpMethod.Post, $"/admin/v1/users/{w.Person}/licenses", new { sku = Sku, disabledPlans = new[] { "drive.sites", "drive.sync" } });
        await DataAsync(w.Admin, HttpMethod.Post, $"/admin/v1/groups/{w.Group}/licenses", new { sku = Sku, disabledPlans = new[] { "drive.sites" } });
        (await PlansAsync(w)).Should().BeEmpty();
        await WriterAsync(x => x.AddMemberAsync(w.Tenant, w.Group, w.Person, null, Actor.System, default));
        (await PlansAsync(w)).Should().Equal("drive.sync");
        (await EventsAsync(w))[^1].Should().Be("+ -  =drive.sync", "joining the group changed the apps, not the SKU");

        var mine = (await DataAsync(w.Admin, HttpMethod.Get, $"/admin/v1/users/{w.Person}/licenses", null))[0];
        Enabled(mine).Should().Equal("drive.sync");
        mine.GetProperty("disabledPlans").GetArrayLength().Should().Be(2, "the direct assignment as it is stored");

        var group = await DataAsync(w.Admin, HttpMethod.Put, $"/admin/v1/groups/{w.Group}/licenses/{Sku}", new { disabledPlans = Array.Empty<string>() });
        group[0].GetProperty("disabledPlans").GetArrayLength().Should().Be(0);
        group[0].GetProperty("plans").GetArrayLength().Should().Be(2);
        (await PlansAsync(w)).Should().Equal("drive.sites", "drive.sync");
        (await DataAsync(w.Admin, HttpMethod.Get, $"/admin/v1/groups/{w.Group}/licenses", null)).EnumerateArray().Select(s => s.GetString()).Should().Equal(Sku);

        // Through the group only: nothing of the person's own to change.
        await DataAsync(w.Admin, HttpMethod.Delete, $"/admin/v1/users/{w.Person}/licenses/{Sku}", null);
        (await DataAsync(w.Admin, HttpMethod.Get, $"/admin/v1/users/{w.Person}/licenses", null))[0].GetProperty("disabledPlans").ValueKind.Should().Be(JsonValueKind.Null);

        // The subscription ends: the event says which apps are left (none).
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Subscriptions.IgnoreQueryFilters().Where(x => x.TenantId == w.Tenant)
                .ExecuteUpdateAsync(x => x.SetProperty(y => y.ValidTo, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        await WriterAsync(x => x.ExpireSubscriptionsAsync(default));
        (await EventsAsync(w))[^1].Should().Be("+ - drive.standard =");
    }

    [Theory]
    [InlineData("Drive.Sync", "Sync")]
    [InlineData("sync", "Sync")]
    [InlineData("drive.sync", "")]
    public void A_bad_declaration_stops_the_start(string id, string name)
    {
        ServicePlans.Problem([new ServicePlan(id, name)]).Should().NotBeNull();
        ServicePlans.Problem([new ServicePlan("drive.sync", "Sync"), new ServicePlan("drive.sync", "Again")]).Should().NotBeNull();
        ServicePlans.Problem([]).Should().NotBeNull();
        ServicePlans.Problem([new ServicePlan("drive.sync", "Sync")]).Should().BeNull();
    }

    private sealed record World(Guid Tenant, string Admin, Guid Person, string PersonCookie, Guid Group);

    private async Task<World> WorldAsync()
    {
        var slug = "sp" + Guid.NewGuid().ToString("N")[..8];
        Guid tenant = default, person = default, group = default;
        await WriterAsync(async x =>
        {
            tenant = (await x.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await x.AddDomainAsync(tenant, slug + ".test", true, true, Actor.System, default);
            async Task<Guid> Add(string name) => (await x.CreateUserAsync(tenant, new NewUser($"{name}@{slug}.test", "P " + name, Password: StackFixture.UserPassword), Actor.System, default)).Id;
            await x.AssignAdminRoleAsync(tenant, await Add("chief"), AdminRoles.GlobalAdmin, Actor.System, default);
            person = await Add("ann");
            group = (await x.CreateGroupAsync(tenant, new NewGroup("Licensed"), Actor.System, default)).Id;
            await x.SetSubscriptionAsync(tenant, Sku, 5, null, Actor.System, default);
        });
        return new World(tenant, await stack.CookieOfAsync($"chief@{slug}.test"), person, await stack.CookieOfAsync($"ann@{slug}.test"), group);
    }

    private Task<JsonElement> SetAsync(World w, params string[] off) => DataAsync(w.Admin, HttpMethod.Put, $"/admin/v1/users/{w.Person}/licenses/{Sku}", new { disabledPlans = off });

    private async Task<JsonElement> DataAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data").Clone();
    }

    private static List<string?> Enabled(JsonElement licence) =>
        [.. licence.GetProperty("plans").EnumerateArray().Where(p => p.GetProperty("enabled").GetBoolean()).Select(p => p.GetProperty("id").GetString())];

    /// <summary>The claim of a new token for the product; null = not there.</summary>
    private async Task<List<string?>?> PlansAsync(World w)
    {
        var token = await Contract138Tests.DriveDesktopTokenAsync(new OAuthHelper(stack), w.PersonCookie);
        var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[1])).RootElement;
        return payload.TryGetProperty("plans", out var p) ? [.. p.EnumerateArray().Select(x => x.GetString())] : null;
    }

    private async Task<List<string>> EventsAsync(World w)
    {
        await using var scope = stack.WebScope();
        var rows = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox.IgnoreQueryFilters().AsNoTracking()
            .Where(e => e.SubjectId == w.Person && e.EventType == "user.license_changed").OrderBy(e => e.Id).Select(e => e.Payload).ToListAsync();
        return [.. rows.Select(p => JsonDocument.Parse(p).RootElement).Select(p =>
        {
            string List(string name) => string.Join(',', p.GetProperty(name).EnumerateArray().Select(x => x.GetString()));
            return $"+{List("added")} - {List("removed")} ={List("plans")}";
        })];
    }

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task WriterAsync(Func<IDirectoryWriter, Task> work)
    {
        await using var scope = stack.WebScope();
        await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
