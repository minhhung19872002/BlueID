using System.Buffers.Binary;
using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.51 (docs/05 8.7, 13.25; docs/00 D129), B-43 of BlueAdmin: a logo for dark backgrounds, themes for groups.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract151Tests(StackFixture stack)
{
    private const string Themes = "/admin/v1/branding/themes";

    [Fact]
    public async Task The_dark_logo_is_shown_on_dark_sign_in_pages_only()
    {
        var w = await WorldAsync();
        var set = await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding/logo-dark", new { png = Png(64) });
        set.GetProperty("hasDarkLogo").GetBoolean().Should().BeTrue();
        set.GetProperty("hasLogo").GetBoolean().Should().BeFalse("the two logos are kept apart");
        await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding/logo", new { png = Png(32) });
        (await WidthAsync($"/branding/{w.Tenant}/logo")).Should().Be(32);
        (await WidthAsync($"/branding/{w.Tenant}/logo-dark")).Should().Be(64);
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding/logo-dark", new { png = Png(4000) })).Should().Be("branding_logo_invalid");

        using (var browser = new Browser(stack))
        {
            await browser.GetAsync("/login?ui_locales=en&login_hint=" + Uri.EscapeDataString(w.AdminName));
            browser.Html.Should().Contain($"<source srcset=\"/branding/{w.Tenant}/logo-dark?v=1\" media=\"(prefers-color-scheme: dark)\">")
                .And.Contain($"src=\"/branding/{w.Tenant}/logo?v=1\"");
        }

        (await OkAsync(w.Admin, HttpMethod.Delete, "/admin/v1/branding/logo-dark")).GetProperty("hasDarkLogo").GetBoolean().Should().BeFalse();
        (await WidthAsync($"/branding/{w.Tenant}/logo-dark")).Should().BeNull();
        (await WidthAsync($"/branding/{w.Tenant}/logo")).Should().Be(32);
    }

    [Fact]
    public async Task People_see_the_first_theme_of_their_groups_or_the_organisations_branding()
    {
        var w = await WorldAsync();
        await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Acme Group", accentColor = "#0b57d0" });
        await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding/logo", new { png = Png(32) });
        await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/branding/logo-dark", new { png = Png(33) });
        var organisation = await MineAsync(w);
        organisation.GetProperty("themeId").ValueKind.Should().Be(JsonValueKind.Null);
        organisation.GetProperty("name").GetString().Should().Be("Acme Group");
        organisation.GetProperty("accentColor").GetString().Should().Be("#0b57d0");
        organisation.GetProperty("logoUrl").GetString().Should().EndWith($"/branding/{w.Tenant}/logo?v=1");
        organisation.GetProperty("logoDarkUrl").GetString().Should().EndWith($"/branding/{w.Tenant}/logo-dark?v=1");

        // The person is in "inner", which is in "outer": the theme of the outer group is theirs too.
        var green = await AddAsync(w, "Green", "#0B4F2A", w.Outer);
        green.GetProperty("accentColor").GetString().Should().Be("#0b4f2a");
        green.GetProperty("groups")[0].GetProperty("displayName").GetString().Should().Be("Outer");
        var red = await AddAsync(w, "Red", "#8b0000", w.Inner);
        var mine = await MineAsync(w);
        mine.GetProperty("themeId").GetGuid().Should().Be(Id(green));
        mine.GetProperty("accentColor").GetString().Should().Be("#0b4f2a");
        mine.GetProperty("logoUrl").GetString().Should().EndWith($"/branding/{w.Tenant}/logo?v=1", "a theme without a logo keeps the organisation's");

        (await OkAsync(w.Admin, HttpMethod.Put, Themes + "/order", new { ids = new[] { Id(red), Id(green) } })).EnumerateArray().Select(Id).Should().Equal(Id(red), Id(green));
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Put, Themes + "/order", new { ids = new[] { Id(red) } })).Should().Be("theme_order_invalid");
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Put, Themes + "/order", new { ids = new[] { Id(red), Id(red) } })).Should().Be("theme_order_invalid");

        await OkAsync(w.Admin, HttpMethod.Put, $"{Themes}/{Id(red)}/logo", new { png = Png(48) });
        mine = await MineAsync(w);
        mine.GetProperty("themeId").GetGuid().Should().Be(Id(red));
        var logo = new Uri(mine.GetProperty("logoUrl").GetString()!);
        (await WidthAsync(logo.PathAndQuery)).Should().Be(48);
        mine.GetProperty("logoDarkUrl").ValueKind.Should().Be(JsonValueKind.Null, "the organisation's dark logo is another mark");
        await OkAsync(w.Admin, HttpMethod.Put, $"{Themes}/{Id(red)}/logo-dark", new { png = Png(49) });
        (await WidthAsync(new Uri((await MineAsync(w)).GetProperty("logoDarkUrl").GetString()!).PathAndQuery)).Should().Be(49);
        (await WidthAsync($"/branding/{w.Tenant}/logo")).Should().Be(32, "a theme's logo leaves the organisation's alone");

        // The administrator is in no group; a deleted theme takes its pictures along.
        (await OkAsync(w.Admin, HttpMethod.Get, "/me/v1/theme")).GetProperty("themeId").ValueKind.Should().Be(JsonValueKind.Null);
        await OkAsync(w.Admin, HttpMethod.Delete, $"{Themes}/{Id(red)}");
        (await WidthAsync(logo.PathAndQuery)).Should().BeNull();
        (await MineAsync(w)).GetProperty("themeId").GetGuid().Should().Be(Id(green));
        await WriterAsync(async x =>
        {
            await x.DeleteGroupAsync(w.Tenant, w.Outer, Actor.System, default);
            return true;
        });
        (await MineAsync(w)).GetProperty("themeId").ValueKind.Should().Be(JsonValueKind.Null);
        (await OkAsync(w.Admin, HttpMethod.Get, Themes))[0].GetProperty("groups").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Themes_are_checked_limited_to_five_and_changed_by_administrators_only()
    {
        var w = await WorldAsync();
        Code(await PostAsync(w.Admin, new { name = " ", accentColor = "#0b4f2a", groupIds = new[] { w.Inner } })).Should().Be("theme_name_invalid");
        Code(await PostAsync(w.Admin, new { name = "A", accentColor = "red", groupIds = new[] { w.Inner } })).Should().Be("branding_color_invalid");
        Code(await PostAsync(w.Admin, new { name = "A", accentColor = "#ffee00", groupIds = new[] { w.Inner } })).Should().Be("branding_color_contrast");
        Code(await PostAsync(w.Admin, new { name = "A", accentColor = "#0b4f2a", groupIds = Array.Empty<Guid>() })).Should().Be("theme_groups_invalid");
        var other = await WorldAsync();
        Code(await PostAsync(w.Admin, new { name = "A", accentColor = "#0b4f2a", groupIds = new[] { other.Inner } })).Should().Be("theme_groups_invalid", "another organisation's group");

        var first = await AddAsync(w, "One", "#0b4f2a", w.Inner);
        Code(await PostAsync(w.Admin, new { name = "One", accentColor = "#0b4f2a", groupIds = new[] { w.Inner } })).Should().Be("theme_name_taken");
        Code(await stack.ApiAsync(other.Admin, HttpMethod.Put, $"{Themes}/{Id(first)}", new { name = "X", accentColor = "#0b4f2a", groupIds = new[] { other.Inner } })).Should().Be("theme_not_found");
        Code(await stack.ApiAsync(other.Admin, HttpMethod.Put, $"{Themes}/{Id(first)}/logo", new { png = Png(32) })).Should().Be("theme_not_found");
        (await stack.ApiAsync(w.Person, HttpMethod.Get, Themes)).Status.Should().Be(HttpStatusCode.Forbidden);
        (await PostAsync(w.Person, new { name = "Mine", accentColor = "#0b4f2a", groupIds = new[] { w.Inner } })).Status.Should().Be(HttpStatusCode.Forbidden);

        // Eight at the same moment, four places left.
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => PostAsync(w.Admin, new { name = "T" + i, accentColor = "#0b4f2a", groupIds = new[] { w.Inner } })));
        results.Count(r => r.Status == HttpStatusCode.Created).Should().Be(4);
        results.Where(r => r.Status != HttpStatusCode.Created).Select(Code).Should().OnlyContain(c => c == "theme_limit");
        (await OkAsync(w.Admin, HttpMethod.Get, Themes)).GetArrayLength().Should().Be(5);
    }

    [Fact]
    public async Task Products_read_a_persons_theme_and_people_only_their_own()
    {
        var world = new DirectoryWorld(stack);
        var slug = Guid.NewGuid().ToString("N")[..6];
        var person = await world.UserAsync("theme." + slug);
        var other = await world.UserAsync("other." + slug);
        var theme = await world.WriterAsync(async (x, t) =>
        {
            var g = await x.CreateGroupAsync(t, new NewGroup("Themed " + slug), Actor.System, default);
            await x.AddMemberAsync(t, g.Id, person.Id, null, Actor.System, default);
            return await x.SaveThemeAsync(t, null, "Directory " + slug, "#0b4f2a", [g.Id], Actor.System, default);
        });
        try
        {
            var path = $"/directory/v1/users/{person.Id}/theme";
            var (status, body, response) = await world.CallAsync(await world.AppTokenAsync(), HttpMethod.Get, path);
            status.Should().Be(HttpStatusCode.OK, body.ToString());
            body.GetProperty("data").GetProperty("themeId").GetGuid().Should().Be(theme.Id);
            response.Headers.CacheControl!.MaxAge.Should().Be(TimeSpan.FromMinutes(5));

            var own = await world.UserTokenAsync(await stack.CookieOfAsync(person.UserPrincipalName), "openid directory.read", DirectoryWorld.DirectoryResource);
            (await world.CallAsync(own.AccessToken!, HttpMethod.Get, path)).Status.Should().Be(HttpStatusCode.OK);
            (await world.CallAsync(own.AccessToken!, HttpMethod.Get, $"/directory/v1/users/{other.Id}/theme")).Status.Should().Be(HttpStatusCode.Forbidden);
            var chief = await world.UserTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid directory.read", DirectoryWorld.DirectoryResource);
            (await world.CallAsync(chief.AccessToken!, HttpMethod.Get, path)).Status.Should().Be(HttpStatusCode.OK);
        }
        finally
        {
            await world.WriterAsync((x, t) => x.DeleteThemeAsync(t, theme.Id, Actor.System, default));
        }
    }

    private sealed record World(Guid Tenant, string Admin, string AdminName, string Person, Guid Outer, Guid Inner);

    private async Task<World> WorldAsync()
    {
        var slug = "th" + Guid.NewGuid().ToString("N")[..8];
        var (chief, member) = ("chief@" + slug + ".test", "member@" + slug + ".test");
        var (tenant, outer, inner) = await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t, new NewUser(chief, "Chief " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            var person = await w.CreateUserAsync(t, new NewUser(member, "Person " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            var o = await w.CreateGroupAsync(t, new NewGroup("Outer"), Actor.System, default);
            var i = await w.CreateGroupAsync(t, new NewGroup("Inner"), Actor.System, default);
            await w.AddMemberAsync(t, o.Id, null, i.Id, Actor.System, default);
            await w.AddMemberAsync(t, i.Id, person.Id, null, Actor.System, default);
            return (t, o.Id, i.Id);
        });
        return new World(tenant, await stack.CookieOfAsync(chief), chief, await stack.CookieOfAsync(member), outer, inner);
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(string cookie, object theme) => stack.ApiAsync(cookie, HttpMethod.Post, Themes, theme);

    private async Task<JsonElement> AddAsync(World w, string name, string accentColor, Guid group)
    {
        var (status, body) = await PostAsync(w.Admin, new { name, accentColor, groupIds = new[] { group } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return body.GetProperty("data");
    }

    private Task<JsonElement> MineAsync(World w) => OkAsync(w.Person, HttpMethod.Get, "/me/v1/theme");

    private async Task<JsonElement> OkAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data");
    }

    /// <summary>The width of a public picture; null when there is none.</summary>
    private async Task<int?> WidthAsync(string path)
    {
        using var web = stack.Web.CreateClient();
        var r = await web.GetAsync(path);
        return r.StatusCode == HttpStatusCode.NotFound ? null : BinaryPrimitives.ReadInt32BigEndian((await r.Content.ReadAsByteArrayAsync()).AsSpan(16, 4));
    }

    private static string Png(int width)
    {
        var bytes = new byte[33];
        new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, (byte)'I', (byte)'H', (byte)'D', (byte)'R' }.CopyTo(bytes, 0);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(16), width);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(20), width);
        return Convert.ToBase64String(bytes);
    }

    private static Guid Id(JsonElement theme) => theme.GetProperty("id").GetGuid();

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
