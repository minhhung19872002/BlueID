using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.83 (docs/05 8.7, 13.56; docs/00 D166), B-60 of BlueAdmin: who gets new features early.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract183Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/release-track";

    [Fact]
    public async Task The_track_is_standard_until_an_administrator_chooses_everybody_or_groups()
    {
        var w = await WorldAsync();
        Shape(await OkAsync(w.Admin, HttpMethod.Get)).Should().Be("STANDARD:");
        (await TrackAsync(w.Tenant, w.Person)).Should().Be("STANDARD");

        await OkAsync(w.Admin, HttpMethod.Put, new { track = "TARGETED_ALL" });
        (await TrackAsync(w.Tenant, w.Person)).Should().Be("TARGETED");
        (await TrackAsync(w.Tenant, w.Other)).Should().Be("TARGETED");

        // The person is in "inner", which is in "outer".
        await OkAsync(w.Admin, HttpMethod.Put, new { track = "TARGETED_SELECTED", groupIds = new[] { w.Outer, w.Outer } });
        Shape(await OkAsync(w.Admin, HttpMethod.Get)).Should().Be("TARGETED_SELECTED:" + w.Outer);
        (await TrackAsync(w.Tenant, w.Person)).Should().Be("TARGETED");
        (await TrackAsync(w.Tenant, w.Other)).Should().Be("STANDARD");

        await WriterAsync(async x => { await x.DeleteGroupAsync(w.Tenant, w.Outer, Actor.System, default); return true; });
        Shape(await OkAsync(w.Admin, HttpMethod.Get)).Should().Be("TARGETED_SELECTED:");
        (await TrackAsync(w.Tenant, w.Person)).Should().Be("STANDARD", "a deleted group targets nobody");

        await OkAsync(w.Admin, HttpMethod.Put, new { track = "STANDARD", groupIds = Array.Empty<Guid>() });
        Shape(await OkAsync(w.Admin, HttpMethod.Get)).Should().Be("STANDARD:");
    }

    [Fact]
    public async Task Wrong_choices_are_refused_and_only_policy_administrators_change_it()
    {
        var (w, stranger) = (await WorldAsync(), await WorldAsync());
        (await CodeAsync(w.Admin, new { track = "EARLY" })).Should().Be((HttpStatusCode.BadRequest, "release_track_invalid", "track"));
        (await CodeAsync(w.Admin, new { })).Should().Be((HttpStatusCode.BadRequest, "release_track_invalid", "track"));
        foreach (var body in new object[]
        {
            new { track = "TARGETED_SELECTED" }, new { track = "TARGETED_SELECTED", groupIds = Array.Empty<Guid>() }, new { track = "TARGETED_SELECTED", groupIds = new[] { stranger.Outer } },
            new { track = "TARGETED_SELECTED", groupIds = new[] { w.Outer, Guid.NewGuid() } }, new { track = "TARGETED_ALL", groupIds = new[] { w.Outer } },
        })
        {
            (await CodeAsync(w.Admin, body)).Should().Be((HttpStatusCode.BadRequest, "release_track_groups_invalid", "groupIds"));
        }

        Shape(await OkAsync(w.Admin, HttpMethod.Get)).Should().Be("STANDARD:", "nothing was saved");
        (await stack.ApiAsync(w.Member, HttpMethod.Put, Policy, new { track = "TARGETED_ALL" })).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(w.Member, HttpMethod.Get, Policy)).Status.Should().Be(HttpStatusCode.Forbidden);
        // Several administrators at once: one row, no error.
        var all = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => stack.ApiAsync(w.Admin, HttpMethod.Put, Policy, new { track = i % 2 == 0 ? "TARGETED_ALL" : "STANDARD" })));
        all.Should().OnlyContain(r => r.Status == HttpStatusCode.OK);
    }

    [Fact]
    public async Task Products_read_a_persons_track_and_people_only_their_own()
    {
        var world = new DirectoryWorld(stack);
        var slug = Guid.NewGuid().ToString("N")[..6];
        var person = await world.UserAsync("early." + slug);
        var other = await world.UserAsync("late." + slug);
        await world.WriterAsync(async (x, t) =>
        {
            var g = await x.CreateGroupAsync(t, new NewGroup("Early " + slug), Actor.System, default);
            await x.AddMemberAsync(t, g.Id, person.Id, null, Actor.System, default);
            return await x.SetReleaseTrackAsync(t, ReleaseTrack.TargetedSelected, [g.Id], Actor.System, default);
        });
        try
        {
            string Path(User u) => $"/directory/v1/users/{u.Id}/releaseTrack";
            var app = await world.AppTokenAsync();
            var (status, body, response) = await world.CallAsync(app, HttpMethod.Get, Path(person));
            status.Should().Be(HttpStatusCode.OK, body.ToString());
            body.GetProperty("data").GetProperty("track").GetString().Should().Be("TARGETED");
            response.Headers.CacheControl!.MaxAge.Should().Be(TimeSpan.FromMinutes(5));
            (await world.CallAsync(app, HttpMethod.Get, Path(other))).Body.GetProperty("data").GetProperty("track").GetString().Should().Be("STANDARD");

            var own = await world.UserTokenAsync(await stack.CookieOfAsync(person.UserPrincipalName), "openid directory.read", DirectoryWorld.DirectoryResource);
            (await world.CallAsync(own.AccessToken!, HttpMethod.Get, Path(person))).Status.Should().Be(HttpStatusCode.OK);
            (await world.CallAsync(own.AccessToken!, HttpMethod.Get, Path(other))).Status.Should().Be(HttpStatusCode.Forbidden);
        }
        finally
        {
            await world.WriterAsync((x, t) => x.SetReleaseTrackAsync(t, ReleaseTrack.Standard, [], Actor.System, default));
        }
    }

    private sealed record World(Guid Tenant, string Admin, string Member, Guid Person, Guid Other, Guid Outer);

    private async Task<World> WorldAsync()
    {
        var slug = "rt" + Guid.NewGuid().ToString("N")[..8];
        string Upn(string name) => $"{name}@{slug}.test";
        var (tenant, person, other, outer) = await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t, new NewUser(Upn("chief"), "Chief " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            var p = await w.CreateUserAsync(t, new NewUser(Upn("member"), "Person " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            var q = await w.CreateUserAsync(t, new NewUser(Upn("other"), "Other " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            var o = await w.CreateGroupAsync(t, new NewGroup("Outer"), Actor.System, default);
            var i = await w.CreateGroupAsync(t, new NewGroup("Inner"), Actor.System, default);
            await w.AddMemberAsync(t, o.Id, null, i.Id, Actor.System, default);
            await w.AddMemberAsync(t, i.Id, p.Id, null, Actor.System, default);
            return (t, p.Id, q.Id, o.Id);
        });
        return new World(tenant, await stack.CookieOfAsync(Upn("chief")), await stack.CookieOfAsync(Upn("member")), person, other, outer);
    }

    private static string Shape(JsonElement p) => p.GetProperty("track").GetString() + ":" + string.Join(",", p.GetProperty("groupIds").EnumerateArray().Select(g => g.GetGuid()));

    private async Task<string> TrackAsync(Guid tenant, Guid user)
    {
        await using var scope = stack.WebScope();
        return (await scope.ServiceProvider.GetRequiredService<ReleaseTracks>().ForUserAsync(tenant, user, default)).Track;
    }

    private async Task<JsonElement> OkAsync(string cookie, HttpMethod method, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, Policy, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data");
    }

    private async Task<(HttpStatusCode Status, string? Code, string? Field)> CodeAsync(string cookie, object body)
    {
        var (status, answer) = await stack.ApiAsync(cookie, HttpMethod.Put, Policy, body);
        var error = answer.GetProperty("errors")[0];
        return (status, error.GetProperty("code").GetString(), error.GetProperty("field").GetString());
    }

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
