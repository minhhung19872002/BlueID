using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.60 (docs/05 13.34, docs/00 D138, docs/13 row 18e): access reviews that repeat.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract160Tests(StackFixture stack)
{
    private const string Reviews = "/admin/v1/access-reviews";

    [Fact]
    public async Task The_next_round_starts_once_with_the_people_of_that_day_until_the_series_is_stopped()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob, owner) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"), await PersonAsync(t, "keeper"));
        var group = await GroupAsync(t, owner, ann);

        foreach (var (months, days) in new[] { (2, 7), (1, 29), (0, 7) })
        {
            Code(await StartAsync(admin, group, "OWNERS", null, days, months)).Should().Be("access_review_repeat_invalid");
        }

        var first = Data(await StartAsync(admin, group, "OWNERS", null, 7, 3));
        var firstId = first.GetProperty("id").GetGuid();
        first.GetProperty("repeatMonths").GetInt32().Should().Be(3);
        first.GetProperty("nextStartAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddMonths(3), TimeSpan.FromMinutes(5));

        // Its time comes while the round is still open (a server that was down): the open round ends first.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AddMemberAsync(t.Id, group, bob.Id, null, Actor.System, default);
        }

        await DueAsync(firstId);
        await RepeatAsync();
        (await ListAsync(admin)).Should().ContainSingle();
        (await stack.ApiAsync(admin, HttpMethod.Post, $"{Reviews}/{firstId}/complete")).Status.Should().Be(HttpStatusCode.OK);

        // Several nodes at once: one round.
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => RunMonitorAsync()));
        var rounds = await ListAsync(admin);
        rounds.Should().HaveCount(2);
        var second = rounds.Single(r => r.GetProperty("id").GetGuid() != firstId);
        second.GetProperty("previousReviewId").GetGuid().Should().Be(firstId);
        second.GetProperty("status").GetString().Should().Be("ACTIVE");
        second.GetProperty("total").GetInt32().Should().Be(2, "bob joined since");
        (second.GetProperty("endsAt").GetDateTimeOffset() - second.GetProperty("createdAt").GetDateTimeOffset()).TotalDays.Should().BeApproximately(7, 0.01);
        second.GetProperty("nextStartAt").GetDateTimeOffset().Should().BeAfter(DateTimeOffset.UtcNow.AddMonths(2));
        rounds.Single(r => r.GetProperty("id").GetGuid() == firstId).GetProperty("nextStartAt").ValueKind.Should().Be(JsonValueKind.Null);
        (await stack.MailToAsync(owner.UserPrincipalName)).Count(m => m.Subject.Contains("Quarterly")).Should().Be(2, "one mail per round");

        // Cancelling a round keeps the series; stopping ends it.
        var secondId = second.GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"{Reviews}/{firstId}/stop-repeating")).Should().Be("access_review_not_repeating");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"{Reviews}/{secondId}/cancel")).Status.Should().Be(HttpStatusCode.OK);
        await DueAsync(secondId);
        await RunMonitorAsync();
        var third = (await ListAsync(admin)).Single(r => r.GetProperty("status").GetString() == "ACTIVE");
        var stopped = await stack.ApiAsync(admin, HttpMethod.Post, $"{Reviews}/{third.GetProperty("id").GetGuid()}/stop-repeating");
        Data(stopped).GetProperty("nextStartAt").ValueKind.Should().Be(JsonValueKind.Null);
        Data(stopped).GetProperty("status").GetString().Should().Be("ACTIVE", "the round in progress carries on");
        await RunMonitorAsync();
        (await ListAsync(admin)).Should().HaveCount(3);
    }

    [Fact]
    public async Task A_round_that_cannot_start_is_left_out_with_its_reason_and_a_suspended_organisation_waits()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, rita, sam) = (await PersonAsync(t, "ann"), await PersonAsync(t, "rita"), await PersonAsync(t, "sam"));
        var group = await GroupAsync(t, null, ann);
        var id = Data(await StartAsync(admin, group, "SELECTED", [rita.Id, sam.Id], 7, 1)).GetProperty("id").GetGuid();
        (await stack.ApiAsync(admin, HttpMethod.Post, $"{Reviews}/{id}/complete")).Status.Should().Be(HttpStatusCode.OK);
        async Task Enable(Guid user, bool on)
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(t.Id, user, on, "admin", Actor.System, default);
        }

        await Enable(rita.Id, false);
        await Enable(sam.Id, false);
        await DueAsync(id);
        await RunMonitorAsync();
        var skipped = (await ListAsync(admin)).Should().ContainSingle().Subject;
        skipped.GetProperty("repeatProblem").GetString().Should().Be("access_review_reviewers_invalid");
        skipped.GetProperty("nextStartAt").GetDateTimeOffset().Should().BeAfter(DateTimeOffset.UtcNow);

        await Enable(rita.Id, true);
        await SetStatusAsync(t.Id, TenantStatus.Suspended);
        await DueAsync(id);
        await RunMonitorAsync();
        // Counted before the organisation is back: from then on the server's own monitor may start the round at any moment.
        (await new DirectoryWorld(stack).DbAsync(db => db.AccessReviews.IgnoreQueryFilters().CountAsync(r => r.TenantId == t.Id)))
            .Should().Be(1, "nobody could answer while the organisation was suspended");
        await SetStatusAsync(t.Id, TenantStatus.Active);

        await RunMonitorAsync();
        var rounds = await ListAsync(await stack.CookieOfAsync(t.Admin));
        rounds.Should().HaveCount(2);
        var round = rounds.Single(r => r.GetProperty("status").GetString() == "ACTIVE");
        round.GetProperty("reviewerIds").EnumerateArray().Select(x => x.GetGuid()).Should().Equal(rita.Id);
        rounds.Should().OnlyContain(r => r.GetProperty("repeatProblem").ValueKind == JsonValueKind.Null);
    }

    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private static JsonElement Data((HttpStatusCode Status, JsonElement Body) r)
    {
        r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
        return r.Body.GetProperty("data");
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> StartAsync(string cookie, Guid group, string reviewers, Guid[]? reviewerIds, int days, int months) =>
        stack.ApiAsync(cookie, HttpMethod.Post, Reviews, new
        {
            name = "Quarterly", kind = "GROUP_MEMBERS", groupId = group, reviewers, reviewerIds, defaultDecision = "KEEP", durationDays = days, repeatMonths = months,
        });

    private async Task<List<JsonElement>> ListAsync(string cookie) =>
        Data(await stack.ApiAsync(cookie, HttpMethod.Get, Reviews)).EnumerateArray().Select(e => e.Clone()).ToList();

    private Task<int> RunMonitorAsync() => stack.Web.Services.GetRequiredService<AccessReviewMonitor>().RunOnceAsync(default);

    private async Task RepeatAsync()
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RepeatAccessReviewsAsync(default);
    }

    /// <summary>The next round was due an hour ago.</summary>
    private Task<int> DueAsync(Guid review) => new DirectoryWorld(stack).DbAsync(db => db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == review)
        .ExecuteUpdateAsync(s => s.SetProperty(r => r.NextStartAt, DateTimeOffset.UtcNow.AddHours(-1))));

    private Task<int> SetStatusAsync(Guid tenant, TenantStatus status) => new DirectoryWorld(stack).DbAsync(db => db.Tenants.IgnoreQueryFilters().Where(x => x.Id == tenant)
        .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, status)));

    private async Task<Guid> GroupAsync(TestTenant t, User? owner, params User[] members)
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var group = await w.CreateGroupAsync(t.Id, new NewGroup("Project " + Guid.NewGuid().ToString("N")[..6]), Actor.System, default);
        foreach (var m in members)
        {
            await w.AddMemberAsync(t.Id, group.Id, m.Id, null, Actor.System, default);
        }

        if (owner is not null)
        {
            await w.AddOwnerAsync(t.Id, group.Id, owner.Id, Actor.System, default);
        }

        return group.Id;
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c160-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new TestTenant(tenant.Id, domain, admin);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
