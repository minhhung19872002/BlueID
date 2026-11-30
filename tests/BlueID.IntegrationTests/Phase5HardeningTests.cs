using System.Security.Claims;
using BlueID.AspNetCore;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Events;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of events, the internal API and the product package (2026-11-30, BUG-099..102).</summary>
public sealed partial class Phase5Tests
{
    [Fact]
    public async Task One_product_lifting_its_legal_hold_leaves_another_products_hold()
    {
        var user = await world.UserAsync("hold." + Guid.NewGuid().ToString("N")[..6]);
        Guid chat = Guid.NewGuid(), mail = Guid.NewGuid();
        var until = DateTimeOffset.UtcNow.AddYears(2);
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        await w.SetLegalHoldAsync(user.TenantId, user.Id, chat, until, Actor.System, default);
        await w.SetLegalHoldAsync(user.TenantId, user.Id, mail, DateTimeOffset.UtcNow.AddDays(10), Actor.System, default);
        // BUG-099: the mail product lifts its own hold; the chat product's stays and is still the person's.
        await w.SetLegalHoldAsync(user.TenantId, user.Id, mail, null, Actor.System, default);
        var held = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.Id == user.Id)
            .Select(u => u.LegalHoldUntil).SingleAsync();
        held.Should().BeCloseTo(until, TimeSpan.FromSeconds(1));
        await w.SetLegalHoldAsync(user.TenantId, user.Id, chat, null, Actor.System, default);
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.Id == user.Id)
            .Select(u => u.LegalHoldUntil).SingleAsync()).Should().BeNull();
    }

    [Fact]
    public async Task A_set_the_product_refused_is_not_served_again_by_the_poll()
    {
        var user = await world.UserAsync("refused." + Guid.NewGuid().ToString("N")[..6]);
        var identifier = "https://api.pollonly-" + Guid.NewGuid().ToString("N")[..6] + ".test";
        Guid resource;
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureResourceAsync(await DirectoryWorld.PlatformTenantOf(stack, "platform"),
                new ResourceDefinition(identifier, "Poll only", [new("p.read", "Read")], []), default);
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            resource = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == identifier).Select(r => r.Id).SingleAsync();
            var outbox = await db.Outbox.AsNoTracking().Where(o => o.SubjectId == user.Id).OrderBy(o => o.Id).FirstAsync();
            db.EventDeliveries.Add(new EventDelivery
            {
                OutboxId = outbox.Id, ResourceId = resource, TenantId = outbox.TenantId, SubjectType = outbox.SubjectType, SubjectId = outbox.SubjectId,
                SubjectSeq = outbox.SubjectSeq, Jti = Guid.NewGuid(), NextAttemptAt = DateTimeOffset.UtcNow, CreatedAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        var poll = stack.Web.Services.GetRequiredService<EventPoll>();
        var first = await poll.PollAsync(resource, new EventPoll.Request(null, null, 10, true), default);
        var jti = first.Sets.Keys.Should().ContainSingle().Subject;
        await poll.PollAsync(resource, new EventPoll.Request(null, new() { [jti] = new EventPoll.SetError("invalid_request", "cannot read it") }, 0, true), default);
        // BUG-100: refused once, never again — otherwise it heads every answer and holds back newer events.
        (await poll.PollAsync(resource, new EventPoll.Request(null, null, 10, true), default)).Sets.Should().NotContainKey(jti);
    }

    [Fact]
    public async Task The_package_refuses_a_deleted_tenants_tokens_for_good()
    {
        var tenant = Guid.NewGuid();
        var outbox = new OutboxEvent { Id = 1, TenantId = tenant, SubjectType = "tenant", SubjectId = tenant, EventType = "tenant.deleted", Payload = "{}",
            SubjectSeq = 1, CreatedAt = DateTimeOffset.UtcNow };
        var delivery = new EventDelivery { OutboxId = 1, TenantId = tenant, SubjectType = "tenant", SubjectId = tenant, SubjectSeq = 1, Jti = Guid.NewGuid(),
            CreatedAt = DateTimeOffset.UtcNow };
        var set = stack.Web.Services.GetRequiredService<SetFactory>().Create(delivery, outbox, StackFixture.SampleApi);
        (await stack.Sample.Services.GetRequiredService<BlueIdEventProcessor>().ProcessAsync(set, default)).Should().BeNull();
        var token = new ClaimsPrincipal(new ClaimsIdentity([new Claim("tid", tenant.ToString("D")), new Claim("sub", Guid.NewGuid().ToString("D")),
            new Claim("iat", DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds().ToString())], "test"));
        // BUG-101: a token of the deleted tenant, even one issued after the event, is refused.
        (await stack.Sample.Services.GetRequiredService<IBlueIdRevocations>().CheckAsync(token, default)).Should().NotBeNull();
    }

    [Fact]
    public async Task An_unknown_name_is_answered_like_a_known_one_by_the_app_password_check()
    {
        var resource = await world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        var unknown = "nobody." + Guid.NewGuid().ToString("N")[..6] + "@" + DirectoryWorld.Domain;
        string? last = null;
        for (var i = 0; i < 7; i++)
        {
            await using var scope = stack.WebScope();
            last = (await scope.ServiceProvider.GetRequiredService<AppPasswords>().VerifyAsync(unknown, "abcd efgh ijkl mnop", "198.51.100.77", resource, default)).Reason;
        }

        // BUG-102: "locked" after the same tries as a real account — the answer does not tell whether the name exists.
        last.Should().Be("locked");
    }
}
