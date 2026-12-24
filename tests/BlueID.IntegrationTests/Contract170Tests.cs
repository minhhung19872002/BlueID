using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.70 (docs/05 13.43, docs/00 D151, BUG-182): operators see that a product does not get its security events.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract170Tests(StackFixture stack)
{
    [Fact]
    public async Task A_product_that_refuses_or_ignores_its_events_shows_as_failing_until_one_is_delivered()
    {
        var ops = await OperatorAsync();
        var name = "https://health-" + Guid.NewGuid().ToString("N")[..8] + ".example";
        Guid id, tenant;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            tenant = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).SingleAsync();
            // Types it wants: none that exist, so no other test's event joins in.
            var r = new ApiResource { TenantId = tenant, Identifier = name, Name = "Health", EventsEnabled = true, EventTypes = """["none.such"]""" };
            db.ApiResources.Add(r);
            await db.SaveChangesAsync();
            id = r.Id;
        }

        try
        {
            (await StateAsync(ops, name)).Should().Be(("IDLE", false));
            await AddAsync(DeliveryStatus.Delivered, minutesAgo: 60);
            (await StateAsync(ops, name)).Should().Be(("OK", true));
            // Refused before the last delivery: over.
            await AddAsync(DeliveryStatus.Failed, minutesAgo: 90);
            (await StateAsync(ops, name)).State.Should().Be("OK");
            await AddAsync(DeliveryStatus.Failed, minutesAgo: 30);
            (await StateAsync(ops, name)).State.Should().Be("FAILING");
            await AddAsync(DeliveryStatus.Delivered, minutesAgo: 20);
            (await StateAsync(ops, name)).State.Should().Be("OK");
            await AddAsync(DeliveryStatus.Pending, minutesAgo: 1);
            (await StateAsync(ops, name)).State.Should().Be("OK", "on its way");
            await AddAsync(DeliveryStatus.Pending, minutesAgo: 16);
            (await StateAsync(ops, name)).State.Should().Be("FAILING", "nobody fetches it");
        }
        finally
        {
            await using var scope = stack.WebScope();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.EventDeliveries.Where(d => d.ResourceId == id).ExecuteDeleteAsync();
            await db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == id).ExecuteDeleteAsync();
        }

        async Task AddAsync(DeliveryStatus status, int minutesAgo)
        {
            await using var scope = stack.WebScope();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var at = DateTimeOffset.UtcNow.AddMinutes(-minutesAgo);
            db.EventDeliveries.Add(new EventDelivery
            {
                // Its own (negative) outbox number: nothing sends this row, the resource has no endpoint.
                OutboxId = -Random.Shared.NextInt64(1, long.MaxValue), ResourceId = id, TenantId = tenant, SubjectType = "user", SubjectId = Guid.NewGuid(), SubjectSeq = 1,
                Jti = Guid.NewGuid(), Status = status, CreatedAt = at, NextAttemptAt = at, DeliveredAt = status == DeliveryStatus.Delivered ? at : null,
                LastError = status == DeliveryStatus.Failed ? "HTTP 400 refused" : null,
            });
            await db.SaveChangesAsync();
        }
    }

    private async Task<(string State, bool Delivered)> StateAsync(string cookie, string identifier)
    {
        var res = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/event-health");
        res.Status.Should().Be(HttpStatusCode.OK);
        var row = res.Body.GetProperty("data").EnumerateArray().Single(r => r.GetProperty("identifier").GetString() == identifier);
        return (row.GetProperty("state").GetString()!, row.GetProperty("lastDeliveredAt").ValueKind == JsonValueKind.String);
    }

    private async Task<string> OperatorAsync()
    {
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "mail-ops@platform.test"))
            {
                var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
                var op = await w.CreateUserAsync(platform.Id, new NewUser("mail-ops@platform.test", "Mail Operator", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
            }
        }

        return await stack.CookieOfAsync("mail-ops@platform.test");
    }
}
