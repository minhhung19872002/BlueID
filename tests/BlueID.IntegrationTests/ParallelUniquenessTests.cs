using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// Lesson 14.1 / PROMPT 10: every "only one …" rule holds under truly parallel writes (BUG-137). The sign-in name, refresh tokens and
/// licence seats have their own tests; these cover one domain per tenant and one address per person.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class ParallelUniquenessTests(StackFixture stack)
{
    private static async Task<string[]> RaceAsync(StackFixture stack, int n, Func<IDirectoryWriter, int, Task> write)
    {
        using var gate = new Barrier(n);
        return await Task.WhenAll(Enumerable.Range(0, n).Select(i => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            gate.SignalAndWait();
            try
            {
                await write(writer, i);
                return "ok";
            }
            catch (AppException ex)
            {
                return ex.Code;
            }
        })));
    }

    [Fact]
    public async Task Three_tenants_adding_one_domain_at_once_give_it_to_exactly_one()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var tenants = new List<Guid>();
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            for (var i = 0; i < 3; i++)
            {
                tenants.Add((await w.CreateTenantAsync($"Race {i}", $"race{i}{tag}", TenantType.Customer, "en", "UTC", Actor.System, default)).Id);
            }
        }

        var domain = $"contested-{tag}.test";
        var results = await RaceAsync(stack, 3, (w, i) => w.AddDomainAsync(tenants[i], domain, verified: true, isDefault: false, Actor.System, default));
        results.Count(r => r == "ok").Should().Be(1, string.Join(",", results));
        results.Where(r => r != "ok").Should().OnlyContain(r => r == "domain_taken");

        await using var check = stack.WebScope();
        (await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().Domains.IgnoreQueryFilters()
            .CountAsync(d => d.Domain == domain && d.DeletedAt == null)).Should().Be(1);
    }

    [Fact]
    public async Task Three_people_taking_one_alias_at_once_give_it_to_exactly_one()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        Guid tenantId;
        var people = new List<Guid>();
        await using (var scope = stack.WebScope())
        {
            tenantId = (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().SingleAsync(t => t.Slug == "acme")).Id;
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            for (var i = 0; i < 3; i++)
            {
                people.Add((await w.CreateUserAsync(tenantId, new NewUser($"alias.racer{i}.{tag}@acme.test", $"Alias Racer {i}"), Actor.System, default)).Id);
            }
        }

        var alias = $"shared.{tag}@acme.test";
        var results = await RaceAsync(stack, 3, (w, i) => w.AddAliasAsync(tenantId, people[i], alias, Actor.System, default));
        results.Count(r => r == "ok").Should().Be(1, string.Join(",", results));
        results.Where(r => r != "ok").Should().OnlyContain(r => r == "address_taken");
    }
}
