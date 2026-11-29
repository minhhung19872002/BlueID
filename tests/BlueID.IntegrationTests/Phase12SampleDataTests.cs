using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT lesson 12 "dữ liệu mẫu là một phần của sản phẩm": departments as units and groups, managers, a dynamic group — all through the writer.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12SampleDataTests(StackFixture stack)
{
    [Fact]
    public async Task Sample_tenants_have_units_groups_managers_and_a_dynamic_group_written_like_any_change()
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var acme = await db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == "acme").Select(t => t.Id).SingleAsync();
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.TenantId == acme && u.UserPrincipalName.EndsWith("@acme.test")).ToListAsync();
        var seeded = people.Where(u => u.Department is not null).ToList();

        (await db.OrgUnits.IgnoreQueryFilters().CountAsync(o => o.TenantId == acme && o.DeletedAt == null)).Should().BeGreaterThanOrEqualTo(6);
        seeded.Should().OnlyContain(u => u.OrgUnitId != null, "everyone sits in their department's unit");
        seeded.Count(u => u.ManagerId != null).Should().BeGreaterThan(30);

        var groups = await db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => g.TenantId == acme && g.DeletedAt == null).ToListAsync();
        groups.Should().Contain(g => g.DisplayName == "Toàn công ty").And.Contain(g => g.DisplayName == "Kế toán");
        var dynamic = groups.Single(g => g.Membership == GroupMembership.Dynamic && g.DisplayName == "Động: Kỹ thuật");
        (await db.GroupMembers.IgnoreQueryFilters().CountAsync(m => m.GroupId == dynamic.Id && m.DeletedAt == null)).Should().BeGreaterThan(0, "its rule picked the engineers");

        // Written through IDirectoryWriter: the manager of a seeded person shows in the change log (directory delta, events).
        var managed = seeded.First(u => u.ManagerId != null);
        (await db.ChangeLog.IgnoreQueryFilters().AsNoTracking().AnyAsync(c => c.ObjectId == managed.Id && c.TenantId == acme && c.Change != "created")).Should().BeTrue();
    }
}
