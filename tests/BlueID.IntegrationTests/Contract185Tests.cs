using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.85 (docs/05 7.2, 13.58; docs/00 D168), B-56 of BlueAdmin: products hear when somebody's admin roles change; BUG-216.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract185Tests(StackFixture stack)
{
    [Fact]
    public async Task Every_change_sends_the_roles_that_are_left()
    {
        var w = await WorldAsync();
        await WriterAsync(x => x.AssignAdminRoleAsync(w.Tenant, w.Ann, AdminRoles.UserAdmin, AdminScope.Tenant, null, Actor.System, default));
        await WriterAsync(x => x.AssignAdminRoleAsync(w.Tenant, w.Ann, AdminRoles.AuditReader, AdminScope.Tenant, null, Actor.System, default));
        (await EventsAsync(w.Ann)).Should().BeEquivalentTo(["USER_ADMIN", "AUDIT_READER,USER_ADMIN"], o => o.WithStrictOrdering());

        await WriterAsync(async x => await x.RemoveAdminRoleAsync(w.Tenant, await AssignmentAsync(w.Ann, AdminRoles.UserAdmin), Actor.System, default));
        await WriterAsync(async x => await x.RemoveAdminRoleAsync(w.Tenant, await AssignmentAsync(w.Ann, AdminRoles.AuditReader), Actor.System, default));
        (await EventsAsync(w.Ann)).Skip(2).Should().BeEquivalentTo(["AUDIT_READER", ""], o => o.WithStrictOrdering());
        (await EventsAsync(w.Bob)).Should().BeEmpty("nothing about this person changed");

        // Platform products get it like any event about a person.
        var delivered = await DbAsync(db => (from d in db.EventDeliveries
                                             join e in db.Outbox.IgnoreQueryFilters() on d.OutboxId equals e.Id
                                             where e.SubjectId == w.Ann && e.EventType == "user.admin_roles_changed"
                                             select d.ResourceId).Distinct().CountAsync());
        var interested = await DbAsync(db => (from d in db.EventDeliveries
                                              join e in db.Outbox.IgnoreQueryFilters() on d.OutboxId equals e.Id
                                              where e.SubjectId == w.Ann && e.EventType == "user.created"
                                              select d.ResourceId).Distinct().CountAsync());
        delivered.Should().Be(interested);
    }

    [Fact]
    public async Task A_role_of_one_unit_tells_but_is_not_in_the_list()
    {
        var w = await WorldAsync();
        var unit = await DbAsync(async db =>
        {
            var row = new OrgUnit { TenantId = w.Tenant, Name = "Unit" };
            db.Add(row);
            await db.SaveChangesAsync();
            return row.Id;
        });
        await WriterAsync(x => x.AssignAdminRoleAsync(w.Tenant, w.Ann, AdminRoles.UserAdmin, AdminScope.OrgUnit, unit, Actor.System, default));
        (await EventsAsync(w.Ann)).Should().Equal("");
    }

    [Fact]
    public async Task Two_removals_at_once_end_with_the_right_list()
    {
        var w = await WorldAsync();
        string[] roles = [AdminRoles.UserAdmin, AdminRoles.AuditReader, AdminRoles.GroupsAdmin, AdminRoles.SecurityReader];
        foreach (var r in roles)
        {
            await WriterAsync(x => x.AssignAdminRoleAsync(w.Tenant, w.Ann, r, AdminScope.Tenant, null, Actor.System, default));
        }

        var ids = new List<Guid>();
        foreach (var r in roles)
        {
            ids.Add(await AssignmentAsync(w.Ann, r));
        }

        using var start = new Barrier(roles.Length);
        await Task.WhenAll(ids.Select(id => Task.Run(async () =>
        {
            start.SignalAndWait(TimeSpan.FromSeconds(10));
            await WriterAsync(x => x.RemoveAdminRoleAsync(w.Tenant, id, Actor.System, default));
        })));
        var after = (await EventsAsync(w.Ann)).Skip(roles.Length).Select(e => e.Length == 0 ? 0 : e.Split(',').Length).ToList();
        after.Should().Equal(3, 2, 1, 0);
    }

    [Fact]
    public async Task An_activation_tells_when_it_starts_and_when_it_ends_and_tokens_agree()
    {
        var w = await WorldAsync();
        var eligibility = await DbAsync(async db =>
        {
            var row = new AdminRoleEligibility { TenantId = w.Tenant, UserId = w.Ann, RoleCode = AdminRoles.UserAdmin };
            db.Add(row);
            await db.SaveChangesAsync();
            return row.Id;
        });
        async Task Activate() => await WriterAsync(x => x.ActivateRoleAsync(w.Tenant, w.Ann, eligibility, 1, "work", ["pwd", "otp", "mfa"], Actor.System, default));
        await Activate();
        (await EventsAsync(w.Ann)).Should().Equal("USER_ADMIN");
        (await ClaimsAsync(w.Ann)).Should().Equal("USER_ADMIN", "USER_ADMIN");

        // Over, not swept yet: tokens stop saying it at once (BUG-216), also those for a product.
        await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == w.Ann).ExecuteUpdateAsync(s => s.SetProperty(a => a.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));
        (await ClaimsAsync(w.Ann)).Should().Equal("", "");
        await WriterAsync(x => x.ExpireRoleActivationsAsync(default));
        (await EventsAsync(w.Ann)).Should().Equal("USER_ADMIN", "");

        await Activate();
        await WriterAsync(async x => await x.DeactivateRoleAsync(w.Tenant, w.Ann, await AssignmentAsync(w.Ann, AdminRoles.UserAdmin), Actor.System, default));
        await Activate();
        await WriterAsync(x => x.RemoveRoleEligibilityAsync(w.Tenant, eligibility, Actor.System, default));
        (await EventsAsync(w.Ann)).Skip(2).Should().Equal("USER_ADMIN", "", "USER_ADMIN", "");
    }

    [Fact]
    public async Task A_role_the_organisation_made_is_in_no_token_and_not_in_the_list()
    {
        var w = await WorldAsync();
        var code = (await WriterAsync(x => x.SaveCustomAdminRoleAsync(w.Tenant, null, "Desk", null, [Permissions.UsersRead], Actor.System, default))).Code;
        await WriterAsync(x => x.AssignAdminRoleAsync(w.Tenant, w.Ann, code, AdminScope.Tenant, null, Actor.System, default));
        (await EventsAsync(w.Ann)).Should().Equal("");
        (await ClaimsAsync(w.Ann)).Should().Equal("", "");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private sealed record World(Guid Tenant, Guid Ann, Guid Bob);

    private async Task<World> WorldAsync()
    {
        var slug = "ar" + Guid.NewGuid().ToString("N")[..8];
        return await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
            async Task<Guid> Person(string local) =>
                (await w.CreateUserAsync(t, new NewUser($"{local}@{slug}.test", local + " " + slug, Password: StackFixture.UserPassword), Actor.System, default)).Id;
            return new World(t, await Person("ann"), await Person("bob"));
        });
    }

    /// <summary>The lists of the person's events in order, each joined by commas.</summary>
    private Task<List<string>> EventsAsync(Guid user) => DbAsync(async db =>
        (await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == user && e.EventType == "user.admin_roles_changed").OrderBy(e => e.SubjectSeq)
            .Select(e => e.Payload).ToListAsync())
        .Select(p => string.Join(',', JsonDocument.Parse(p).RootElement.GetProperty("adminRoles").EnumerateArray().Select(r => r.GetString()))).ToList());

    private Task<Guid> AssignmentAsync(Guid user, string role) => DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters()
        .Where(a => a.UserId == user && a.RoleCode == role && a.DeletedAt == null).Select(a => a.Id).SingleAsync());

    /// <summary>bid_admin_roles of a token without a resource, and of one for a resource.</summary>
    private async Task<string[]> ClaimsAsync(Guid user)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == user);
        var resource = await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.Identifier).FirstAsync();
        var claims = scope.ServiceProvider.GetRequiredService<DirectoryClaims>();
        return [string.Join(',', (await claims.ForUserAsync(person, null, default)).AdminRoles ?? []), string.Join(',', (await claims.ForUserAsync(person, resource, default)).AdminRoles ?? [])];
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private Task<bool> WriterAsync(Func<IDirectoryWriter, Task> work) => WriterAsync(async x =>
    {
        await work(x);
        return true;
    });
}
