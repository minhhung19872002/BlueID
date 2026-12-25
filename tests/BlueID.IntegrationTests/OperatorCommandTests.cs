using System.Net;
using BlueID.Application.Directory;
using BlueID.Application.Seeding;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>docs/00 D160: <c>blueid add-operator</c>, the only way to a second platform operator.</summary>
[Collection(StackCollection.Name)]
public sealed class OperatorCommandTests(StackFixture stack)
{
    private async Task<(int Exit, string Output, string Error)> RunAsync(params string[] args)
    {
        await using var scope = stack.WebScope();
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await OperatorCommand.RunAsync(scope.ServiceProvider, ["add-operator", .. args], output, error);
        return (exit, output.ToString(), error.ToString());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> read)
    {
        await using var scope = stack.WebScope();
        return await read(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }

    [Fact]
    public async Task A_new_person_becomes_operator_with_a_password_for_the_first_sign_in_only()
    {
        var upn = "second-" + Guid.NewGuid().ToString("N")[..6] + "@platform.test";
        var missing = await RunAsync(upn);
        missing.Exit.Should().Be(1);
        missing.Error.Should().Contain("display name");

        var (exit, output, _) = await RunAsync(upn, "Second Person");
        exit.Should().Be(0, output);
        var password = output.TrimEnd().Split(": ")[^1];
        password.Length.Should().BeGreaterThanOrEqualTo(20);
        var person = await DbAsync(db => db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == upn));
        (await DbAsync(db => db.Passwords.IgnoreQueryFilters().Where(c => c.UserId == person.Id).Select(c => c.MustChange).SingleAsync()))
            .Should().BeTrue("the temporary password is for the first sign-in");
        var audit = await DbAsync(db => db.AuditLogs.IgnoreQueryFilters().Where(a => a.EntityId == person.Id.ToString()).Select(a => new { a.Action, a.ActorName, a.NewValue }).ToListAsync());
        audit.Select(a => a.Action).Should().Contain(["user.created", "admin_role.assigned"]);
        audit.Should().OnlyContain(a => a.ActorName == "server command add-operator").And.NotContain(a => a.NewValue != null && a.NewValue.Contains(password));

        var again = await RunAsync(upn);
        again.Exit.Should().Be(0);
        again.Output.Should().Contain("already");
    }

    [Fact]
    public async Task A_person_of_the_platform_gets_the_role_and_keeps_the_password()
    {
        var upn = "colleague-" + Guid.NewGuid().ToString("N")[..6] + "@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var platform = await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Type == TenantType.Platform);
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(platform.Id, new NewUser(upn, "Known Person", Password: StackFixture.UserPassword),
                Actor.System, default);
        }

        var (exit, output, _) = await RunAsync(upn);
        exit.Should().Be(0);
        output.Should().NotContain("password (");
        var cookie = await stack.CookieOfAsync(upn);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/tenants")).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task People_of_other_organisations_foreign_domains_and_wrong_usage_change_nothing()
    {
        await new DirectoryWorld(stack).TenantAsync();
        var outsider = await DbAsync(db => (from u in db.Users.IgnoreQueryFilters()
                                            join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                                            where t.Type == TenantType.Customer && u.DeletedAt == null && u.Status == UserStatus.Active && u.AccountType == AccountType.Member
                                            select u).FirstAsync());
        var roles = await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == outsider.Id));
        (await RunAsync(outsider.UserPrincipalName)).Exit.Should().Be(1);
        (await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == outsider.Id))).Should().Be(roles);

        var foreign = await RunAsync("someone@not-ours.example", "Some One");
        foreign.Exit.Should().Be(1);
        foreign.Error.Should().Contain("nothing was changed").And.NotContain("error.");
        (await DbAsync(db => db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "someone@not-ours.example"))).Should().BeFalse();

        (await RunAsync("not a name", "X")).Exit.Should().Be(1);
        (await RunAsync()).Exit.Should().Be(2);
        (await RunAsync("--help")).Exit.Should().Be(2);
    }
}
