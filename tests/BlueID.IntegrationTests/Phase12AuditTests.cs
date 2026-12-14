using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 4 (audit.audit_logs): administrators' sign-ins are in the audit chain; other people's are only in sign-in logs.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12AuditTests(StackFixture stack)
{
    [Fact]
    public async Task Housekeeping_removes_sessions_that_ended_long_ago_and_keeps_the_rest()
    {
        // PROMPT (worker: "dọn phiên"): three sessions of one person — ended 40 days ago, ended yesterday, active.
        await stack.CookieOfAsync("admin@bluemail.test");
        await stack.CookieOfAsync("admin@bluemail.test");
        await stack.CookieOfAsync("admin@bluemail.test");
        List<Guid> ids;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var user = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@bluemail.test").Select(u => u.Id).SingleAsync();
            ids = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user && s.RevokedAt == null).OrderByDescending(s => s.CreatedAt)
                .Select(s => s.Id).Take(3).ToListAsync();
            ids.Should().HaveCount(3);
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == ids[0])
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, DateTimeOffset.UtcNow.AddDays(-40)));
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == ids[1])
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-1)));
            await BlueID.Application.OAuth.KeyRingRefresher.HousekeepingAsync(scope.ServiceProvider, CancellationToken.None);
            var left = await db.Sessions.IgnoreQueryFilters().Where(s => ids.Contains(s.Id)).Select(s => s.Id).ToListAsync();
            left.Should().BeEquivalentTo([ids[1], ids[2]], "ended 40 days ago goes; ended yesterday and active stay");
        }
    }

    [Fact]
    public async Task An_administrator_sign_in_is_audited_and_a_member_sign_in_is_not()
    {
        Guid admin, member;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            admin = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@acme.test").Select(u => u.Id).SingleAsync();
            var acme = await db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == "acme").Select(t => t.Id).SingleAsync();
            member = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == acme && u.AccountType == AccountType.Member && u.Status == UserStatus.Active && u.DeletedAt == null &&
                            !db.AdminRoleAssignments.IgnoreQueryFilters().Any(a => a.UserId == u.Id && a.DeletedAt == null))
                .OrderBy(u => u.UserPrincipalName).Select(u => u.Id).FirstAsync();
        }

        var since = DateTimeOffset.UtcNow;
        await stack.CookieOfAsync("admin@acme.test");
        string memberUpn;
        await using (var scope = stack.WebScope())
        {
            memberUpn = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters()
                .Where(u => u.Id == member).Select(u => u.UserPrincipalName).SingleAsync();
        }

        await stack.CookieOfAsync(memberUpn);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var rows = await db.AuditLogs.IgnoreQueryFilters().AsNoTracking().Where(a => a.Action == "admin.signed_in" && a.OccurredAt >= since).ToListAsync();
            rows.Should().Contain(r => r.ActorId == admin && r.Entity == "session" && r.Result == AuditResult.Success);
            rows.Should().NotContain(r => r.ActorId == member);
        }
    }
}
