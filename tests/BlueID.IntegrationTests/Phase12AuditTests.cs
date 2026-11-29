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
    public async Task An_administrator_sign_in_is_audited_and_a_member_sign_in_is_not()
    {
        Guid admin, member;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            admin = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@acme.test").Select(u => u.Id).SingleAsync();
            var acme = await db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == "acme").Select(t => t.Id).SingleAsync();
            member = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == acme && u.Status == UserStatus.Active && u.DeletedAt == null &&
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
