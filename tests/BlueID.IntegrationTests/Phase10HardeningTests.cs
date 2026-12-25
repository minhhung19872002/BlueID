using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Security review of inbound provisioning (2026-11-30, BUG-078..082).</summary>
public sealed partial class Phase10Tests
{
    [Fact]
    public async Task A_put_without_active_leaves_a_disabled_person_disabled()
    {
        await TenantAsync();
        var upn = "keep.off." + Guid.NewGuid().ToString("N")[..6] + "@" + Domain;
        var (_, created, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser(upn, "keep-" + upn));
        var id = Guid.Parse(created.GetProperty("id").GetString()!);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(_tenant, id, false, "compromised", Actor.System, default);
        }

        var body = (Dictionary<string, object>)NewUser(upn, "keep-" + upn);
        body.Remove("active");
        body["title"] = "Senior Engineer";
        (await ScimAsync(HttpMethod.Put, $"{Base}/Users/{id}", body)).Status.Should().Be(HttpStatusCode.OK);
        await using var check = stack.WebScope();
        var user = await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().SingleAsync(u => u.Id == id);
        user.Status.Should().Be(UserStatus.Disabled, "a PUT that does not name active changes nothing about it (BUG-079)");
        user.JobTitle.Should().Be("Senior Engineer");
    }

    [Fact]
    public async Task A_scim_group_shows_and_touches_only_its_own_members()
    {
        await TenantAsync();
        var upn = "member." + Guid.NewGuid().ToString("N")[..6] + "@" + Domain;
        var (_, created, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser(upn, "m-" + upn));
        var scimUser = created.GetProperty("id").GetString()!;
        var (_, group, _) = await ScimAsync(HttpMethod.Post, Base + "/Groups", new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = "Mixed " + upn, members = new[] { new { value = scimUser } },
        });
        var groupId = Guid.Parse(group.GetProperty("id").GetString()!);
        Guid local;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            local = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "local.person@" + Domain).Select(u => u.Id).SingleAsync();
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AddMemberAsync(_tenant, groupId, local, null, Actor.System, default);
        }

        // An administrator's addition is neither shown to the client nor in its way (BUG-082).
        var (_, read, _) = await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{groupId}");
        read.GetProperty("members").EnumerateArray().Select(m => m.GetProperty("value").GetString()).Should().Equal(scimUser);
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{groupId}", new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[] { new { op = "replace", path = "displayName", value = "Renamed " + upn } },
        })).Status.Should().Be(HttpStatusCode.NoContent);
        (await ScimAsync(HttpMethod.Put, $"{Base}/Groups/{groupId}", new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = "Renamed " + upn, members = Array.Empty<object>(),
        })).Status.Should().Be(HttpStatusCode.OK);
        await using var check = stack.WebScope();
        var members = await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().GroupMembers.IgnoreQueryFilters()
            .Where(m => m.GroupId == groupId && m.DeletedAt == null).Select(m => m.MemberUserId).ToListAsync();
        members.Should().Equal([local], "the client removed its own member and left the administrator's");
    }

    [Fact]
    public async Task An_agent_token_minted_for_the_future_is_refused()
    {
        await TenantAsync();
        var (status, _) = await AgentAsync(HttpMethod.Get, Base + "/Users?count=1", tamper: claims => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            IssuedAt = DateTime.UtcNow.AddDays(365),
            NotBefore = DateTime.UtcNow.AddMinutes(-1),
            Expires = DateTime.UtcNow.AddDays(365).AddMinutes(4),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(AgentKey) { KeyId = claims["iss"].ToString() }, SecurityAlgorithms.RsaSha256),
        }));
        status.Should().Be(HttpStatusCode.Unauthorized, "a pre-minted token would work for a year (BUG-081)");
    }

    [Fact]
    public async Task A_cancelled_pass_through_wait_leaves_no_encrypted_password()
    {
        await TenantAsync();
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.UserPrincipalName == "local.person@" + Domain);
        // The agent counts as online (it polled just now) but never answers this request.
        await db.ProvisioningClients.IgnoreQueryFilters().Where(c => c.Id == _agent).ExecuteUpdateAsync(u => u.SetProperty(c => c.LastUsedAt, DateTimeOffset.UtcNow));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));
        var verify = () => scope.ServiceProvider.GetRequiredService<BlueID.Application.Provisioning.PassThrough>().VerifyAsync(user, "Some-Password-123", cts.Token);
        await verify.Should().ThrowAsync<OperationCanceledException>();
        (await db.PassThroughRequests.IgnoreQueryFilters().AnyAsync(r => r.UserId == user.Id && r.Ciphertext != null))
            .Should().BeFalse("the browser leaving never leaves the password behind (BUG-080)");
    }

    [Fact]
    public async Task The_last_active_global_administrator_is_neither_deleted_nor_disabled()
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var slug = "lastga" + Guid.NewGuid().ToString("N")[..6];
        var t = await w.CreateTenantAsync("Last admin", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
        var only = await w.CreateUserAsync(t.Id, new NewUser("only@" + slug + ".test", "Only Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(t.Id, only.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        // BUG-078: SCIM, Connect and administrators all go through these.
        (await ((Func<Task>)(() => w.DeleteUserAsync(t.Id, only.Id, Actor.System, default))).Should().ThrowAsync<AppException>()).Which.Code.Should().Be("last_global_admin");
        (await ((Func<Task>)(() => w.SetUserEnabledAsync(t.Id, only.Id, false, "sync", Actor.System, default))).Should().ThrowAsync<AppException>())
            .Which.Code.Should().Be("last_global_admin");
        var second = await w.CreateUserAsync(t.Id, new NewUser("second@" + slug + ".test", "Second Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(t.Id, second.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        await w.SetUserEnabledAsync(t.Id, only.Id, false, "sync", Actor.System, default);
        (await ((Func<Task>)(() => w.DeleteUserAsync(t.Id, second.Id, Actor.System, default))).Should().ThrowAsync<AppException>())
            .Which.Code.Should().Be("last_global_admin", "a disabled holder does not count");
        _ = JsonSerializer.Serialize(0);

        // BUG-119: two administrators left, both switched off at once (a sync running in parallel): exactly one goes.
        var third = await w.CreateUserAsync(t.Id, new NewUser("third@" + slug + ".test", "Third Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(t.Id, third.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        var results = await Task.WhenAll(new[] { second.Id, third.Id }.Select(id => Task.Run(async () =>
        {
            await using var s = stack.WebScope();
            try
            {
                await s.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(t.Id, id, false, "sync", Actor.System, default);
                return true;
            }
            catch (AppException e) when (e.Code == "last_global_admin")
            {
                return false;
            }
        })));
        results.Count(ok => ok).Should().Be(1);
    }

    [Fact]
    public async Task The_last_platform_operator_and_the_last_role_are_kept_even_when_two_are_removed_at_once()
    {
        // BUG-204. A tenant of its own: the operator of the shared stack stays out of it.
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        foreach (var role in new[] { AdminRoles.PlatformAdmin, AdminRoles.GlobalAdmin })
        {
            var slug = "lastop" + Guid.NewGuid().ToString("N")[..6];
            var t = await w.CreateTenantAsync("Last operator", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
            var a = await w.CreateUserAsync(t.Id, new NewUser("one@" + slug + ".test", "First Holder", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, a.Id, role, Actor.System, default);
            (await ((Func<Task>)(() => w.DeleteUserAsync(t.Id, a.Id, Actor.System, default))).Should().ThrowAsync<AppException>()).Which.Code.Should().Be("last_global_admin");
            (await ((Func<Task>)(() => w.SetUserEnabledAsync(t.Id, a.Id, false, "admin", Actor.System, default))).Should().ThrowAsync<AppException>())
                .Which.Code.Should().Be("last_global_admin");

            var b = await w.CreateUserAsync(t.Id, new NewUser("two@" + slug + ".test", "Second Holder", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, b.Id, role, Actor.System, default);
            var rows = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(x => x.TenantId == t.Id && x.DeletedAt == null).Select(x => new { x.Id, x.UserId }).ToListAsync();

            // A holder who is switched off does not count as the one who remains.
            await w.SetUserEnabledAsync(t.Id, b.Id, false, "admin", Actor.System, default);
            (await ((Func<Task>)(() => w.RemoveAdminRoleAsync(t.Id, rows.Single(r => r.UserId == a.Id).Id, Actor.System, default))).Should().ThrowAsync<AppException>())
                .Which.Code.Should().Be("last_global_admin");
            await w.SetUserEnabledAsync(t.Id, b.Id, true, "admin", Actor.System, default);

            var results = await Task.WhenAll(rows.Select(r => Task.Run(async () =>
            {
                await using var s = stack.WebScope();
                try
                {
                    await s.ServiceProvider.GetRequiredService<IDirectoryWriter>().RemoveAdminRoleAsync(t.Id, r.Id, Actor.System, default);
                    return true;
                }
                catch (AppException e) when (e.Code == "last_global_admin")
                {
                    return false;
                }
            })));
            results.Count(ok => ok).Should().Be(1);
        }
    }
}
