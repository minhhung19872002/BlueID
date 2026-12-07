using System.Net;
using BlueID.Application.Seeding;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>BlueAdmin B-21 (docs/00 D58): the development platform operator for automated checks.</summary>
[Collection(StackCollection.Name)]
public sealed class DevOperatorSeedTests(StackFixture stack)
{
    [Fact]
    public async Task The_dev_operator_is_created_once_signs_in_without_a_forced_change_and_reaches_the_platform_api()
    {
        var upn = "e2e-op-" + Guid.NewGuid().ToString("N")[..6] + "@platform.test";
        for (var i = 0; i < 2; i++)
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<SampleDataSeeder>().SeedDevOperatorAsync(upn, StackFixture.UserPassword, default);
        }

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.Users.IgnoreQueryFilters().CountAsync(u => u.UserPrincipalName == upn)).Should().Be(1, "a second start changes nothing");
        }

        // No password change on the first sign-in: the sign-in ends with a session cookie.
        var cookie = await stack.CookieOfAsync(upn);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/tenants");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").ValueKind.Should().NotBe(System.Text.Json.JsonValueKind.Null);
    }
}
