using System.Net;
using BlueID.Application.OAuth;
using BlueID.Application.Seeding;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace BlueID.IntegrationTests;

/// <summary>
/// BlueDrive B10: an installation that moves to a new issuer (host name) kept its directory resource under the old identifier, and the
/// start-up seeder stopped on scope_taken. The seeder now renames the former resource, with its scopes and the clients allowed to ask for it.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class IssuerChangeTests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    [Fact]
    public async Task A_new_issuer_renames_the_directory_resource_at_start_instead_of_stopping()
    {
        await world.TenantAsync();
        var current = DirectoryWorld.DirectoryResource;
        const string Former = "https://id.old-name.test/directory";

        // The installation as it was under the old issuer: the directory resource, its scopes and the clients that use it carry the old name.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().MergeResourceAsync(current, Former, default);
        }

        await AssertNamedAsync(Former, current);

        // Start-up under the new issuer.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<OAuthSeeder>().SeedAsync(default);
        }

        await AssertNamedAsync(current, Former);

        // The directory works as before for an application registered under the old name.
        var token = await world.AppTokenAsync("directory.read.all");
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users?top=1");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
    }

    private async Task AssertNamedAsync(string identifier, string not)
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var rows = await world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null && (r.Identifier == identifier || r.Identifier == not))
            .Select(r => r.Identifier).ToListAsync());
        rows.Should().Equal(identifier);

        var scopes = sp.GetRequiredService<IOpenIddictScopeManager>();
        var owners = await scopes.GetResourcesAsync((await scopes.FindByNameAsync("directory.read.all"))!);
        owners.Should().Equal(identifier);

        var apps = sp.GetRequiredService<IOpenIddictApplicationManager>();
        var permissions = await apps.GetPermissionsAsync((await apps.FindByClientIdAsync(DirectoryWorld.AppClient))!);
        permissions.Should().Contain(OpenIddictConstants.Permissions.Prefixes.Resource + identifier)
            .And.NotContain(OpenIddictConstants.Permissions.Prefixes.Resource + not);
    }
}
