using System.Net;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of the sign-in pages (2026-11-30, BUG-115).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase1HardeningTests(StackFixture stack)
{
    [Fact]
    public async Task A_required_password_change_never_puts_its_ticket_in_the_url()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "must.change");
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().ChangePasswordAsync(user.TenantId, user.Id, "Brass-Meadow-Lantern-31", true,
                "admin_reset", Actor.System, default);
        }

        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, "Brass-Meadow-Lantern-31");
        // BUG-115: nothing in the address a later person could find in the browser's history.
        b.Location.Should().Be("/password/change");
        b.Session.Should().BeNull();

        // Another browser at the same address has no ticket: back to sign-in.
        using (var other = new Browser(stack))
        {
            await other.GetAsync("/password/change?ui_locales=en");
            other.Status.Should().Be(HttpStatusCode.Redirect);
        }

        await b.GetAsync("/password/change?ui_locales=en");
        b.Status.Should().Be(HttpStatusCode.OK);
        await b.PostAsync("/password/change?ui_locales=en", ("NewPassword", "Copper-Harbour-Lantern-77"), ("ConfirmPassword", "Copper-Harbour-Lantern-77"));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Session.Should().NotBeNull("the change ends the sign-in");
        // The ticket went with it: the page is now the signed-in person's own change, which asks for the current password (BUG-134).
        await b.GetAsync("/password/change?ui_locales=en");
        b.Status.Should().Be(HttpStatusCode.OK);
        b.Html.Should().Contain("id=\"CurrentPassword\"");
    }
}
