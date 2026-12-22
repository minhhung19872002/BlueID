using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 6.7: a signed-in person changes their own password (BUG-134).</summary>
[Collection(StackCollection.Name)]
public sealed class SelfPasswordChangeTests(StackFixture stack)
{
    [Fact]
    public async Task A_signed_in_person_changes_their_password_with_the_current_one_and_every_other_session_ends()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "self.change");

        using var elsewhere = new Browser(stack);
        await elsewhere.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        elsewhere.Session.Should().NotBeNull();

        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        var before = b.Session;
        before.Should().NotBeNull();

        await b.GetAsync("/password/change?ui_locales=en");
        b.Status.Should().Be(HttpStatusCode.OK);
        b.Html.Should().Contain("id=\"CurrentPassword\"");

        // A browser left signed in is not enough: the current password first.
        await b.PostAsync("/password/change?ui_locales=en", ("CurrentPassword", "Not-The-Password-42"), ("NewPassword", "Copper-Harbour-Lantern-77"),
            ("ConfirmPassword", "Copper-Harbour-Lantern-77"));
        b.Status.Should().Be(HttpStatusCode.OK);
        b.Html.Should().Contain("id=\"cp-error\"");

        await b.GetAsync("/password/change?ui_locales=en");
        await b.PostAsync("/password/change?ui_locales=en", ("CurrentPassword", StackFixture.UserPassword), ("NewPassword", "Copper-Harbour-Lantern-77"),
            ("ConfirmPassword", "Copper-Harbour-Lantern-77"), ("ReturnUrl", "/portal/security"));
        b.Status.Should().Be(HttpStatusCode.Redirect, b.Html);
        b.Location.Should().Be("/portal/security");
        b.Session.Should().NotBeNull().And.NotBe(before, "this browser continues in a fresh session");

        var (oldStatus, _) = await stack.ApiAsync(elsewhere.Session!, HttpMethod.Get, "/me/v1/sessions");
        oldStatus.Should().Be(HttpStatusCode.Unauthorized, "every other session ends with the change (PROMPT 6.2)");
        var (newStatus, _) = await stack.ApiAsync(b.Session!, HttpMethod.Get, "/me/v1/sessions");
        newStatus.Should().Be(HttpStatusCode.OK);

        using var again = new Browser(stack);
        await again.PasswordAsync(user.UserPrincipalName, "Copper-Harbour-Lantern-77");
        again.Session.Should().NotBeNull("the new password signs in");
    }

    [Fact]
    public async Task Wrong_current_passwords_on_the_change_page_are_counted_like_sign_in_guesses()
    {
        // BUG-143: a browser left signed in must not be a way to grind the password: the guesses count as at /login and lock it.
        var user = await Phase3Tenant.NewUserAsync(stack, "self.guess");
        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        for (var i = 0; i < BlueID.Application.Auth.SignInService.FreeFailures + 1; i++)
        {
            await b.GetAsync("/password/change?ui_locales=en");
            await b.PostAsync("/password/change?ui_locales=en", ("CurrentPassword", "Wrong-Guess-Number-" + i), ("NewPassword", "Copper-Harbour-Lantern-78"),
                ("ConfirmPassword", "Copper-Harbour-Lantern-78"));
            b.Status.Should().Be(HttpStatusCode.OK);
        }

        // The guesses set a lock. The first one lasts about a second, which a busy machine outlives: make it longer, then try the right password.
        await using (var locks = stack.WebScope())
        {
            var key = user.Id.ToString("N");
            var extended = DateTimeOffset.UtcNow.AddMinutes(5);
            (await locks.ServiceProvider.GetRequiredService<BlueID.Infrastructure.Persistence.BlueIdDbContext>().Lockouts
                    .Where(l => l.Key.Contains(key) && l.Until != null).ExecuteUpdateAsync(l => l.SetProperty(x => x.Until, extended)))
                .Should().BeGreaterThan(0, "the guesses lock the account for this address");
        }

        // Locked: even the right current password is refused for now, and so is the sign-in page from this browser's address.
        await b.GetAsync("/password/change?ui_locales=en");
        await b.PostAsync("/password/change?ui_locales=en", ("CurrentPassword", StackFixture.UserPassword), ("NewPassword", "Copper-Harbour-Lantern-78"),
            ("ConfirmPassword", "Copper-Harbour-Lantern-78"));
        b.Status.Should().Be(HttpStatusCode.OK, "the change is refused while the guesses lock the account");
        b.Html.Should().Contain("id=\"cp-error\"");

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueID.Infrastructure.Persistence.BlueIdDbContext>();
        (await db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.UserId == user.Id && l.FailureCode == "bad_current_password"))
            .Should().BeGreaterThanOrEqualTo(BlueID.Application.Auth.SignInService.FreeFailures, "each guess is in the sign-in log");
    }

    [Fact]
    public async Task Without_a_session_the_page_sends_to_sign_in()
    {
        using var b = new Browser(stack);
        await b.GetAsync("/password/change?ui_locales=en");
        b.Status.Should().Be(HttpStatusCode.Redirect);
        b.Location!.ToLowerInvariant().Should().StartWith("/login", "nobody is signed in");
    }
}
