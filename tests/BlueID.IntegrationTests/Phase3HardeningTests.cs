using System.Net;
using BlueID.Application.Auth;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of account recovery and MFA (2026-11-30, BUG-091..093).</summary>
public sealed partial class Phase3Tests
{
    [Fact]
    public async Task A_second_factor_ticket_never_opens_enrolment()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "enrol.hijack");
        await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));

        // The attacker knows only the password: the sign-in asks for the existing factor.
        using var b = new Browser(stack);
        await b.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        b.Location.Should().StartWith("/login/mfa?t=");
        var ticket = Uri.UnescapeDataString(b.Location!["/login/mfa?t=".Length..]);

        // BUG-091: the same ticket on the enrolment page adds nothing — no passkey options, no new authenticator app, no plain page.
        await b.GetAsync("/login/enrol?handler=PasskeyOptions&t=" + Uri.EscapeDataString(ticket));
        b.Status.Should().Be(HttpStatusCode.NotFound);
        await b.GetAsync("/login/enrol?t=" + Uri.EscapeDataString(ticket) + "&ui_locales=en");
        b.Status.Should().Be(HttpStatusCode.Redirect);
        b.Location.Should().Be("/login");
        await using var check = stack.WebScope();
        var methods = await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().MfaMethods.IgnoreQueryFilters()
            .Where(m => m.UserId == user.Id && m.DeletedAt == null && m.ConfirmedAt != null).Select(m => m.Type).ToListAsync();
        methods.Count(t => t == BlueID.Domain.MfaMethodType.Totp).Should().Be(1, "only the owner's authenticator app");
        methods.Should().NotContain(BlueID.Domain.MfaMethodType.Webauthn);
    }

    [Fact]
    public async Task A_confirmed_enrolment_leaves_no_attempt_counted()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "enrol.count");
        await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));
        await using var scope = stack.WebScope();
        var key = "mfa:u:" + user.Id.ToString("N");
        // BUG-119: the attempt reserved for the confirming code is cleared once it matched.
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Lockouts.AnyAsync(l => l.Key == key && l.Failures > 0)).Should().BeFalse();
    }

    [Fact]
    public async Task Parallel_wrong_codes_are_stopped_by_the_lock_instead_of_all_being_checked()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "totp.burst");
        var secret = await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(user.UserPrincipalName));
        var right = Phase3Tenant.NextCode(secret, 0);
        var wrong = right == "000000" ? "111111" : "000000";
        var results = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => Task.Run(async () =>
        {
            await using var scope = stack.WebScope();
            return (await scope.ServiceProvider.GetRequiredService<MfaService>().VerifyTotpAsync(user, wrong, default)).FailureCode;
        })));
        // BUG-092: five free tries, then the lock — a burst gets the same five checks as patient guessing.
        results.Count(e => e == "mfa_code_invalid").Should().BeLessThanOrEqualTo(5);
        results.Count(e => e == "mfa_locked").Should().BeGreaterThanOrEqualTo(25);
        await Phase3Tenant.ClearLimitsAsync(stack, user.Id);
    }
}
