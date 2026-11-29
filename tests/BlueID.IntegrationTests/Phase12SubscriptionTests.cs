using System.Diagnostics;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>docs/00 D37: subscriptions over time — trial end, warning mail, expiry takes licences away (and tells products), renewal gives them back.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12SubscriptionTests(StackFixture stack)
{
    private SampleProduct.ReceivedEvents Received => stack.Sample.Services.GetRequiredService<SampleProduct.ReceivedEvents>();

    [Fact]
    public async Task An_expired_subscription_takes_the_licence_away_tells_the_product_and_renewal_gives_it_back()
    {
        var slug = "subs" + Guid.NewGuid().ToString("N")[..8];
        Tenant tenant;
        User admin, person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            tenant = await w.CreateTenantAsync("Subscriptions Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
            admin = await w.CreateUserAsync(tenant.Id, new NewUser("admin@" + slug + ".test", "Org Admin"), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new NewUser("person@" + slug + ".test", "Licensed Person"), Actor.System, default);

            // A trial needs an end; this one ends in three days.
            (await FluentActions.Awaiting(() => w.SetSubscriptionAsync(tenant.Id, "sample.standard", 2, null, Actor.System, default, isTrial: true))
                .Should().ThrowAsync<BlueID.Application.Common.ValidationFailedException>()).Which.Errors.Should().Contain(e => e.Code == "subscription_trial_needs_end");
            await w.SetSubscriptionAsync(tenant.Id, "sample.standard", 2, DateTimeOffset.UtcNow.AddDays(3), Actor.System, default, isTrial: true);
            await w.AssignLicenseAsync(tenant.Id, person.Id, null, "sample.standard", Actor.System, default);
        }

        (await LicencesAsync(person)).Should().Equal("sample.standard");

        // Within two weeks of the end: one warning mail to the tenant's global administrator, not two.
        var monitor = stack.Web.Services.GetRequiredService<SubscriptionMonitor>();
        await monitor.RunOnceAsync(default);
        await monitor.RunOnceAsync(default);
        var mails = await stack.MailToAsync(admin.UserPrincipalName);
        mails.Count(m => m.Subject.Contains("trial", StringComparison.OrdinalIgnoreCase) && m.Subject.Contains("sample.standard", StringComparison.Ordinal))
            .Should().Be(1);

        // The end passes: the token stops carrying the SKU at once, the monitor marks it expired and tells the product.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Subscriptions.IgnoreQueryFilters()
                .Where(s => s.TenantId == tenant.Id && s.ProductSku == "sample.standard")
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ValidTo, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        (await LicencesAsync(person)).Should().BeEmpty("a licence counts only while its subscription is live");
        await monitor.RunOnceAsync(default);
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Subscriptions.IgnoreQueryFilters().AsNoTracking()
                .SingleAsync(s => s.TenantId == tenant.Id && s.ProductSku == "sample.standard")).Status.Should().Be(SubscriptionStatus.Expired);
        }

        var removed = await WaitForLicenceEventAsync(person.Id, "removed");
        removed.Payload.GetProperty("removed").EnumerateArray().Select(x => x.GetString()).Should().Equal("sample.standard");

        // Renewal: the same assignment counts again, and the product hears it.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
                .SetSubscriptionAsync(tenant.Id, "sample.standard", 2, DateTimeOffset.UtcNow.AddYears(1), Actor.System, default);
        }

        (await LicencesAsync(person)).Should().Equal("sample.standard");
        var added = await WaitForLicenceEventAsync(person.Id, "added");
        added.Payload.GetProperty("added").EnumerateArray().Select(x => x.GetString()).Should().Equal("sample.standard");
    }

    private async Task<IReadOnlyList<string>> LicencesAsync(User user)
    {
        await using var scope = stack.WebScope();
        var fresh = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == user.Id);
        return (await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.DirectoryClaims>().ForUserAsync(fresh, StackFixture.SampleApi, default)).Licenses;
    }

    private async Task<BlueID.AspNetCore.BlueIdEvent> WaitForLicenceEventAsync(Guid subject, string side)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(15))
        {
            if (Received.All.FirstOrDefault(e => e.SubjectId == subject.ToString("D") && e.Type == "user.license_changed" &&
                                                 e.Payload.TryGetProperty(side, out var list) && list.GetArrayLength() > 0) is { } found)
            {
                return found;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"user.license_changed ({side}) for {subject} did not reach the sample product");
    }
}
