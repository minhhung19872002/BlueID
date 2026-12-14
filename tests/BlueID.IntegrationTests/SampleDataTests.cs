using BlueID.Application.Directory;
using BlueID.Application.Seeding;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Tests.Shared;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 9 sample data (BUG-138): distribution group, guest, a person with a passkey (Development only).</summary>
[Collection(StackCollection.Name)]
public sealed class SampleDataTests(StackFixture stack)
{
    [Fact]
    public async Task Sample_extras_add_a_distribution_group_a_guest_and_in_development_a_passkey_person_once()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var en = "sen" + tag;
        var vi = "svi" + tag;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            foreach (var (slug, locale) in new[] { (en, "en"), (vi, "vi") })
            {
                var t = await w.CreateTenantAsync("Sample " + slug, slug, TenantType.Customer, locale, "UTC", Actor.System, default);
                await w.AddDomainAsync(t.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
                await w.CreateUserAsync(t.Id, new NewUser($"admin@{slug}.test", "Admin " + slug), Actor.System, default);
                await w.CreateUserAsync(t.Id, new NewUser($"ana.member@{slug}.test", "Ana Member"), Actor.System, default);
            }
        }

        async Task SeedAsync(bool development)
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<SampleDataSeeder>().SeedSampleExtrasAsync([en, vi], development, default);
        }

        // Outside Development the passkey (its key is public) is never created.
        await SeedAsync(development: false);
        await SeedAsync(development: true);
        await SeedAsync(development: true);

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            foreach (var slug in new[] { en, vi })
            {
                var tid = (await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Slug == slug)).Id;
                (await db.Groups.IgnoreQueryFilters().CountAsync(g => g.TenantId == tid && g.Type == GroupType.Distribution && g.DeletedAt == null)).Should().Be(1);
                var guests = await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tid && u.AccountType == AccountType.Guest && u.DeletedAt == null).ToListAsync();
                guests.Should().ContainSingle();
                guests[0].HomeTenantId.Should().NotBeNull().And.NotBe(tid, "the guest comes from the other sample tenant");
            }

            (await db.Users.IgnoreQueryFilters().CountAsync(u => u.UserPrincipalName == $"passkey.sample@{en}.test")).Should().Be(1);
            (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == $"passkey.sample@{vi}.test")).Should().BeFalse("English tenant only");
        }

        // The sample passkey signs in, from the key the label gives (as a browser check would hold it).
        var person = await stack.WebScope().ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters()
            .SingleAsync(u => u.UserPrincipalName == $"passkey.sample@{en}.test");
        using var key = new SoftAuthenticator(SampleDataSeeder.SamplePasskeyKey()) { CredentialId = SampleDataSeeder.SamplePasskeyCredentialId() };
        using var b = new Browser(stack);
        await b.GetAsync("/login?ui_locales=en");
        var o = await b.GetJsonAsync("/login?handler=PasskeyOptions");
        var (cd, ad, sig) = key.Assert("id.test", "http://id.test", SoftAuthenticator.ChallengeOf(o.GetProperty("publicKey")), counter: 1);
        await b.PostAsync("/login?handler=Passkey&ui_locales=en", ("State", o.GetProperty("state").GetString()),
            ("Credential", key.AssertionJson(cd, ad, sig, person.Id.ToByteArray(bigEndian: true))));
        b.Session.Should().NotBeNull(b.Html);
    }
}
