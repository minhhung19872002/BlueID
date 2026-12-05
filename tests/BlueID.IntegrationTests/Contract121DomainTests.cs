using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.21, BlueMail R9 (docs/00 D53): which services a domain carries.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract121DomainTests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private Task<List<string>> PayloadsAsync(Guid tenant, string type) =>
        world.DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == tenant && e.EventType == type).OrderBy(e => e.Id).Select(e => e.Payload).ToListAsync());

    private static string[] Services(JsonElement domain) => [.. domain.GetProperty("supportedServices").EnumerateArray().Select(s => s.GetString()!)];

    [Fact]
    public async Task Domains_say_whether_they_carry_mail_in_the_api_and_the_events()
    {
        var tenant = await world.TenantAsync();
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);

        // A verified domain added without a choice carries mail (as every domain before 1.21); its event says so.
        await world.WriterAsync((w, t) => w.AddDomainAsync(t, "mail.c121.test", verified: true, isDefault: false, Actor.System, default));
        (await PayloadsAsync(tenant, "tenant.domain_verified")).Select(p => JsonDocument.Parse(p).RootElement)
            .Should().Contain(p => p.GetProperty("domain").GetString() == "mail.c121.test" && Services(p).SequenceEqual(new[] { "email" }));

        // The administrator adds a sign-in-only domain.
        var (added, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/domains", new { domain = "partner.c121.test", supportedServices = Array.Empty<string>() });
        added.Should().Be(HttpStatusCode.OK, body.ToString());
        Services(body.GetProperty("data")).Should().BeEmpty();

        // Unknown services are refused; values are cleaned (case, duplicates).
        var mailId = (await world.DbAsync(db => db.Domains.IgnoreQueryFilters().Where(d => d.Domain == "mail.c121.test").Select(d => d.Id).SingleAsync())).ToString();
        var (bad, err) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/domains/{mailId}", new { supportedServices = new[] { "email", "fax" } });
        bad.Should().Be(HttpStatusCode.BadRequest, err.ToString());
        err.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("domain_service_invalid");
        var (same, sameBody) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/domains/{mailId}", new { supportedServices = new[] { "EMAIL", "email" } });
        same.Should().Be(HttpStatusCode.OK, sameBody.ToString());
        Services(sameBody.GetProperty("data")).Should().Equal("email");
        (await PayloadsAsync(tenant, "tenant.domain_updated")).Should().BeEmpty("nothing changed");

        // Turning mail off for a verified domain is an event for the products.
        var (off, offBody) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/domains/{mailId}", new { supportedServices = Array.Empty<string>() });
        off.Should().Be(HttpStatusCode.OK, offBody.ToString());
        var updated = (await PayloadsAsync(tenant, "tenant.domain_updated")).Select(p => JsonDocument.Parse(p).RootElement).ToList();
        updated.Should().ContainSingle();
        updated[0].GetProperty("domain").GetString().Should().Be("mail.c121.test");
        Services(updated[0]).Should().BeEmpty();

        // An unverified domain changes silently (products never saw it).
        var partnerId = body.GetProperty("data").GetProperty("id").GetString();
        (await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/domains/{partnerId}", new { supportedServices = new[] { "email" } })).Status.Should().Be(HttpStatusCode.OK);
        (await PayloadsAsync(tenant, "tenant.domain_updated")).Should().HaveCount(1);

        // The directory API shows the field for verified domains.
        var token = await world.AppTokenAsync();
        var (listed, domains, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/domains");
        listed.Should().Be(HttpStatusCode.OK, domains.ToString());
        var byName = domains.GetProperty("data").EnumerateArray().ToDictionary(d => d.GetProperty("name").GetString()!, Services);
        byName["mail.c121.test"].Should().BeEmpty();
        byName[DirectoryWorld.Domain].Should().Equal("email");
        byName.Should().NotContainKey("partner.c121.test");

        // Cleanup: another test of this tenant lists its domains.
        await world.WriterAsync(async (w, t) =>
        {
            foreach (var id in new[] { mailId, partnerId! })
            {
                await w.RemoveDomainAsync(t, Guid.Parse(id), Actor.System, default);
            }
        });
    }
}
