using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.20 (docs/05 7.2, 8.4, 8.5, 10): delta of the organisation-unit tree; named limits of a product's SKUs.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract120Tests(StackFixture stack)
{
    [Fact]
    public async Task The_unit_tree_has_a_delta_like_people_and_groups()
    {
        var world = new DirectoryWorld(stack);
        await world.TenantAsync();
        var token = await world.AppTokenAsync();
        async Task<JsonElement> RoundAsync(string? deltaToken)
        {
            var path = "/directory/v1/orgUnits/delta" + (deltaToken is null ? "" : "?deltaToken=" + Uri.EscapeDataString(deltaToken));
            var items = new List<JsonElement>();
            while (true)
            {
                var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, path);
                status.Should().Be(HttpStatusCode.OK, body.ToString());
                var data = body.GetProperty("data");
                items.AddRange(data.GetProperty("items").EnumerateArray().Select(i => i.Clone()));
                if (data.TryGetProperty("nextCursor", out var c) && c.ValueKind == JsonValueKind.String)
                {
                    path = "/directory/v1/orgUnits/delta?cursor=" + Uri.EscapeDataString(c.GetString()!);
                    continue;
                }

                return JsonSerializer.SerializeToElement(new { items, deltaToken = data.GetProperty("deltaToken").GetString() });
            }
        }

        var name = "Delta unit " + Guid.NewGuid().ToString("N")[..6];
        var kept = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, name, null, Actor.System, default));
        var gone = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, name + " gone", kept.Id, Actor.System, default));
        var first = await RoundAsync(null);
        first.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()).Should().Contain([kept.Id.ToString("D"), gone.Id.ToString("D")]);

        await world.WriterAsync((w, t) => w.UpdateOrgUnitAsync(t, kept.Id, name + " renamed", null, false, Actor.System, default));
        await world.WriterAsync(async (w, t) => await w.DeleteOrgUnitAsync(t, gone.Id, Actor.System, default));
        var added = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, name + " new", kept.Id, Actor.System, default));
        var next = await RoundAsync(first.GetProperty("deltaToken").GetString());
        var byId = next.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("id").GetString()!);
        byId.Should().HaveCount(3, "only what changed since the last round, each once");
        byId[kept.Id.ToString("D")].GetProperty("name").GetString().Should().Be(name + " renamed");
        byId[added.Id.ToString("D")].GetProperty("parentId").GetString().Should().Be(kept.Id.ToString("D"));
        byId[gone.Id.ToString("D")].GetProperty("@removed").GetProperty("reason").GetString().Should().Be("deleted");

        // A token of another kind is not taken for this one.
        var users = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users/delta?top=999");
        var usersToken = users.Body.GetProperty("data").TryGetProperty("deltaToken", out var ut) ? ut.GetString() : null;
        if (usersToken is not null)
        {
            (await world.CallAsync(token, HttpMethod.Get, "/directory/v1/orgUnits/delta?deltaToken=" + Uri.EscapeDataString(usersToken))).Body
                .GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("delta_token_invalid");
        }
    }

    [Fact]
    public async Task A_products_sku_limits_reach_it_with_the_tenants_overrides()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var tenant = await NewTenantAsync();

        // Defaults declared with the product (BID_PRODUCT_CLIENTS_FILE skuLimits) apply to every subscription of the SKU.
        var set = await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard", new { seats = 20 });
        set.Status.Should().Be(HttpStatusCode.OK, set.Body.ToString());
        Limits(set.Body.GetProperty("data")).Should().BeEquivalentTo(new Dictionary<string, long> { ["storageBytesPerSeat"] = 1_000, ["sitesPerTenant"] = 7 });
        (await LimitsAtProductAsync(tenant)).Should().BeEquivalentTo(new Dictionary<string, long> { ["storageBytesPerSeat"] = 1_000, ["sitesPerTenant"] = 7 });

        // The operator overrides one name for this tenant; the others stay the product's.
        var over = await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard",
            new { seats = 20, limits = new Dictionary<string, long> { ["storageBytesPerSeat"] = 5_000 } });
        over.Status.Should().Be(HttpStatusCode.OK, over.Body.ToString());
        (await LimitsAtProductAsync(tenant)).Should().BeEquivalentTo(new Dictionary<string, long> { ["storageBytesPerSeat"] = 5_000, ["sitesPerTenant"] = 7 });
        await using (var scope = stack.WebScope())
        {
            var payload = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Outbox.IgnoreQueryFilters().AsNoTracking()
                .Where(e => e.TenantId == tenant && e.EventType == "tenant.subscription_changed").OrderByDescending(e => e.Id).Select(e => e.Payload).FirstAsync();
            JsonDocument.Parse(payload).RootElement.GetProperty("limits").GetProperty("storageBytesPerSeat").GetInt64().Should().Be(5_000);
        }

        // Seats only (no limits in the body) keep the override; {} goes back to the defaults.
        await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard", new { seats = 30 });
        (await LimitsAtProductAsync(tenant))["storageBytesPerSeat"].Should().Be(5_000);
        await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard", new { seats = 30, limits = new { } });
        (await LimitsAtProductAsync(tenant))["storageBytesPerSeat"].Should().Be(1_000);

        var bad = await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard",
            new { seats = 30, limits = new Dictionary<string, long> { ["Bad Name"] = 1 } });
        bad.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("subscription_limits_invalid");
        var negative = await stack.ApiAsync(op, HttpMethod.Put, $"/admin/v1/platform/tenants/{tenant}/subscriptions/drive.standard",
            new { seats = 30, limits = new Dictionary<string, long> { ["storageBytesPerSeat"] = -1 } });
        negative.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("subscription_limits_invalid");
    }

    private static Dictionary<string, long> Limits(JsonElement e) =>
        e.GetProperty("limits").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt64());

    private async Task<Dictionary<string, long>> LimitsAtProductAsync(Guid tenant)
    {
        var t = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(stack.DriveKey), ["scope"] = "internal.tenants.read",
            ["resource"] = StackFixture.Issuer.TrimEnd('/') + "/directory", ["client_id"] = "bluedrive",
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/tenants?top=1000");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", t.AccessToken);
        var root = JsonDocument.Parse(await (await api.SendAsync(req)).Content.ReadAsStringAsync()).RootElement;
        var entry = root.GetProperty("data").GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == tenant.ToString("D"));
        return Limits(entry.GetProperty("subscriptions").EnumerateArray().Single(s => s.GetProperty("sku").GetString() == "drive.standard"));
    }

    private async Task<Guid> NewTenantAsync()
    {
        var slug = "limits" + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
        return t.Id;
    }

    internal static string Assertion(RSA key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "bluedrive", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = "bluedrive", ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = "drive-test" }, SecurityAlgorithms.RsaSha256),
    });
}
