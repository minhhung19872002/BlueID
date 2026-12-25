using BlueID.Application.Seeding;

namespace BlueID.UnitTests;

/// <summary>BID_PRODUCT_CLIENTS_FILE (docs/00 D36): a wrong file stops the start with the reason instead of seeding half of it.</summary>
public sealed class ProductClientsTests : IDisposable
{
    private const string PublicJwks = """{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"k1","n":"sC1VEJ3MOmDS6TNZ","e":"AQAB"}]}""";
    private readonly string _dir = Directory.CreateTempSubdirectory("bid-products-").FullName;

    [Fact]
    public void A_valid_file_is_read_with_jwks_from_a_neighbouring_file()
    {
        File.WriteAllText(Path.Combine(_dir, "drive.jwks.json"), PublicJwks);
        var clients = ProductClient.Load(allowPlainHttp: true, path: Write("""
            [{ "clientId": "bluedrive", "name": "BlueDrive", "resource": "https://api.drive.example.com",
               "redirectUris": ["https://drive.example.com/signin-oidc"], "jwksFile": "drive.jwks.json",
               "backchannelLogoutUri": "https://drive.example.com/blueid/backchannel-logout",
               "eventEndpoint": "https://api.drive.example.com/blueid/events", "eventTypes": ["user.*", "group.member_added"] }]
            """));
        clients.Should().ContainSingle();
        clients[0].Jwks!.Keys.Should().ContainSingle(k => k.Kid == "k1");
        clients[0].PostLogoutRedirectUris.Should().BeEmpty();
        clients[0].EventTypes.Should().Equal("user.*", "group.member_added");
    }

    [Fact]
    public void A_public_client_with_the_device_grant_needs_no_redirect_and_a_confidential_one_cannot_have_it()
    {
        var clients = ProductClient.Load(allowPlainHttp: false, path: Write("""
            [{ "type": "public", "clientId": "blueadmin-cli", "name": "BlueAdmin CLI", "resource": "https://api.admin.example.com", "deviceCode": true }]
            """));
        clients.Should().ContainSingle().Which.DeviceCode.Should().BeTrue();
        clients[0].RedirectUris.Should().BeEmpty();
        ((Action)(() => ProductClient.Load(allowPlainHttp: false, path: Write("""
            [{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "deviceCode": true }]
            """.Replace("KEYS", PublicJwks, StringComparison.Ordinal))))).Should().Throw<InvalidOperationException>().WithMessage("*\"deviceCode\" is for public clients*");
    }

    [Theory]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x" }]""", "exactly one of")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": {"keys":[]} }]""", "public keys only")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": {"keys":[{"kty":"RSA","n":"AQ","e":"AQAB","d":"AQ","p":"AQ","q":"AQ"}]} }]""", "public keys only")]
    [InlineData("""[{ "clientId": "x", "resource": "https://api.x", "jwks": KEYS }]""", "\"name\" is required")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "redirectUris": ["javascript:alert(1)"] }]""", "invalid URI")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "clientSecret": "s" }]""", "not a valid list")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "eventTypes": ["user*"] }]""", "invalid event type")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "eventTypes": ["*"] }]""", "invalid event type")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "accessTokenMinutes": 120 }]""", "token lifetimes")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "refreshTokenDays": 0 }]""", "token lifetimes")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "launchTiles": [{ "name": "X", "sku": "x.y", "url": "https://x.example/{slug}" }] }]""", "invalid launchTiles")]
    [InlineData("""[{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS }, { "clientId": "x", "name": "Y", "resource": "https://api.y", "jwks": KEYS }]""", "appears twice")]
    public void A_wrong_file_is_refused_with_the_reason(string json, string reason) =>
        ((Action)(() => ProductClient.Load(allowPlainHttp: true, path: Write(json.Replace("KEYS", PublicJwks, StringComparison.Ordinal)))))
            .Should().Throw<InvalidOperationException>().WithMessage("*" + reason + "*");

    [Fact]
    public void Production_takes_https_uris_only()
    {
        var file = Write("""
            [{ "clientId": "x", "name": "X", "resource": "https://api.x", "jwks": KEYS, "eventEndpoint": "http://x.example.com/blueid/events" }]
            """.Replace("KEYS", PublicJwks, StringComparison.Ordinal));
        ProductClient.Load(file, allowPlainHttp: true).Should().ContainSingle();
        ((Action)(() => ProductClient.Load(file, allowPlainHttp: false))).Should().Throw<InvalidOperationException>().WithMessage("*https)*");
    }

    [Fact]
    public void A_product_has_one_confidential_client_and_any_number_of_public_ones()
    {
        var clients = ProductClient.Load(allowPlainHttp: false, path: Write("""
            [{ "clientId": "bluedrive", "name": "BlueDrive", "resource": "https://api.drive.example.com", "jwks": KEYS, "publicClientRefreshTokenDays": 60,
               "tenantStatusBaseUrl": "https://drive-internal.example.com" },
             { "type": "public", "clientId": "bluedrive-desktop", "name": "BlueDrive desktop", "resource": "https://api.drive.example.com",
               "redirectUris": ["http://127.0.0.1/oauth/callback", "http://[::1]/oauth/callback"] },
             { "type": "public", "clientId": "bluedrive-mobile", "name": "BlueDrive mobile", "resource": "https://api.drive.example.com",
               "redirectUris": ["vn.bluestar.bluedrive:/oauth", "https://drive.example.com/app/oauth"] }]
            """.Replace("KEYS", PublicJwks, StringComparison.Ordinal)));
        clients.Select(c => (c.ClientId, c.Public)).Should().Equal(("bluedrive", false), ("bluedrive-desktop", true), ("bluedrive-mobile", true));
        clients[0].PublicClientRefreshTokenDays.Should().Be(60);
        clients[0].TenantStatusBaseUrl.Should().Be("https://drive-internal.example.com");
        clients[1].Jwks.Should().BeNull();
        // D46: ES256 unless the file says otherwise.
        clients.Should().OnlyContain(c => c.TokenSigningAlgorithm == "ES256");
    }

    // Contract 1.19: what a public (desktop, mobile) client may not carry or register.
    [Theory]
    [InlineData("""{ "jwks": KEYS }""", "\"jwks\" is not allowed")]
    [InlineData("""{ "eventEndpoint": "https://api.x/blueid/events" }""", "\"eventEndpoint\" is not allowed")]
    [InlineData("""{ "backchannelLogoutUri": "https://x/bc" }""", "\"backchannelLogoutUri\" is not allowed")]
    [InlineData("""{ "refreshTokenDays": 30 }""", "\"refreshTokenDays\" is not allowed")]
    [InlineData("""{ "publicClientRefreshTokenDays": 30 }""", "\"publicClientRefreshTokenDays\" is not allowed")]
    [InlineData("""{ "tenantStatusBaseUrl": "https://x.example.com" }""", "\"tenantStatusBaseUrl\" is not allowed")]
    [InlineData("""{ "skuLimits": { "x.standard": { "storageBytesPerSeat": 1 } } }""", "\"skuLimits\" is not allowed")]
    [InlineData("""{ }""", "at least one redirect URI")]
    [InlineData("""{ "redirectUris": ["http://localhost:8080/cb"] }""", "invalid redirect URI")]
    [InlineData("""{ "redirectUris": ["http://app.example.com/cb"] }""", "invalid redirect URI")]
    [InlineData("""{ "redirectUris": ["myapp:/cb"] }""", "invalid redirect URI")]
    [InlineData("""{ "redirectUris": ["javascript:alert(1)"] }""", "invalid redirect URI")]
    [InlineData("""{ "redirectUris": ["vn.example.app:/cb#frag"] }""", "invalid redirect URI")]
    [InlineData("""{ "redirectUris": ["https://user@app.example.com/cb"] }""", "invalid redirect URI")]
    [InlineData("""{ "type": "spa", "redirectUris": ["https://app.example.com/cb"] }""", "\"confidential\" or \"public\"")]
    public void A_wrong_public_client_is_refused_with_the_reason(string extra, string reason)
    {
        var entry = System.Text.Json.Nodes.JsonNode.Parse("""{ "type": "public", "clientId": "x-app", "name": "X app", "resource": "https://api.x" }""")!.AsObject();
        foreach (var (k, v) in System.Text.Json.Nodes.JsonNode.Parse(extra.Replace("KEYS", PublicJwks, StringComparison.Ordinal))!.AsObject())
        {
            entry[k] = v?.DeepClone();
        }

        ((Action)(() => ProductClient.Load(allowPlainHttp: false, path: Write("[" + entry.ToJsonString() + "]"))))
            .Should().Throw<InvalidOperationException>().WithMessage("*" + reason + "*");
    }

    [Fact]
    public void A_product_application_keeps_RS256_when_the_file_asks_for_it()
    {
        var clients = ProductClient.Load(allowPlainHttp: false, path: Write("""
            [{ "clientId": "legacy", "name": "Legacy", "resource": "https://api.legacy.example.com", "jwks": KEYS, "tokenSigningAlgorithm": "RS256" }]
            """.Replace("KEYS", PublicJwks, StringComparison.Ordinal)));
        clients.Single().TokenSigningAlgorithm.Should().Be("RS256");
    }

    [Theory]
    [InlineData("""{ "drive.standard": { "Storage": 1 } }""", "not a limit name")]
    [InlineData("""{ "drive.standard": { "storage-bytes": 1 } }""", "not a limit name")]
    [InlineData("""{ "drive.standard": { "storageBytes": -1 } }""", "non-negative")]
    public void Sku_limits_with_bad_names_or_values_stop_the_start(string limits, string reason) =>
        ((Action)(() => ProductClient.Load(allowPlainHttp: false, path: Write(("""
            [{ "clientId": "d", "name": "D", "resource": "https://api.d.example.com", "jwks": KEYS, "skuLimits": LIMITS }]
            """).Replace("KEYS", PublicJwks, StringComparison.Ordinal).Replace("LIMITS", limits, StringComparison.Ordinal)))))
            .Should().Throw<InvalidOperationException>().WithMessage("*" + reason + "*");

    [Fact]
    public void Effective_limits_are_the_skus_defaults_with_the_subscriptions_names_replaced()
    {
        const string defaults = """{"drive.standard":{"storageBytesPerSeat":1000,"sitesPerTenant":7},"site.standard":{"x":1}}""";
        BlueID.Application.Directory.SkuLimits.Effective(defaults, "drive.standard", """{"storageBytesPerSeat":5000}""")
            .Should().BeEquivalentTo(new Dictionary<string, long> { ["storageBytesPerSeat"] = 5000, ["sitesPerTenant"] = 7 });
        BlueID.Application.Directory.SkuLimits.Effective(defaults, "other.standard", null).Should().BeEmpty();
        BlueID.Application.Directory.SkuLimits.Problem(Enumerable.Range(0, 21).ToDictionary(i => "n" + i, _ => 1L)).Should().Contain("at most 20");
    }

    [Fact]
    public void Two_confidential_clients_of_one_product_are_refused()
    {
        ((Action)(() => ProductClient.Load(allowPlainHttp: true, path: Write("""
            [{ "clientId": "a", "name": "A", "resource": "https://api.x", "jwks": KEYS }, { "clientId": "b", "name": "B", "resource": "https://api.x", "jwks": KEYS }]
            """.Replace("KEYS", PublicJwks, StringComparison.Ordinal))))).Should().Throw<InvalidOperationException>().WithMessage("*one confidential client per product*");
    }

    [Fact]
    public void A_public_client_takes_the_resources_public_refresh_lifetime_and_the_tenant_still_shortens_it()
    {
        var overrides = BlueID.Application.OAuth.TokenLifetimes.Overrides(null, 7, 60);
        BlueID.Application.OAuth.TokenLifetimes.From(null, null, overrides).Refresh.Should().Be(TimeSpan.FromDays(7));
        BlueID.Application.OAuth.TokenLifetimes.From(null, null, overrides, publicClient: true).Refresh.Should().Be(TimeSpan.FromDays(60));
        BlueID.Application.OAuth.TokenLifetimes.From(null, 20, overrides, publicClient: true).Refresh.Should().Be(TimeSpan.FromDays(20));
        // Without a public value the resource's refresh lifetime holds for public clients too.
        BlueID.Application.OAuth.TokenLifetimes.From(null, null, BlueID.Application.OAuth.TokenLifetimes.Overrides(null, 7), publicClient: true).Refresh
            .Should().Be(TimeSpan.FromDays(7));
        ((Action)(() => BlueID.Application.OAuth.TokenLifetimes.Overrides(null, null, 91))).Should().Throw<BlueID.Application.Common.ValidationFailedException>();
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Write(string json)
    {
        var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, json);
        return path;
    }
}
