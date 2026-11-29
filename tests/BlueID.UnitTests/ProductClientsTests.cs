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
        clients[0].Jwks.Keys.Should().ContainSingle(k => k.Kid == "k1");
        clients[0].PostLogoutRedirectUris.Should().BeEmpty();
        clients[0].EventTypes.Should().Equal("user.*", "group.member_added");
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

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Write(string json)
    {
        var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, json);
        return path;
    }
}
