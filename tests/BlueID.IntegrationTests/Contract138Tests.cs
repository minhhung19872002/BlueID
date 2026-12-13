using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.38 (BlueAdmin B-31, docs/05 3.5, 9; docs/00 D79): every Blue product's application exchanges its person's token for a
/// <c>launcher.read</c> token of the admin center (custom tiles of the app launcher) — no platform rule, no consent. Nothing else of the admin
/// center comes this way, and no other application gets the scope. Guests: <c>Phase6GuestTests.Launcher</c>.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract138Tests(StackFixture stack)
{
    internal const string Drive = "https://api.drive.test";
    private readonly DirectoryWorld world = new(stack);
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task A_product_exchanges_its_persons_token_for_the_admin_centers_launcher_scope()
    {
        var tenant = await world.TenantAsync();
        var member = await world.UserAsync("b31." + Guid.NewGuid().ToString("N")[..8]);
        var desktop = await DriveDesktopTokenAsync(oauth, await stack.CookieOfAsync(member.UserPrincipalName));

        var asked = await ExchangeAsync(oauth, stack, desktop, "launcher.read");
        asked.Status.Should().Be(HttpStatusCode.OK, asked.Body.ToString());
        asked.Body.TryGetProperty("refresh_token", out _).Should().BeFalse();
        var claims = Payload(asked.AccessToken!);
        claims.GetProperty("aud").GetString().Should().Be(StackFixture.AdminCenterResource);
        claims.GetProperty("scp").GetString().Should().Be("launcher.read");
        claims.GetProperty("sub").GetString().Should().Be(member.Id.ToString("D"));
        claims.GetProperty("tid").GetString().Should().Be(tenant.ToString("D"));
        claims.GetProperty("acct").GetString().Should().Be("member");
        claims.GetProperty("act").GetProperty("client_id").GetString().Should().Be("bluedrive");
        (claims.GetProperty("exp").GetInt64() - DateTimeOffset.UtcNow.ToUnixTimeSeconds()).Should().BeLessThanOrEqualTo(15 * 60);

        // Without scope: the one scope there is.
        var bare = await ExchangeAsync(oauth, stack, desktop, null);
        bare.Status.Should().Be(HttpStatusCode.OK, bare.Body.ToString());
        Payload(bare.AccessToken!).GetProperty("scp").GetString().Should().Be("launcher.read");
    }

    [Fact]
    public async Task Nothing_else_of_the_admin_center_comes_this_way_and_no_rule_or_tenant_app_gets_the_scope()
    {
        await world.TenantAsync();
        var member = await world.UserAsync("b31n." + Guid.NewGuid().ToString("N")[..8]);
        var desktop = await DriveDesktopTokenAsync(oauth, await stack.CookieOfAsync(member.UserPrincipalName));

        var center = await ExchangeAsync(oauth, stack, desktop, "admin.center");
        center.Status.Should().Be(HttpStatusCode.BadRequest);
        center.Body.GetProperty("error").GetString().Should().Be("invalid_scope");

        // A platform exchange rule cannot hand it out either: the built-in exchange is the only way.
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var rule = await stack.ApiAsync(op, HttpMethod.Put, "/admin/v1/platform/exchange-rules",
            new { from = Drive, to = StackFixture.AdminCenterResource, scopes = new[] { "launcher.read" } });
        rule.Status.Should().NotBe(HttpStatusCode.OK, rule.Body.ToString());
        rule.Body.ToString().Should().Contain("scope_product_only");

        // An organisation's application never asks for it.
        var app = await stack.ApiAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), HttpMethod.Post, "/admin/v1/applications",
            new { name = "Launcher reader", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid", "launcher.read" } });
        app.Status.Should().NotBe(HttpStatusCode.Created, app.Body.ToString());
        app.Body.ToString().Should().Contain("scope_product_only");
    }

    // ---- helpers (shared with Phase6GuestTests.Launcher) -------------------------------------------------------------------------------------

    internal static async Task<string> DriveDesktopTokenAsync(OAuthHelper oauth, string cookie)
    {
        var (verifier, challenge) = OAuthHelper.Pkce();
        const string redirect = "http://127.0.0.1:53817/oauth/callback";
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive-desktop", "openid drive.read", Drive, challenge, redirect: redirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = redirect,
            ["client_id"] = "bluedrive-desktop", ["code_verifier"] = verifier, ["resource"] = Drive,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        return tokens.AccessToken!;
    }

    internal static Task<TokenResult> ExchangeAsync(OAuthHelper oauth, StackFixture stack, string subject, string? scope)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.TokenExchange, ["client_id"] = "bluedrive",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey, "bluedrive", "drive-test"),
            ["subject_token"] = subject, ["subject_token_type"] = OpenIddictConstants.TokenTypeIdentifiers.AccessToken,
            ["resource"] = StackFixture.AdminCenterResource,
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        return oauth.TokenAsync(form);
    }

    private static JsonElement Payload(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement.Clone();

    private static string Assertion(RSA key, string client, string kid) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
    });
}
