using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.31 (BlueAdmin B-26, docs/05 3.5, 9; docs/00 D70): the admin center's command-line tool signs its administrator in with the device
/// grant (token for BlueAdmin's resource), and the admin center exchanges that token for /admin/v1 and the products' *.admin scopes.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract131Tests(StackFixture stack)
{
    private const string Cli = "blueadmin-cli";
    private const string AdminClient = "blueadmin";
    private const string Drive = "https://api.drive.test";
    private readonly DirectoryWorld world = new(stack);
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task A_script_signs_in_with_the_device_grant_and_the_admin_center_exchanges_its_token()
    {
        await world.TenantAsync();
        var cli = await CliTokenAsync(DirectoryWorld.Admin);
        cli.Status.Should().Be(HttpStatusCode.OK, cli.Body.ToString());
        cli.RefreshToken.Should().NotBeNull("offline_access: the script keeps working without a new device sign-in");
        var at = Payload(cli.AccessToken!);
        at.GetProperty("aud").ToString().Should().Contain(StackFixture.AdminCenterResource);
        at.GetProperty("scp").GetString().Should().Be("admin.center");

        // The CLI's token itself opens nothing of BlueID's administration.
        (await world.CallAsync(cli.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.Unauthorized);

        // The admin center exchanges it: /admin/v1 with the administrator's own roles; act names the admin center.
        var admin = await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "admin.readwrite");
        admin.Status.Should().Be(HttpStatusCode.OK, admin.Body.ToString());
        var exchanged = Payload(admin.AccessToken!);
        exchanged.GetProperty("sub").GetString().Should().Be(at.GetProperty("sub").GetString());
        exchanged.GetProperty("act").GetProperty("client_id").GetString().Should().Be(AdminClient);
        admin.RefreshToken.Should().BeNull("an exchange gives an access token only");
        (await world.CallAsync(admin.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK);

        // A product's *.admin scope, the same way.
        var drive = await ExchangeAsync(cli.AccessToken!, Drive, "drive.admin");
        drive.Status.Should().Be(HttpStatusCode.OK, drive.Body.ToString());
        Payload(drive.AccessToken!).GetProperty("scp").GetString().Should().Be("drive.admin");

        // Only reserved admin scopes come this way: the product's ordinary scopes still need a platform rule.
        (await ExchangeAsync(cli.AccessToken!, Drive, "drive.read")).Status.Should().Be(HttpStatusCode.BadRequest);

        // The refreshed CLI token is exchanged the same way.
        var refreshed = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = cli.RefreshToken!, ["client_id"] = Cli,
        });
        refreshed.Status.Should().Be(HttpStatusCode.OK, refreshed.Body.ToString());
        (await ExchangeAsync(refreshed.AccessToken!, DirectoryWorld.DirectoryResource, "admin.read")).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task No_other_product_gets_the_admin_scopes_and_the_cli_cannot_ask_for_them_itself()
    {
        await world.TenantAsync();
        var cli = await CliTokenAsync(DirectoryWorld.Admin);
        cli.Status.Should().Be(HttpStatusCode.OK, cli.Body.ToString());

        // Another product holding the token: not its audience.
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.TokenExchange, ["client_id"] = "bluedrive",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey, "bluedrive", "drive-test"),
            ["subject_token"] = cli.AccessToken!, ["subject_token_type"] = OpenIddictConstants.TokenTypeIdentifiers.AccessToken,
            ["resource"] = DirectoryWorld.DirectoryResource, ["scope"] = "admin.read",
        };
        (await oauth.TokenAsync(form)).Status.Should().NotBe(HttpStatusCode.OK);

        // The CLI asks for an admin scope directly: refused (only its product's own scopes).
        using var http = stack.Web.CreateClient();
        var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = Cli, ["scope"] = "openid admin.readwrite", ["resource"] = DirectoryWorld.DirectoryResource,
        }));
        res.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        // The admin center exchanging a token of a person's ordinary product sign-in (not one of its own applications) gets nothing.
        var desktop = await DriveDesktopTokenAsync(DirectoryWorld.Admin);
        (await ExchangeAsync(desktop, DirectoryWorld.DirectoryResource, "admin.read")).Status.Should().NotBe(HttpStatusCode.OK);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private async Task<TokenResult> CliTokenAsync(string upn)
    {
        using var http = stack.Web.CreateClient();
        var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = Cli, ["scope"] = "openid offline_access admin.center", ["resource"] = StackFixture.AdminCenterResource,
        }));
        var start = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.Clone();
        res.StatusCode.Should().Be(HttpStatusCode.OK, start.ToString());
        var userCode = start.GetProperty("user_code").GetString()!;
        using var browser = new Browser(stack);
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode));
        await browser.PasswordAsync(upn, StackFixture.UserPassword);
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode) + "&ui_locales=en");
        browser.Html.Should().Contain("BlueAdmin CLI");
        await browser.PostAsync("/device?ui_locales=en", ("user_code", userCode), ("decision", "allow"));
        browser.Location.Should().Be("/device?done=1");
        return await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.DeviceCode, ["device_code"] = start.GetProperty("device_code").GetString()!, ["client_id"] = Cli,
        });
    }

    private async Task<string> DriveDesktopTokenAsync(string upn)
    {
        var cookie = await stack.CookieOfAsync(upn);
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

    private Task<TokenResult> ExchangeAsync(string subject, string resource, string scope) => oauth.TokenAsync(new Dictionary<string, string>
    {
        ["grant_type"] = OpenIddictConstants.GrantTypes.TokenExchange, ["client_id"] = AdminClient,
        ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.AdminKey, AdminClient, "admin-test"),
        ["subject_token"] = subject, ["subject_token_type"] = OpenIddictConstants.TokenTypeIdentifiers.AccessToken,
        ["resource"] = resource, ["scope"] = scope,
    });

    private static JsonElement Payload(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement.Clone();

    private static string Assertion(RSA key, string client, string kid) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
    });
}
