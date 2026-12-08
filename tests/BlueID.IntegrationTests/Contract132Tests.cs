using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.32 (BlueAdmin B-27, docs/05 3.5, 9; docs/00 D72): the admin center's built-in exchange also gives the delegated
/// <c>/directory/v1</c> scopes for its own applications' tokens; the person's roles still decide what a write may do.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract132Tests(StackFixture stack)
{
    private const string Cli = "blueadmin-cli";
    private const string AdminClient = "blueadmin";
    private const string Drive = "https://api.drive.test";
    private readonly DirectoryWorld world = new(stack);
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task A_script_reads_and_writes_the_directory_as_its_administrator()
    {
        await world.TenantAsync();
        var target = await world.UserAsync("b27." + Guid.NewGuid().ToString("N")[..8]);
        var cli = await CliTokenAsync(DirectoryWorld.Admin);
        cli.Status.Should().Be(HttpStatusCode.OK, cli.Body.ToString());

        var read = await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "directory.read");
        read.Status.Should().Be(HttpStatusCode.OK, read.Body.ToString());
        var claims = Payload(read.AccessToken!);
        claims.GetProperty("scp").GetString().Should().Be("directory.read");
        claims.GetProperty("act").GetProperty("client_id").GetString().Should().Be(AdminClient);
        (await world.CallAsync(read.AccessToken!, HttpMethod.Get, "/directory/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK);
        (await world.CallAsync(read.AccessToken!, HttpMethod.Patch, "/directory/v1/users/" + target.Id, new { jobTitle = "Read only" }))
            .Status.Should().Be(HttpStatusCode.Forbidden, "directory.read writes nothing");

        var write = await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "directory.readwrite");
        write.Status.Should().Be(HttpStatusCode.OK, write.Body.ToString());
        var current = await world.CallAsync(write.AccessToken!, HttpMethod.Get, "/directory/v1/users/" + target.Id);
        current.Status.Should().Be(HttpStatusCode.OK, current.Body.ToString());
        var patched = await world.CallAsync(write.AccessToken!, HttpMethod.Patch, "/directory/v1/users/" + target.Id, new { jobTitle = "Scripted" },
            current.Response.Headers.ETag!.ToString());
        patched.Status.Should().Be(HttpStatusCode.OK, patched.Body.ToString());
        patched.Body.GetProperty("data").GetProperty("jobTitle").GetString().Should().Be("Scripted");

        // The 1.31 scopes still come the same way, one token per audience use.
        (await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "admin.read")).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task The_persons_roles_decide_and_no_other_product_gets_the_directory_scopes_this_way()
    {
        await world.TenantAsync();
        var member = await world.UserAsync("b27m." + Guid.NewGuid().ToString("N")[..8]);
        var target = await world.UserAsync("b27t." + Guid.NewGuid().ToString("N")[..8]);
        var cli = await CliTokenAsync(member.UserPrincipalName);
        cli.Status.Should().Be(HttpStatusCode.OK, cli.Body.ToString());

        // A person without an administrator role gets the token, and the directory refuses the write.
        var write = await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "directory.readwrite");
        write.Status.Should().Be(HttpStatusCode.OK, write.Body.ToString());
        (await world.CallAsync(write.AccessToken!, HttpMethod.Patch, "/directory/v1/users/" + target.Id, new { jobTitle = "Not mine" }))
            .Status.Should().Be(HttpStatusCode.Forbidden);

        // Still not the tenant-wide application scopes.
        (await ExchangeAsync(cli.AccessToken!, DirectoryWorld.DirectoryResource, "directory.readwrite.all")).Status.Should().Be(HttpStatusCode.BadRequest);

        // Another product holding the CLI token: refused.
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.TokenExchange, ["client_id"] = "bluedrive",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey, "bluedrive", "drive-test"),
            ["subject_token"] = cli.AccessToken!, ["subject_token_type"] = OpenIddictConstants.TokenTypeIdentifiers.AccessToken,
            ["resource"] = DirectoryWorld.DirectoryResource, ["scope"] = "directory.read",
        };
        (await oauth.TokenAsync(form)).Status.Should().NotBe(HttpStatusCode.OK);

        // The admin center exchanging a person's ordinary product token (not one of its own applications): no directory scope.
        var desktop = await DriveDesktopTokenAsync(DirectoryWorld.Admin);
        (await ExchangeAsync(desktop, DirectoryWorld.DirectoryResource, "directory.read")).Status.Should().NotBe(HttpStatusCode.OK);
    }

    // ---- helpers (as Contract131Tests) -----------------------------------------------------------------------------------------------------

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
