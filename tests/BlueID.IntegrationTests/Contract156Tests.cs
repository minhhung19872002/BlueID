using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using AdminRoles = BlueID.Application.Security.AdminRoles;
using Certs = BlueID.IntegrationTests.CertificateSignInTests;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.56 (docs/05 5.3, 8.7, 13.30; docs/00 D134), R16 of BlueDrive: tokens say whether the browser runs on a device of the organisation.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract156Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/certificate-auth";
    private const string Authorities = "/admin/v1/certificate-authorities";
    private const string Drive = "https://api.drive.test";
    private const string Desktop = "http://127.0.0.1:53817/oauth/callback";
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task The_token_says_whether_the_browser_holds_a_certificate_of_the_device_authority()
    {
        await oauth.EnsureClientsAsync();
        using var root = Certs.Authority("CN=Machines", null, ec: false);
        using var machine = Certs.Leaf(root, null, "pc-17@machines.test");
        using var expired = Certs.Leaf(root, null, "pc-18@machines.test", notAfter: DateTimeOffset.UtcNow.AddMinutes(-5));
        using var elsewhere = Certs.Authority("CN=Elsewhere", null, ec: false);
        using var stranger = Certs.Leaf(elsewhere, null, "pc-17@machines.test");
        var w = await WorldAsync();

        // Off: nothing asked, nothing said.
        using (var b = await SignedInAsync(w))
        {
            Managed((await TokensAsync(b)).AccessToken!).Should().BeNull();
        }

        await EnableAsync(w, root);
        foreach (var (leaf, expected) in new[] { (machine, true), (null, false), (expired, false), (stranger, false) })
        {
            using var b = await SignedInAsync(w);
            // Never with prompt=none: a silent request gets a token that says nothing.
            Managed((await TokensAsync(b, ("prompt", "none"))).AccessToken!).Should().BeNull();
            await CheckAsync(b, leaf);
            var t = await TokensAsync(b);
            Managed(t.AccessToken!).Should().Be(expected);
            Managed(t.IdToken!).Should().Be(expected);
            Payload(t.AccessToken!).TryGetProperty("bid_sd", out _).Should().BeFalse("the mark is BlueID's own");
            var again = await oauth.RefreshAsync(t.RefreshToken!);
            Managed(again.AccessToken!).Should().Be(expected, "refreshes keep saying it");
        }
    }

    [Fact]
    public async Task A_changed_answer_reaches_the_next_token_and_an_unreadable_revocation_list_is_not_known()
    {
        await oauth.EnsureClientsAsync();
        using var root = Certs.Authority("CN=Machines", null, ec: true);
        using var machine = Certs.Leaf(root, null, "pc-1@machines.test");
        using var lost = Certs.Leaf(root, null, "pc-2@machines.test");
        var w = await WorldAsync();
        var authority = await EnableAsync(w, root, "http://pki.machines.test/root.crl");
        byte[]? list = null;
        stack.FederationTarget = new Answers(() => list);
        try
        {
            using var b = await SignedInAsync(w);
            await CheckAsync(b, machine);
            var t = await TokensAsync(b);
            Managed(t.AccessToken!).Should().BeNull("the list could not be had: not known, never true");

            list = Certs.Crl(root, lost);
            using var b2 = await SignedInAsync(w);
            await CheckAsync(b2, lost);
            Managed((await TokensAsync(b2)).AccessToken!).Should().BeFalse("revoked");

            using var b3 = await SignedInAsync(w);
            await CheckAsync(b3, machine);
            t = await TokensAsync(b3);
            Managed(t.AccessToken!).Should().BeTrue();

            // The answer is old: refreshes say nothing, and the next authorize request asks again.
            await SessionsAsync(w, s => s.ExecuteUpdateAsync(x => x.SetProperty(y => y.DeviceCheckedUntil, DateTimeOffset.UtcNow.AddMinutes(-1))));
            t = await oauth.RefreshAsync(t.RefreshToken!);
            Managed(t.AccessToken!).Should().BeNull();
            await CheckAsync(b3, machine);
            t = await oauth.RefreshAsync(t.RefreshToken!);
            Managed(t.AccessToken!).Should().BeTrue();

            // The authority is removed: not known from the next token on, and the check is off.
            (await stack.ApiAsync(w.Admin, HttpMethod.Delete, $"{Authorities}/{authority}")).Status.Should().Be(HttpStatusCode.OK);
            (await stack.ApiAsync(w.Admin, HttpMethod.Get, Policy)).Body.GetProperty("data").GetProperty("checkDevices").GetBoolean().Should().BeFalse();
            Managed((await oauth.RefreshAsync(t.RefreshToken!)).AccessToken!).Should().BeNull();
        }
        finally
        {
            stack.FederationTarget = null;
        }
    }

    [Fact]
    public async Task Another_browser_cannot_answer_and_an_answer_counts_once()
    {
        await oauth.EnsureClientsAsync();
        using var root = Certs.Authority("CN=Machines", null, ec: true);
        using var machine = Certs.Leaf(root, null, "pc-1@machines.test");
        var w = await WorldAsync();
        await EnableAsync(w, root);
        using var mine = await SignedInAsync(w);
        using var other = await SignedInAsync(w);
        var start = await StartAsync(mine);
        (await CertAuthAsync(start, machine, secret: null)).Status.Should().Be(HttpStatusCode.NotFound);
        (await CertAuthAsync(start, machine, host: "id.test")).Status.Should().Be(HttpStatusCode.NotFound, "only the certauth host sees certificates");
        var complete = (await CertAuthAsync(start, machine)).Location!;
        complete.Should().StartWith("http://id.test/login/device/complete?code=");
        await other.GetAsync(new Uri(complete).PathAndQuery);
        other.Location.Should().Be("/");
        await SessionsAsync(w, async s => (await s.AnyAsync(x => x.DeviceManaged != null)).Should().BeFalse());

        await mine.GetAsync(new Uri(complete).PathAndQuery);
        mine.Location.Should().StartWith("/connect/authorize?");
        await SessionsAsync(w, s => s.ExecuteUpdateAsync(x => x.SetProperty(y => y.DeviceManaged, (bool?)null)));
        await mine.GetAsync(new Uri(complete).PathAndQuery);
        mine.Location.Should().Be("/", "used");
        await SessionsAsync(w, async s => (await s.AnyAsync(x => x.DeviceManaged != null)).Should().BeFalse());
    }

    [Fact]
    public async Task Exchanged_tokens_say_what_the_subject_token_said_and_the_device_flow_says_nothing()
    {
        using var root = Certs.Authority("CN=Machines", null, ec: true);
        using var machine = Certs.Leaf(root, null, "pc-1@machines.test");
        var w = await WorldAsync();
        await EnableAsync(w, root);
        using var b = await SignedInAsync(w);
        var (verifier, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest("bluedrive-desktop", "openid drive.read", Drive, challenge, redirect: Desktop);
        await CheckAsync(b, machine, request);
        var a = await oauth.AuthorizeAsync(b.Session, request);
        var drive = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = Desktop,
            ["client_id"] = "bluedrive-desktop", ["code_verifier"] = verifier, ["resource"] = Drive,
        });
        Managed(drive.AccessToken!).Should().BeTrue();
        var exchanged = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.TokenExchange, ["client_id"] = "bluedrive",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey, "bluedrive", "drive-test"),
            ["subject_token"] = drive.AccessToken!, ["subject_token_type"] = OpenIddictConstants.TokenTypeIdentifiers.AccessToken,
            ["resource"] = DirectoryWorld.DirectoryResource, ["scope"] = "directory.guests.invite",
        });
        exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
        Managed(exchanged.AccessToken!).Should().BeTrue();

        // Approved in this very browser, but the tokens go to another machine.
        using var http = stack.Web.CreateClient();
        var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = "blueadmin-cli", ["scope"] = "openid offline_access admin.center", ["resource"] = StackFixture.AdminCenterResource,
        }));
        var start = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.Clone();
        res.StatusCode.Should().Be(HttpStatusCode.OK, start.ToString());
        var code = start.GetProperty("user_code").GetString()!;
        await b.GetAsync("/device?user_code=" + Uri.EscapeDataString(code));
        await b.PostAsync("/device", ("user_code", code), ("decision", "allow"));
        b.Location.Should().Be("/device?done=1", b.Html);
        var cli = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = OpenIddictConstants.GrantTypes.DeviceCode, ["device_code"] = start.GetProperty("device_code").GetString()!, ["client_id"] = "blueadmin-cli",
        });
        cli.Status.Should().Be(HttpStatusCode.OK, cli.Body.ToString());
        Managed(cli.AccessToken!).Should().BeNull();
        Managed((await oauth.RefreshAsync(cli.RefreshToken!, "blueadmin-cli")).AccessToken!).Should().BeNull();
    }

    [Fact]
    public async Task Authorities_are_for_people_or_for_devices_never_both()
    {
        using var people = Certs.Authority("CN=People", null, ec: true);
        using var machines = Certs.Authority("CN=Machines", null, ec: true);
        var w = await WorldAsync();
        Code(await PolicyAsync(w, new { enabled = false, userBinding = "UPN", multiFactor = false, checkDevices = true })).Should().Be("certificate_devices_no_root");
        await AddAsync(w, people, false, null);
        Code(await PolicyAsync(w, new { enabled = true, userBinding = "UPN", multiFactor = false, checkDevices = true })).Should().Be("certificate_devices_no_root");
        await AddAsync(w, machines, true, null);
        (await PolicyAsync(w, new { enabled = true, userBinding = "UPN", multiFactor = false, checkDevices = true })).Status.Should().Be(HttpStatusCode.OK);
        // An older administration page leaves the new field out: kept.
        (await PolicyAsync(w, new { enabled = true, userBinding = "UPN", multiFactor = false })).Body.GetProperty("data").GetProperty("checkDevices").GetBoolean().Should().BeTrue();

        // A certificate the device authority made out to a person signs nobody in; a person's certificate proves no device.
        var ann = "ann@" + w.Slug + ".test";
        using var forged = Certs.Leaf(machines, ann);
        using var card = Certs.Leaf(people, ann);
        await using var scope = stack.WebScope();
        var certificates = scope.ServiceProvider.GetRequiredService<CertificateSignIn>();
        var ticket = new CertificateSignIn.Ticket(ann, w.Tenant, "/", "n", "en");
        (await certificates.VerifyAsync(ticket, Convert.ToBase64String(forged.RawData), default)).Error.Should().Be("certificate_untrusted");
        (await certificates.VerifyAsync(ticket, Convert.ToBase64String(card.RawData), default)).Error.Should().BeNull();
        (await certificates.VerifyDeviceAsync(w.Tenant, Convert.ToBase64String(card.RawData), default)).Managed.Should().BeFalse();
        (await certificates.VerifyDeviceAsync(w.Tenant, Convert.ToBase64String(forged.RawData), default)).Managed.Should().BeTrue();
    }

    private sealed record World(Guid Tenant, string Slug, string Admin);

    private sealed class Answers(Func<byte[]?> list) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(list() is { } bytes ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) } : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private async Task<World> WorldAsync()
    {
        var slug = "md" + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var x = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = await x.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await x.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
        var chief = await x.CreateUserAsync(t.Id, new NewUser($"chief@{slug}.test", "P chief", Password: StackFixture.UserPassword), Actor.System, default);
        await x.AssignAdminRoleAsync(t.Id, chief.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        await x.CreateUserAsync(t.Id, new NewUser($"ann@{slug}.test", "P ann", Password: StackFixture.UserPassword), Actor.System, default);
        return new World(t.Id, slug, await stack.CookieOfAsync($"chief@{slug}.test"));
    }

    private async Task<Guid> AddAsync(World w, X509Certificate2 ca, bool forDevices, string? crlUrl)
    {
        var (status, body) = await stack.ApiAsync(w.Admin, HttpMethod.Post, Authorities, new { name = "CA " + forDevices, certificate = Certs.Pem(ca), crlUrl, forDevices });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("forDevices").GetBoolean().Should().Be(forDevices);
        return body.GetProperty("data").GetProperty("id").GetGuid();
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> PolicyAsync(World w, object body) => stack.ApiAsync(w.Admin, HttpMethod.Put, Policy, body);

    private async Task<Guid> EnableAsync(World w, X509Certificate2 ca, string? crlUrl = null)
    {
        var id = await AddAsync(w, ca, true, crlUrl);
        (await PolicyAsync(w, new { enabled = false, userBinding = "UPN", multiFactor = false, checkDevices = true })).Status.Should().Be(HttpStatusCode.OK);
        return id;
    }

    private async Task<Browser> SignedInAsync(World w)
    {
        var b = new Browser(stack);
        await b.GetAsync("/login");
        await b.PasswordAsync($"ann@{w.Slug}.test", StackFixture.UserPassword);
        b.Session.Should().NotBeNull(b.Html);
        return b;
    }

    /// <summary>The authorize request sends the browser to the certauth host.</summary>
    private static async Task<string> StartAsync(Browser b, Dictionary<string, string?>? request = null)
    {
        request ??= OAuthHelper.CodeRequest("t-spa", "openid t.read", OAuthHelper.Api, OAuthHelper.Pkce().Challenge);
        await b.GetAsync(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/connect/authorize", request));
        b.Location.Should().StartWith($"https://{StackFixture.CertAuthHost}/login/device?t=");
        return b.Location!;
    }

    /// <summary>The whole detour; afterwards the request goes on by itself to its code.</summary>
    private async Task CheckAsync(Browser b, X509Certificate2? leaf, Dictionary<string, string?>? request = null)
    {
        var (status, location) = await CertAuthAsync(await StartAsync(b, request), leaf);
        status.Should().Be(HttpStatusCode.Redirect);
        await b.GetAsync(new Uri(location!).PathAndQuery);
        b.Location.Should().StartWith("/connect/authorize?");
        await b.GetAsync(b.Location!);
        b.Location.Should().Contain("code=");
    }

    private async Task<(HttpStatusCode Status, string? Location)> CertAuthAsync(string start, X509Certificate2? leaf, string? secret = StackFixture.CertAuthSecret,
        string host = StackFixture.CertAuthHost)
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://{host}{new Uri(start).PathAndQuery}");
        req.Headers.Add(CertificateSignIn.HeaderName, leaf is null ? "{http.request.tls.client.certificate_der_base64}" : Convert.ToBase64String(leaf.RawData));
        if (secret is not null)
        {
            req.Headers.Add(CertificateSignIn.SecretHeaderName, secret);
        }

        var res = await c.SendAsync(req);
        return (res.StatusCode, res.Headers.Location?.ToString());
    }

    private async Task<TokenResult> TokensAsync(Browser b, params (string Key, string Value)[] extra)
    {
        var (verifier, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest("t-spa", "openid offline_access t.read", OAuthHelper.Api, challenge);
        foreach (var (key, value) in extra)
        {
            request[key] = value;
        }

        var a = await oauth.AuthorizeAsync(b.Session, request);
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        var t = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = OAuthHelper.Redirect, ["client_id"] = "t-spa",
            ["code_verifier"] = verifier, ["resource"] = OAuthHelper.Api,
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        return t;
    }

    private async Task SessionsAsync(World w, Func<IQueryable<Session>, Task> work)
    {
        await using var scope = stack.WebScope();
        await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters().Where(s => s.TenantId == w.Tenant));
    }

    private static JsonElement Payload(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement.Clone();

    /// <summary>A JSON boolean, or absent.</summary>
    private static bool? Managed(string jwt) => Payload(jwt).TryGetProperty("managed_device", out var v) ? v.GetBoolean() : null;

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Status == HttpStatusCode.OK ? null : r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private static string Assertion(RSA key, string client, string kid) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
    });
}
