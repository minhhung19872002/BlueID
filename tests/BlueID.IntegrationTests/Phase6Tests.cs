using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Phase 6 (docs/06 P6): Token Exchange, Device Authorization, PAR; guests and cross-tenant access.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase6Tests(StackFixture stack)
{
    private const string ApiA = "https://api.a.test";
    private const string ApiB = "https://api.b.test";
    private const string ProductA = "t-prod-a";
    private const string ProductASecret = "t-prod-a-secret-0123456789abcdef";
    private const string SpaA = "t-spa-a";
    private const string DeviceClient = "t-device";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static bool _ready;
    private readonly DirectoryWorld world = new(stack);

    private async Task EnsureProductsAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_ready)
            {
                return;
            }

            var tenant = await world.TenantAsync();
            await using var scope = stack.WebScope();
            var reg = scope.ServiceProvider.GetRequiredService<ApplicationRegistry>();
            var platform = await DirectoryWorld.PlatformTenantOf(stack, "platform");
            await reg.EnsureResourceAsync(platform, new ResourceDefinition(ApiA, "Product A", [new("a.read", "Read A")], []), default);
            await reg.EnsureResourceAsync(platform, new ResourceDefinition(ApiB, "Product B", [new("b.read", "Read B"), new("b.write", "Write B")], []), default);
            await reg.EnsureClientAsync(platform, new ClientDefinition(ProductA, "Product A", ApplicationKind.Confidential, [], [],
                [GrantTypes.ClientCredentials, GrantTypes.TokenExchange], [ApiB], ["b.read", "b.write"], ClientSecret: ProductASecret, FirstParty: true,
                MultiTenant: true, ResourceIdentifier: ApiA), default);
            await reg.EnsureClientAsync(platform, new ClientDefinition(SpaA, "Product A web", ApplicationKind.Public, [OAuthHelper.Redirect], [],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [ApiA, ApiB], [.. ApplicationRegistry.OidcScopes, "a.read", "b.read"], FirstParty: true,
                MultiTenant: true), default);
            await reg.EnsureClientAsync(platform, new ClientDefinition(DeviceClient, "Meeting-room screen", ApplicationKind.Public, [], [],
                [GrantTypes.DeviceCode, GrantTypes.RefreshToken], [StackFixture.SampleApi], [.. ApplicationRegistry.OidcScopes, "sample.read"], FirstParty: true,
                MultiTenant: true), default);
            _ = tenant;
            _ready = true;
        }
        finally
        {
            Lock.Release();
        }
    }

    private async Task<TokenResult> UserTokenForAAsync(string cookie, string resource = ApiA, string scope = "openid a.read")
    {
        var oauth = new OAuthHelper(stack);
        var (verifier, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(SpaA, scope, resource, challenge));
        var code = OAuthHelper.QueryOf(a.Location!)["code"];
        return await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.AuthorizationCode, ["code"] = code, ["redirect_uri"] = OAuthHelper.Redirect, ["client_id"] = SpaA,
            ["code_verifier"] = verifier, ["resource"] = resource,
        });
    }

    private Task<TokenResult> ExchangeAsync(string subjectToken, string scope, string resource = ApiB, (string, string)? client = null) =>
        new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.TokenExchange, ["subject_token"] = subjectToken, ["subject_token_type"] = TokenTypeIdentifiers.AccessToken,
            ["resource"] = resource, ["scope"] = scope,
        }, client ?? (ProductA, ProductASecret));

    private async Task SetRuleAsync(params string[] scopes)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<ExchangeRules>().SetAsync(ApiA, ApiB, scopes, Actor.System, default);
    }

    [Fact]
    public async Task Token_exchange_from_a_support_session_keeps_the_operator_as_the_prior_actor()
    {
        // docs/05 5.3 (1.18, BUG-065): the product acts, the platform operator stays visible in act.act.
        await EnsureProductsAsync();
        await SetRuleAsync("b.read");
        var user = await world.UserAsync("tx.support");
        var original = await UserTokenForAAsync(await stack.CookieOfAsync(user.UserPrincipalName));
        original.Status.Should().Be(HttpStatusCode.OK, original.Body.ToString());
        var sid = Guid.Parse(OAuthHelper.Read(original.AccessToken!).GetClaim("sid").Value);
        var (_, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        Guid operatorId;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueID.Infrastructure.Persistence.BlueIdDbContext>();
            operatorId = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == opUpn).Select(u => u.Id).SingleAsync();
            var grant = new SupportGrant
            {
                TenantId = user.TenantId, UserId = user.Id, OperatorId = operatorId, OperatorName = opUpn, Reason = "exchange contract test",
                EndsAt = DateTimeOffset.UtcNow.AddMinutes(10), TicketHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
                TicketExpiresAt = DateTimeOffset.UtcNow,
            };
            db.SupportGrants.Add(grant);
            await db.SaveChangesAsync();
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sid).ExecuteUpdateAsync(u => u.SetProperty(s => s.SupportGrantId, grant.Id));
        }

        var exchanged = await ExchangeAsync(original.AccessToken!, "b.read");
        exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
        using var act = JsonDocument.Parse(OAuthHelper.Read(exchanged.AccessToken!).GetClaim("act").Value);
        act.RootElement.GetProperty("client_id").GetString().Should().Be(ProductA);
        act.RootElement.GetProperty("act").GetProperty("sub").GetString().Should().Be(operatorId.ToString("D"));
        act.RootElement.GetProperty("act").GetProperty("bid_support").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task Token_exchange_follows_the_allow_list_and_keeps_the_user_session_and_actor()
    {
        await EnsureProductsAsync();
        var user = await world.UserAsync("tx.lan");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var original = await UserTokenForAAsync(cookie);
        original.Status.Should().Be(HttpStatusCode.OK, original.Body.ToString());

        // No rule for A → B, nothing to exchange (docs/05 9).
        await using (var scope = stack.WebScope())
        {
            var rules = scope.ServiceProvider.GetRequiredService<ExchangeRules>();
            foreach (var r in (await rules.ListAsync(default)).Where(r => r.From == ApiA))
            {
                await rules.RemoveAsync(r.Id, Actor.System, default);
            }
        }

        var none = await ExchangeAsync(original.AccessToken!, "b.read");
        none.Error.Should().Be(Errors.InvalidTarget, none.Body.ToString());

        await SetRuleAsync("b.read");
        var exchanged = await ExchangeAsync(original.AccessToken!, "b.read");
        exchanged.Status.Should().Be(HttpStatusCode.OK, exchanged.Body.ToString());
        exchanged.Body.GetProperty("issued_token_type").GetString().Should().Be(TokenTypeIdentifiers.AccessToken);
        exchanged.RefreshToken.Should().BeNull();
        var before = OAuthHelper.Read(original.AccessToken!);
        var after = OAuthHelper.Read(exchanged.AccessToken!);
        after.Audiences.Should().Equal(ApiB);
        after.Subject.Should().Be(before.Subject);
        after.GetClaim("sid").Value.Should().Be(before.GetClaim("sid").Value);
        after.GetClaim("tid").Value.Should().Be(before.GetClaim("tid").Value);
        after.GetClaim("scp").Value.Should().Be("b.read");
        after.ValidTo.Should().BeOnOrBefore(before.ValidTo);
        using (var act = JsonDocument.Parse(after.GetClaim("act").Value))
        {
            act.RootElement.GetProperty("client_id").GetString().Should().Be(ProductA);
        }

        // Beyond the rule's scopes, another source audience, a public client: refused.
        (await ExchangeAsync(original.AccessToken!, "b.write")).Error.Should().Be(Errors.InvalidScope);
        var forB = await UserTokenForAAsync(cookie, ApiB, "openid b.read");
        (await ExchangeAsync(forB.AccessToken!, "b.read")).Error.Should().Be(Errors.InvalidGrant, "the subject token must be for product A");
        (await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.TokenExchange, ["subject_token"] = original.AccessToken!, ["subject_token_type"] = TokenTypeIdentifiers.AccessToken,
            ["resource"] = ApiB, ["scope"] = "b.read", ["client_id"] = SpaA,
        })).Status.Should().NotBe(HttpStatusCode.OK);

        // A revoked user cannot be acted for.
        await world.WriterAsync((w, t) => w.RevokeSessionsAsync(t, user.Id, null, "admin_action", Actor.System, default));
        (await ExchangeAsync(original.AccessToken!, "b.read")).Error.Should().Be(Errors.InvalidGrant);
    }

    [Fact]
    public async Task The_package_exchanges_a_user_token_to_read_the_directory_as_that_user()
    {
        // The sample product (BlueID.AspNetCore, private_key_jwt) reads the directory on its user's behalf.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<ExchangeRules>().SetAsync(StackFixture.SampleApi, DirectoryWorld.DirectoryResource, ["directory.read"],
                Actor.System, default);
        }

        var user = await world.UserAsync("tx.binh");
        var forSample = await world.UserTokenAsync(await stack.CookieOfAsync(user.UserPrincipalName), "openid sample.read", StackFixture.SampleApi);
        var exchange = stack.Sample.Services.GetRequiredService<BlueID.AspNetCore.IBlueIdTokenExchange>();
        var token = await exchange.ExchangeAsync(forSample.AccessToken!, DirectoryWorld.DirectoryResource, "directory.read", default);
        var me = await world.CallAsync(token.AccessToken, HttpMethod.Get, $"/directory/v1/users/{user.Id}");
        me.Status.Should().Be(HttpStatusCode.OK, me.Body.ToString());
        me.Body.GetProperty("data").GetProperty("userPrincipalName").GetString().Should().Be(user.UserPrincipalName);
        var write = () => exchange.ExchangeAsync(forSample.AccessToken!, DirectoryWorld.DirectoryResource, "directory.readwrite", default);
        await write.Should().ThrowAsync<BlueID.AspNetCore.BlueIdException>();
    }

    [Fact]
    public async Task Exchange_rules_take_only_scopes_of_the_target_and_are_audited()
    {
        await EnsureProductsAsync();
        await using var scope = stack.WebScope();
        var rules = scope.ServiceProvider.GetRequiredService<ExchangeRules>();
        var act = () => rules.SetAsync(ApiA, ApiB, ["a.read"], Actor.System, default);
        (await act.Should().ThrowAsync<BlueID.Application.Common.ValidationFailedException>()).Which.Errors[0].Code.Should().Be("scope_not_of_resource");
        var same = () => rules.SetAsync(ApiA, ApiA, ["a.read"], Actor.System, default);
        (await same.Should().ThrowAsync<BlueID.Application.Common.ValidationFailedException>()).Which.Errors[0].Code.Should().Be("exchange_rule_same_resource");
        var rule = await rules.SetAsync(ApiA, ApiB, ["b.read", "b.write"], Actor.System, default);
        var db = scope.ServiceProvider.GetRequiredService<BlueID.Infrastructure.Persistence.BlueIdDbContext>();
        (await db.AuditLogs.IgnoreQueryFilters().AnyAsync(a => a.Action == "platform.exchange_rule_set" && a.EntityId == rule.Id.ToString())).Should().BeTrue();
    }

    [Fact]
    public async Task Device_flow_asks_the_signed_in_person_and_then_issues_tokens()
    {
        await EnsureProductsAsync();
        var user = await world.UserAsync("dev.minh");
        var oauth = new OAuthHelper(stack);
        using var http = stack.Web.CreateClient();
        async Task<JsonElement> StartAsync()
        {
            var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = DeviceClient, ["scope"] = "openid offline_access sample.read", ["resource"] = StackFixture.SampleApi,
            }));
            var body = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.Clone();
            res.StatusCode.Should().Be(HttpStatusCode.OK, body.ToString());
            return body;
        }

        Task<TokenResult> PollAsync(string deviceCode) => oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.DeviceCode, ["device_code"] = deviceCode, ["client_id"] = DeviceClient,
        });

        var start = await StartAsync();
        start.GetProperty("verification_uri").GetString().Should().EndWith("/device");
        var deviceCode = start.GetProperty("device_code").GetString()!;
        var userCode = start.GetProperty("user_code").GetString()!;
        (await PollAsync(deviceCode)).Error.Should().Be(Errors.AuthorizationPending);

        using var browser = new Browser(stack);
        // Not signed in: to the sign-in page first, coming back with the code.
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode));
        browser.Location.Should().StartWith("/login?ReturnUrl=");
        await browser.PasswordAsync(user.UserPrincipalName, StackFixture.UserPassword);
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode) + "&ui_locales=en");
        browser.Html.Should().Contain("Meeting-room screen").And.Contain("Never type a code someone sent you");
        await browser.PostAsync("/device?ui_locales=en", ("user_code", userCode), ("decision", "allow"));
        browser.Location.Should().Be("/device?done=1", Uri.UnescapeDataString(browser.Location ?? ""));

        var tokens = await PollAsync(deviceCode);
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        var at = OAuthHelper.Read(tokens.AccessToken!);
        at.Subject.Should().Be(user.Id.ToString("D"));
        at.Audiences.Should().Equal(StackFixture.SampleApi);
        tokens.RefreshToken.Should().NotBeNull();
        (await PollAsync(deviceCode)).Status.Should().NotBe(HttpStatusCode.OK, "a device code is redeemed once");

        // Refused on the page → access_denied for the device; a wrong code is said to be wrong.
        var second = await StartAsync();
        await browser.GetAsync("/device?user_code=" + Uri.EscapeDataString(second.GetProperty("user_code").GetString()!));
        await browser.PostAsync("/device", ("user_code", second.GetProperty("user_code").GetString()), ("decision", "deny"));
        (await PollAsync(second.GetProperty("device_code").GetString()!)).Error.Should().Be(Errors.AccessDenied);
        await browser.GetAsync("/device?user_code=WRONG-CODE&ui_locales=en");
        browser.Html.Should().Contain("This code is not valid");
    }

    [Fact]
    public async Task Native_apps_use_any_loopback_port_and_es256_applications_get_es256_tokens()
    {
        await EnsureProductsAsync();
        await using (var scope = stack.WebScope())
        {
            var platform = await DirectoryWorld.PlatformTenantOf(stack, "platform");
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(platform, new ClientDefinition("t-native", "Desktop app",
                ApplicationKind.Public, ["http://127.0.0.1/callback", "http://localhost/callback"], [], [GrantTypes.AuthorizationCode],
                [StackFixture.SampleApi], [.. ApplicationRegistry.OidcScopes, "sample.read"], FirstParty: true, MultiTenant: true, TokenSigningAlgorithm: "ES256"),
                default);
        }

        var user = await world.UserAsync("nat.thao");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var oauth = new OAuthHelper(stack);
        Dictionary<string, string?> Request(string redirect, string challenge)
        {
            var q = OAuthHelper.CodeRequest("t-native", "openid sample.read", StackFixture.SampleApi, challenge);
            q["redirect_uri"] = redirect;
            return q;
        }

        // RFC 8252 7.3: any port on the loopback IP literal; never another path, and no exception for "localhost".
        var (verifier, challenge) = OAuthHelper.Pkce();
        var ok = await oauth.AuthorizeAsync(cookie, Request("http://127.0.0.1:51734/callback", challenge));
        ok.Location.Should().StartWith("http://127.0.0.1:51734/callback?code=");
        (await oauth.AuthorizeAsync(cookie, Request("http://127.0.0.1:51734/other", challenge))).Location.Should().NotStartWith("http://127.0.0.1");
        (await oauth.AuthorizeAsync(cookie, Request("http://localhost:51734/callback", challenge))).Location.Should().NotStartWith("http://localhost");

        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.AuthorizationCode, ["code"] = OAuthHelper.QueryOf(ok.Location!)["code"], ["redirect_uri"] = "http://127.0.0.1:51734/callback",
            ["client_id"] = "t-native", ["code_verifier"] = verifier, ["resource"] = StackFixture.SampleApi,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        OAuthHelper.Read(tokens.AccessToken!).Alg.Should().Be("ES256");
        OAuthHelper.Read(tokens.IdToken!).Alg.Should().Be("ES256");

        // The ES256 token validates against JWKS, and the sample product (BlueID.AspNetCore) accepts it.
        using var api = stack.Sample.CreateClient();
        api.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        (await api.GetAsync("/api/whoami")).StatusCode.Should().Be(HttpStatusCode.OK);
        using var web = stack.Web.CreateClient();
        var jwks = JsonDocument.Parse(await web.GetStringAsync("/.well-known/jwks.json")).RootElement;
        jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kty").GetString()).Should().Contain(["RSA", "EC"]);
    }

    [Fact]
    public async Task Applications_that_require_par_cannot_use_a_plain_authorization_request()
    {
        await EnsureProductsAsync();
        await using (var scope = stack.WebScope())
        {
            var platform = await DirectoryWorld.PlatformTenantOf(stack, "platform");
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(platform, new ClientDefinition("t-par", "Sensitive app",
                ApplicationKind.Confidential, [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode], [], [.. ApplicationRegistry.OidcScopes],
                ClientSecret: "t-par-secret-0123456789abcdef", FirstParty: true, MultiTenant: true, RequirePar: true), default);
        }

        var user = await world.UserAsync("par.hoa");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var oauth = new OAuthHelper(stack);
        var (_, challenge) = OAuthHelper.Pkce();
        var plain = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("t-par", "openid", null, challenge));
        OAuthHelper.ErrorOf(plain).Should().Be(Errors.InvalidRequest);

        // Pushed first (RFC 9126), then only client_id + request_uri at the authorize endpoint.
        using var http = stack.Web.CreateClient();
        using var par = new HttpRequestMessage(HttpMethod.Post, "/connect/par")
        {
            Content = new FormUrlEncodedContent(OAuthHelper.CodeRequest("t-par", "openid", null, challenge).Where(kv => kv.Value is not null)
                .ToDictionary(kv => kv.Key, kv => kv.Value!)),
        };
        par.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("t-par:t-par-secret-0123456789abcdef")));
        var pushed = await http.SendAsync(par);
        var body = JsonDocument.Parse(await pushed.Content.ReadAsStringAsync()).RootElement;
        pushed.StatusCode.Should().Be(HttpStatusCode.Created, body.ToString());
        var viaPar = await oauth.AuthorizeAsync(cookie, new Dictionary<string, string?> { ["client_id"] = "t-par", ["request_uri"] = body.GetProperty("request_uri").GetString() });
        OAuthHelper.QueryOf(viaPar.Location!).Should().ContainKey("code");
    }
}
