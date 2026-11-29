using System.Net;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 2.6 / D21: a tenant administrator can require PAR and choose ES256 for an application it registers.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12AppSecurityTests(StackFixture stack)
{
    [Fact]
    public async Task A_tenant_administrator_registers_an_application_that_only_takes_pushed_requests_and_es256()
    {
        var admin = await stack.CookieOfAsync("admin@acme.test");
        object Body(string? alg) => new
        {
            name = "Payroll " + Guid.NewGuid().ToString("N")[..6], kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" },
            requirePar = true, tokenSigningAlgorithm = alg,
        };
        var (bad, badBody) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", Body("HS256"));
        bad.Should().Be(HttpStatusCode.BadRequest);
        badBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("token_alg_invalid");

        var (created, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", Body("ES256"));
        created.Should().Be(HttpStatusCode.Created, body.ToString());
        var app = body.GetProperty("data").GetProperty("app");
        app.GetProperty("requirePar").GetBoolean().Should().BeTrue();
        app.GetProperty("tokenSigningAlgorithm").GetString().Should().Be("ES256");

        // A plain authorization request is refused: only a pushed one (RFC 9126) is taken.
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (_, challenge) = OAuthHelper.Pkce();
        var plain = await new OAuthHelper(stack).AuthorizeAsync(cookie, OAuthHelper.CodeRequest(app.GetProperty("clientId").GetString()!, "openid", null, challenge));
        OAuthHelper.ErrorOf(plain).Should().Be(Errors.InvalidRequest);
    }
}
