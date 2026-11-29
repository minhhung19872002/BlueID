using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>docs/00 D31: with packed attestation a tenant may allow only listed authenticator models (AAGUID).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12AaguidTests(StackFixture stack)
{
    private const string RpId = "id.test";
    private const string Origin = "http://id.test";
    private static readonly Guid Allowed = Guid.Parse("11111111-2222-3333-4444-555555555555");

    [Fact]
    public async Task Only_listed_authenticator_models_register_and_the_list_needs_verified_attestation()
    {
        var domain = "aaguid" + Guid.NewGuid().ToString("N")[..6] + ".test";
        string adminUpn = "owner@" + domain, personUpn = "person@" + domain;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("AAGUID Test", domain.Replace(".", "-"), TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser(adminUpn, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            await w.CreateUserAsync(t.Id, new NewUser(personUpn, "Some Person", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var owner = await stack.CookieOfAsync(adminUpn);
        // An AAGUID without verified attestation is only a claim: no list with attestation "none".
        var (bad, badBody) = await stack.ApiAsync(owner, HttpMethod.Put, "/admin/v1/policies/mfa", new
        {
            required = false, emailOtpAllowed = false, rememberDeviceDays = 14, passkeyAttestation = "none", allowedAaguids = new[] { Allowed },
        });
        bad.Should().Be(HttpStatusCode.BadRequest);
        badBody.ToString().Should().Contain("aaguid_allowlist_needs_packed");
        var (ok, okBody) = await stack.ApiAsync(owner, HttpMethod.Put, "/admin/v1/policies/mfa", new
        {
            required = false, emailOtpAllowed = false, rememberDeviceDays = 14, passkeyAttestation = "packed", allowedAaguids = new[] { Allowed },
        });
        ok.Should().Be(HttpStatusCode.OK, okBody.ToString());
        okBody.GetProperty("data").GetProperty("allowedAaguids")[0].GetGuid().Should().Be(Allowed);

        var person = await stack.CookieOfAsync(personUpn);
        async Task<(HttpStatusCode Status, JsonElement Body)> RegisterAsync(SoftAuthenticator key)
        {
            var (_, opt) = await stack.ApiAsync(person, HttpMethod.Post, "/me/v1/security/passkeys/options");
            var publicKey = opt.GetProperty("data").GetProperty("publicKey");
            publicKey.GetProperty("attestation").GetString().Should().Be("direct");
            var (cd, att) = key.Register(RpId, Origin, SoftAuthenticator.ChallengeOf(publicKey), "packed-x5c");
            var credential = JsonDocument.Parse(key.RegistrationJson(cd, att)).RootElement;
            return await stack.ApiAsync(person, HttpMethod.Post, "/me/v1/security/passkeys",
                new { state = opt.GetProperty("data").GetProperty("state").GetString(), credential, name = "Key" });
        }

        using var other = new SoftAuthenticator();
        var (refused, why) = await RegisterAsync(other);
        refused.Should().Be(HttpStatusCode.UnprocessableEntity);
        why.ToString().Should().Contain("authenticator_not_allowed", "the person is told to use another key");

        using var listed = new SoftAuthenticator { Aaguid = Allowed };
        var (registered, body) = await RegisterAsync(listed);
        registered.Should().Be(HttpStatusCode.OK, body.ToString());
    }
}
