using System.IO.Compression;
using System.Net;
using System.Text;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of the SAML IdP and outbound SCIM (2026-11-30, BUG-074..077).</summary>
public sealed partial class Phase11Tests
{
    /// <summary>The same request as <see cref="SamlMessages.AuthnRequest"/>, with ForceAuthn="true".</summary>
    private static (string Url, string Id) ForcedAuthnRequest(string sso)
    {
        var (url, id) = SamlMessages.AuthnRequest(sso, SpEntity, Acs, "forced", DateTimeOffset.UtcNow);
        var q = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(url).Query);
        using var input = new DeflateStream(new MemoryStream(Convert.FromBase64String(q["SAMLRequest"]!)), CompressionMode.Decompress);
        using var reader = new StreamReader(input, Encoding.UTF8);
        var xml = reader.ReadToEnd().Replace(" Version=\"2.0\"", " Version=\"2.0\" ForceAuthn=\"true\"", StringComparison.Ordinal);
        using var buffer = new MemoryStream();
        using (var deflate = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(xml));
        }

        return ($"{new Uri(url).AbsolutePath}?SAMLRequest={Uri.EscapeDataString(Convert.ToBase64String(buffer.ToArray()))}&RelayState=forced", id);
    }

    [Fact]
    public async Task ForceAuthn_sends_a_signed_in_person_to_the_sign_in_form_instead_of_bouncing()
    {
        await TenantAsync();
        var (_, sso, _) = await MetadataAsync();
        var (path, _) = ForcedAuthnRequest(sso);
        using var b = Browser(await stack.CookieOfAsync("ha@" + Domain));
        var res = await b.GetAsync(path);
        res.StatusCode.Should().Be(HttpStatusCode.Redirect);
        // BUG-075: without fresh=true the sign-in page sends a signed-in person straight back to /continue, for ever.
        res.Headers.Location!.ToString().Should().StartWith("/login?fresh=true&ReturnUrl=%2Fsaml%2F");
    }

    [Fact]
    public async Task A_support_session_signs_in_to_no_saml_application()
    {
        await TenantAsync();
        var admin = await stack.CookieOfAsync(Admin);
        await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/enterprise-apps/{_app}/assignments", new { userId = _member });
        var (_, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var cookie = await stack.CookieOfAsync("ha@" + Domain);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var opId = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == opUpn).Select(u => u.Id).SingleAsync();
            var grant = new SupportGrant
            {
                TenantId = _tenant, UserId = _member, OperatorId = opId, OperatorName = opUpn, Reason = "SAML hardening test",
                EndsAt = DateTimeOffset.UtcNow.AddMinutes(10), TicketHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
                TicketExpiresAt = DateTimeOffset.UtcNow,
            };
            db.SupportGrants.Add(grant);
            await db.SaveChangesAsync();
            var sid = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == _member && s.RevokedAt == null).OrderByDescending(s => s.CreatedAt)
                .Select(s => s.Id).FirstAsync();
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sid).ExecuteUpdateAsync(u => u.SetProperty(s => s.SupportGrantId, grant.Id));
        }

        using var b = Browser(cookie);
        // BUG-074: an assertion cannot carry the operator; the application's session would outlive the grant.
        (await b.GetAsync($"/saml/{_tenant}/apps/{_app}/start")).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_support_session");
    }

    [Fact]
    public async Task A_person_still_active_at_an_application_is_not_purged_and_a_new_scim_address_needs_the_token_again()
    {
        await TenantAsync();
        Guid appId, userId;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var app = await w.SaveSamlApplicationAsync(_tenant, null, "Purge guard app", "https://purge.apps11.example", "https://purge.apps11.example/acs",
                SamlNameIdFormat.Email, "[]", true, true, Actor.System, default);
            appId = app.Id;
            var user = await w.CreateUserAsync(_tenant, new NewUser("pushed." + Guid.NewGuid().ToString("N")[..6] + "@" + Domain, "Pushed Person",
                Password: StackFixture.UserPassword), Actor.System, default);
            userId = user.Id;
        }

        var admin = await stack.CookieOfAsync(Admin);
        (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
            new { targetUrl = "https://purge.apps11.example/scim/v2", token = "purge-app-token-1", enabled = true })).Status.Should().Be(HttpStatusCode.OK);
        // BUG-077: the stored token goes only where it was given for.
        var (moved, movedBody) = await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
            new { targetUrl = "https://elsewhere.example/scim/v2", enabled = true });
        moved.Should().Be(HttpStatusCode.BadRequest);
        movedBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("outbound_token_required_for_new_url");
        (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
            new { targetUrl = "https://purge.apps11.example/scim/v2", enabled = true })).Status.Should().Be(HttpStatusCode.OK, "same address, token kept");

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var provisioning = await db.OutboundProvisionings.IgnoreQueryFilters().SingleAsync(o => o.AppId == appId);
            db.ProvisionedObjects.Add(new ProvisionedObject { TenantId = _tenant, ProvisioningId = provisioning.Id, UserId = userId, RemoteId = "remote-1", Hash = "h" });
            await db.SaveChangesAsync();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.DeleteUserAsync(_tenant, userId, Actor.System, default);
            // BUG-076: still active there — the next run switches it off first.
            var purge = () => w.PurgeUserAsync(_tenant, userId, Actor.System, default);
            (await purge.Should().ThrowAsync<AppException>()).Which.Code.Should().Be("user_still_provisioned");
            await db.ProvisionedObjects.IgnoreQueryFilters().Where(o => o.UserId == userId).ExecuteUpdateAsync(u => u.SetProperty(o => o.Active, false));
            await purge.Should().NotThrowAsync();
        }
    }
}
