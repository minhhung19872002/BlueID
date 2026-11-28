using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>A tenant of its own for directory tests ("dir.test"), with an administrator and two clients of the directory API.</summary>
public sealed class DirectoryWorld(StackFixture stack)
{
    public const string Domain = "dir.test";
    public const string Admin = "owner@dir.test";
    public const string AppClient = "t-dir-app";
    public const string AppSecret = "t-dir-app-secret-0123456789abcdef";
    public const string SpaClient = "t-dir-spa";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static Guid _tenant;

    public static string DirectoryResource => StackFixture.Issuer.TrimEnd('/') + "/directory";

    public async Task<Guid> TenantAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return _tenant;
            }

            await using var scope = stack.WebScope();
            var sp = scope.ServiceProvider;
            var writer = sp.GetRequiredService<IDirectoryWriter>();
            var t = await writer.CreateTenantAsync("Directory Test", "dir-test", TenantType.Customer, "vi", "Asia/Ho_Chi_Minh", Actor.System, default);
            await writer.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            var admin = await writer.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await writer.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            var reg = sp.GetRequiredService<ApplicationRegistry>();
            await reg.EnsureClientAsync(t.Id, new ClientDefinition(AppClient, "Directory sync app", ApplicationKind.Confidential, [], [], [GrantTypes.ClientCredentials],
                [DirectoryResource], ["directory.read.all", "directory.readwrite.all", "directory.delta"], ClientSecret: AppSecret, FirstParty: true), default);
            await reg.EnsureClientAsync(t.Id, new ClientDefinition(SpaClient, "Directory SPA", ApplicationKind.Public, [OAuthHelper.Redirect], [],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [DirectoryResource, StackFixture.SampleApi],
                [.. ApplicationRegistry.OidcScopes, "directory.read", "directory.readwrite", "sample.read"], FirstParty: true), default);
            _tenant = t.Id;
            return _tenant;
        }
        finally
        {
            Lock.Release();
        }
    }

    public async Task<User> UserAsync(string local, string? department = null)
    {
        var t = await TenantAsync();
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t,
            new NewUser($"{local}@{Domain}", "Person " + local.Replace('.', ' ').ToUpperInvariant(), Department: department, Password: StackFixture.UserPassword),
            Actor.System, default);
    }

    public async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Guid, Task<T>> work)
    {
        var t = await TenantAsync();
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>(), t);
    }

    public async Task WriterAsync(Func<IDirectoryWriter, Guid, Task> work) => await WriterAsync(async (w, t) =>
    {
        await work(w, t);
        return true;
    });

    public async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }

    /// <summary>Access token of the sync application (client credentials).</summary>
    public async Task<string> AppTokenAsync(string scopes = "directory.read.all directory.readwrite.all directory.delta")
    {
        await TenantAsync();
        var r = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["scope"] = scopes, ["resource"] = DirectoryResource,
        }, (AppClient, AppSecret));
        r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
        return r.AccessToken!;
    }

    /// <summary>Access token for a person (code + PKCE through the SPA client).</summary>
    public async Task<TokenResult> UserTokenAsync(string cookie, string scope, string resource)
    {
        await TenantAsync();
        var oauth = new OAuthHelper(stack);
        var (verifier, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(SpaClient, scope, resource, challenge));
        var code = OAuthHelper.QueryOf(a.Location!)["code"];
        return await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = OAuthHelper.Redirect, ["client_id"] = SpaClient,
            ["code_verifier"] = verifier, ["resource"] = resource,
        });
    }

    /// <summary>Calls /directory/v1 with a bearer token.</summary>
    public async Task<(HttpStatusCode Status, JsonElement Body, HttpResponseMessage Response)> CallAsync(string token, HttpMethod method, string path,
        object? body = null, string? ifMatch = null)
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (ifMatch is not null)
        {
            req.Headers.TryAddWithoutValidation("If-Match", ifMatch);
        }

        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        var res = await c.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, text.Length == 0 || res.Content.Headers.ContentType?.MediaType != "application/json" ? default : JsonDocument.Parse(text).RootElement.Clone(), res);
    }

    public static async Task<Guid> PlatformTenantOf(StackFixture stack, string slug)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().Where(t => t.Slug == slug).Select(t => t.Id).SingleAsync();
    }
}
