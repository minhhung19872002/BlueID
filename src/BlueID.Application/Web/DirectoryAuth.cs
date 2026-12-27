using System.Net;
using System.Security.Claims;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Web;

/// <summary>Who calls the directory API: a person through an application (delegated) or an application itself.</summary>
public sealed record DirectoryCaller(Guid TenantId, Guid? UserId, Guid? ApplicationId, IReadOnlySet<string> Scopes)
{
    public const string ItemKey = "bid.directory.caller";

    public bool Delegated => UserId is not null;

    public bool Has(params string[] scopes) => scopes.Any(Scopes.Contains);
}

/// <summary>
/// Bearer authentication of /directory/v1 (docs/05 8): access tokens BlueID issued for {issuer}/directory, checked
/// like a product checks them (docs/05 5.2: RS256/ES256, typ at+jwt, exact issuer and audience) against the key ring.
/// </summary>
public static class DirectoryBearer
{
    public const string Scheme = "directory";
    private static long _lastReload;

    public static IServiceCollection AddBlueIdDirectoryBearer(this IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(Scheme, _ => { });
        services.AddOptions<JwtBearerOptions>(Scheme).Configure<KeyRing, BidSettings>((o, ring, settings) =>
        {
            o.MapInboundClaims = false;
            o.RequireHttpsMetadata = false;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = settings.Issuer + "/",
                ValidAudience = settings.Issuer + OAuthSeederPaths.Directory,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
                ValidTypes = ["at+jwt"],
                ClockSkew = TimeSpan.FromSeconds(60),
                IssuerSigningKeyResolver = (_, _, kid, _) =>
                {
                    var keys = ring.Keys.Where(k => k.Kid == kid).Select(k => k.Key).ToList();
                    // A key published since the last reload (rotation): reload at most every 10 seconds.
                    if (keys.Count == 0 && Environment.TickCount64 - Interlocked.Read(ref _lastReload) > 10_000)
                    {
                        Interlocked.Exchange(ref _lastReload, Environment.TickCount64);
                        ring.ReloadAsync(CancellationToken.None).GetAwaiter().GetResult();
                        keys = ring.Keys.Where(k => k.Kid == kid).Select(k => k.Key).ToList();
                    }

                    return keys;
                },
            };
            o.Events = new JwtBearerEvents
            {
                // The API answers in its own envelope (docs/05 8.1).
                OnChallenge = ctx =>
                {
                    ctx.HandleResponse();
                    ctx.Response.Headers.WWWAuthenticate = "Bearer";
                    return ApiResponses.WriteErrorAsync(ctx.HttpContext, HttpStatusCode.Unauthorized, "unauthorized");
                },
            };
        });
        return services;
    }
}

internal static class OAuthSeederPaths
{
    public const string Directory = Seeding.OAuthSeeder.DirectoryResourceSuffix;
}

/// <summary>
/// Endpoint of the directory API: a valid bearer token with one of the scopes. The person behind a delegated token
/// must still be signed in (session not revoked) and active, the application enabled, the tenant active — revocation
/// works at once here too (lesson 2). Sets the tenant of the request from tid.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class)]
public sealed class RequireScopeAttribute(params string[] scopes) : Attribute, IAsyncAuthorizationFilter
{
    public IReadOnlyList<string> Scopes { get; } = scopes;

    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var http = context.HttpContext;
        var auth = await http.AuthenticateAsync(DirectoryBearer.Scheme);
        if (!auth.Succeeded || auth.Principal is not { } p || !Guid.TryParse(p.FindFirstValue("tid"), out var tid) ||
            !Guid.TryParse(p.FindFirstValue("sub"), out var sub))
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "unauthorized")) { StatusCode = StatusCodes.Status401Unauthorized };
            http.Response.Headers.WWWAuthenticate = "Bearer";
            return;
        }

        var granted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var claim in p.FindAll("scp").Concat(p.FindAll("scope")))
        {
            granted.UnionWith(claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        }

        if (!Scopes.Any(granted.Contains))
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "insufficient_scope")) { StatusCode = StatusCodes.Status403Forbidden };
            http.Response.Headers.WWWAuthenticate = $"Bearer error=\"insufficient_scope\", scope=\"{string.Join(' ', Scopes)}\"";
            return;
        }

        var db = http.RequestServices.GetRequiredService<BlueIdDbContext>();
        var now = DateTimeOffset.UtcNow;
        var tenantStatus = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == tid).Select(t => (TenantStatus?)t.Status).FirstOrDefaultAsync(http.RequestAborted);
        if (tenantStatus == TenantStatus.Suspended)
        {
            // docs/05 12: the product learns why (and that it is the organisation, not the token), instead of a bare 401.
            context.Result = new ObjectResult(ApiResponses.Error(http, "tenant_suspended")) { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        var tenantOk = tenantStatus is TenantStatus.Active or TenantStatus.Trial;
        bool ok;
        DirectoryCaller caller;
        if (p.FindFirstValue("idtyp") == "app")
        {
            var app = tenantOk ? await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(a => a.Id == sub && a.Enabled && a.DeletedAt == null, http.RequestAborted) : null;
            // Contract 1.19 (R5): a product token for another tenant than the app's own holds only while the product still serves it
            // (subscription ended, product removed → refused at once, not when the token expires).
            ok = app is not null && (app.TenantId == tid || await OAuth.ProductTenants.ServesAsync(db, app, tid, now,
                http.RequestServices.GetRequiredService<BidSettings>().AdminCenterResource, http.RequestAborted));
            caller = new DirectoryCaller(tid, null, sub, granted);
        }
        else
        {
            // Every rule of the cookie's session check (BUG-144: expiry, support grant and operator, guest access, parent session).
            var loaded = tenantOk && Guid.TryParse(p.FindFirstValue("sid"), out var sid)
                ? await http.RequestServices.GetRequiredService<Auth.SessionService>().LoadValidAsync(sub, sid, http.RequestAborted)
                : null;
            ok = loaded is not null && loaded.User.TenantId == tid;
            caller = new DirectoryCaller(tid, sub, null, granted);
            if (ok && loaded!.User.AccountType == AccountType.Partner)
            {
                // Contract 1.87 (D170): partners administer through /admin/v1, where every action is recorded under their name.
                context.Result = new ObjectResult(ApiResponses.Error(http, "guest_directory_limited")) { StatusCode = StatusCodes.Status403Forbidden };
                return;
            }

            if (ok && await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == sub && u.AccountType == AccountType.Guest, http.RequestAborted) is { } guest)
            {
                // Guests (docs/00 D21): the same guest rules as every session check, and the directory shows them only themselves.
                ok = await http.RequestServices.GetRequiredService<Guests.GuestAccess>().CheckAsync(guest, http.RequestAborted) is null &&
                     await (from gs in db.Sessions.IgnoreQueryFilters()
                            where gs.Id == Guid.Parse(p.FindFirstValue("sid")!)
                            select gs.ParentSessionId == null || db.Sessions.IgnoreQueryFilters()
                                .Any(ps => ps.Id == gs.ParentSessionId && ps.RevokedAt == null && ps.DeletedAt == null && ps.ExpiresAt > now)).FirstOrDefaultAsync(http.RequestAborted);
                if (ok && !(HttpMethods.IsGet(http.Request.Method) && string.Equals(http.Request.Path.Value?.TrimEnd('/'), "/directory/v1/users/" + sub.ToString("D"), StringComparison.OrdinalIgnoreCase)))
                {
                    context.Result = new ObjectResult(ApiResponses.Error(http, "guest_directory_limited")) { StatusCode = StatusCodes.Status403Forbidden };
                    return;
                }
            }
        }

        if (!ok)
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "unauthorized")) { StatusCode = StatusCodes.Status401Unauthorized };
            http.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            return;
        }

        http.RequestServices.GetRequiredService<ITenantContext>().Set(tid, caller.UserId);
        http.Items[DirectoryCaller.ItemKey] = caller;
    }
}
