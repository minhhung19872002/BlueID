using System.Net;
using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Web;

public static class BidClaims
{
    public const string Subject = "sub";
    public const string Tenant = "tid";
    public const string Session = "sid";
    public const string Stamp = "bid_stamp";
    /// <summary>When conditional access last passed for this cookie (Unix seconds, <see cref="Access.SessionAccessCheck"/>).</summary>
    public const string AccessCheckedAt = "bid_cat";
    /// <summary>A support session (docs/00 D41): the operator's sign-in name.</summary>
    public const string Support = "bid_support";
}

/// <summary>
/// The BlueID browser session cookie, shared by BlueID.Web (sets it) and BlueID.Api (reads it; same Data Protection
/// key ring in PostgreSQL). Every request re-checks the session row (<see cref="SessionService.ValidateAsync"/>), so
/// disabling an account or revoking a session ends access to BlueID's own pages at once.
/// </summary>
public static class SessionCookie
{
    public const string Scheme = "bid";
    public const string CsrfHeader = "X-BlueID-CSRF";

    public static void AddBlueIdSessionCookie(this IServiceCollection services, bool plainHttpAllowed, bool isApi)
    {
        services.AddDataProtection().SetApplicationName("blueid").PersistKeysToDbContext<BlueIdDbContext>();
        // The key ring is encrypted at rest with the master key (MasterKey is registered by AddBlueIdOAuthCore).
        services.AddOptions<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>()
            .Configure<Infrastructure.Security.MasterKey>((o, master) => o.XmlEncryptor = new Infrastructure.Security.MasterKeyXmlEncryptor(master));
        services.AddSingleton(new BrowserAccounts.Options(plainHttpAllowed));
        services.AddAuthentication(Scheme).AddCookie(Scheme, o =>
        {
            // __Host- prefix: Secure, Path=/, no Domain (cannot be set by a sibling subdomain).
            o.Cookie.Name = plainHttpAllowed ? "bid_session" : "__Host-bid_session";
            o.Cookie.HttpOnly = true;
            o.Cookie.SameSite = SameSiteMode.Lax;
            o.Cookie.SecurePolicy = plainHttpAllowed ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
            o.Cookie.Path = "/";
            o.LoginPath = "/login";
            o.LogoutPath = "/logout";
            o.AccessDeniedPath = "/login";
            o.ExpireTimeSpan = SessionService.DefaultLifetime;
            o.SlidingExpiration = true;
            // Another person signing in on this browser keeps the active session as one of its accounts (docs/00 D33).
            o.Events.OnSigningIn = ctx => BrowserAccounts.OnSigningInAsync(ctx.HttpContext, ctx.Principal!);
            o.Events.OnValidatePrincipal = async ctx =>
            {
                var p = ctx.Principal!;
                var hasIds = Guid.TryParse(p.FindFirstValue(BidClaims.Subject), out var uid) & Guid.TryParse(p.FindFirstValue(BidClaims.Session), out var sid);
                var ok = hasIds &&
                         (await ctx.HttpContext.RequestServices.GetRequiredService<SessionService>()
                             .ValidateAsync(uid, sid, p.FindFirstValue(BidClaims.Stamp) ?? "", ctx.HttpContext.RequestAborted)).IsValid;
                if (!ok)
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(Scheme);
                    return;
                }

                // Conditional access again for BlueID's own pages, at most every Interval per cookie (SessionAccessCheck).
                var check = ctx.HttpContext.RequestServices.GetRequiredService<Access.SessionAccessCheck>();
                var now = DateTimeOffset.UtcNow;
                var checkedAt = long.TryParse(p.FindFirstValue(BidClaims.AccessCheckedAt), out var at) ? DateTimeOffset.FromUnixTimeSeconds(at) : DateTimeOffset.MinValue;
                if (now - checkedAt < check.Interval)
                {
                    return;
                }

                if (!await check.AllowedAsync(uid, sid, ctx.HttpContext.Connection.RemoteIpAddress?.ToString(),
                        ctx.HttpContext.Request.Headers.UserAgent.ToString(), ctx.HttpContext.RequestAborted))
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(Scheme);
                    return;
                }

                var id = (ClaimsIdentity)p.Identity!;
                id.FindAll(BidClaims.AccessCheckedAt).ToList().ForEach(c => id.RemoveClaim(c));
                id.AddClaim(new Claim(BidClaims.AccessCheckedAt, now.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
                ctx.ShouldRenew = true;
            };
            if (isApi)
            {
                // The API answers 401/403 in its envelope instead of redirecting to the sign-in page.
                o.Events.OnRedirectToLogin = ctx => ApiResponses.WriteErrorAsync(ctx.HttpContext, HttpStatusCode.Unauthorized, "unauthorized");
                o.Events.OnRedirectToAccessDenied = ctx => ApiResponses.WriteErrorAsync(ctx.HttpContext, HttpStatusCode.Forbidden, "forbidden");
            }
        });
        services.AddAuthorization();
        services.AddScoped<ICurrentUser, HttpCurrentUser>();
    }

    public static ClaimsPrincipal Principal(User user, Session session)
    {
        var id = new ClaimsIdentity(Scheme, BidClaims.Subject, null);
        id.AddClaim(new Claim(BidClaims.Subject, user.Id.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Tenant, user.TenantId.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Session, session.Id.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Stamp, user.SecurityStamp));
        // The sign-in itself evaluated conditional access.
        id.AddClaim(new Claim(BidClaims.AccessCheckedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
        return new ClaimsPrincipal(id);
    }
}

/// <summary>Sets the tenant of the request from the validated session (runs after authentication).</summary>
public sealed class TenantFromSessionMiddleware(RequestDelegate next)
{
    public Task InvokeAsync(HttpContext http, ITenantContext tenant)
    {
        if (http.User.Identity?.IsAuthenticated == true &&
            Guid.TryParse(http.User.FindFirstValue(BidClaims.Tenant), out var tid) &&
            Guid.TryParse(http.User.FindFirstValue(BidClaims.Subject), out var uid))
        {
            tenant.Set(tid, uid);
        }

        return next(http);
    }
}

/// <summary>
/// Cookie-authenticated API calls that change state must carry the custom header: a cross-site form cannot set it and a
/// cross-origin script needs a CORS pre-flight that BlueID never allows (OWASP CSRF "custom request header").
/// </summary>
public sealed class CsrfHeaderMiddleware(RequestDelegate next)
{
    public Task InvokeAsync(HttpContext http)
    {
        if (!HttpMethods.IsGet(http.Request.Method) && !HttpMethods.IsHead(http.Request.Method) && !HttpMethods.IsOptions(http.Request.Method) &&
            http.Request.Cookies.Keys.Any(k => k.EndsWith("bid_session", StringComparison.Ordinal)) &&
            !http.Request.Headers.ContainsKey(SessionCookie.CsrfHeader))
        {
            return ApiResponses.WriteErrorAsync(http, HttpStatusCode.Forbidden, "csrf_header_missing");
        }

        return next(http);
    }
}

public interface ICurrentUser
{
    Guid UserId { get; }
    Guid TenantId { get; }
    Guid SessionId { get; }
    Directory.Actor Actor { get; }
}

public sealed class HttpCurrentUser(IHttpContextAccessor accessor) : ICurrentUser
{
    private HttpContext Http => accessor.HttpContext ?? throw new InvalidOperationException("No HTTP context.");

    public Guid UserId => Guid.Parse(Http.User.FindFirstValue(BidClaims.Subject) ?? throw new UnauthorizedAccessException());
    public Guid TenantId => Guid.Parse(Http.User.FindFirstValue(BidClaims.Tenant) ?? throw new UnauthorizedAccessException());
    public Guid SessionId => Guid.Parse(Http.User.FindFirstValue(BidClaims.Session) ?? throw new UnauthorizedAccessException());

    /// <summary>In a support session every action is recorded as done through support, naming the operator (docs/00 D41).</summary>
    public Directory.Actor Actor => new(UserId, Http.User.FindFirstValue(BidClaims.Support) is { } op ? "support: " + op : null,
        Http.Connection.RemoteIpAddress?.ToString(), Http.Request.Headers.UserAgent.ToString());
}

/// <summary>Endpoint needs a signed-in user holding this permission in their tenant (lesson 3: [Authorize] alone is not a guard).</summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = true)]
public sealed class RequirePermissionAttribute(string permission) : Attribute, IAsyncAuthorizationFilter
{
    public string Permission { get; } = permission;

    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var http = context.HttpContext;
        if (http.User.Identity?.IsAuthenticated != true || !Guid.TryParse(http.User.FindFirstValue(BidClaims.Subject), out var uid))
        {
            context.Result = new ChallengeResult(SessionCookie.Scheme);
            return;
        }

        // User administration may come from an org-unit-scoped role (the handler then checks the target); everything else
        // needs the permission tenant-wide.
        var service = http.RequestServices.GetRequiredService<PermissionService>();
        var perms = Permissions.OrgUnitScoped.Contains(Permission) ? await service.GetAsync(uid, http.RequestAborted) : await service.TenantWideAsync(uid, http.RequestAborted);
        if (!perms.Contains(Permission))
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "forbidden")) { StatusCode = StatusCodes.Status403Forbidden };
        }
    }
}

/// <summary>Endpoint acts only on the caller's own data (/me): needs a session, the handler scopes by the caller's id.</summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class)]
public sealed class SelfGuardedAttribute(string reason) : Attribute, IAuthorizationFilter
{
    public string Reason { get; } = reason;

    public void OnAuthorization(AuthorizationFilterContext context)
    {
        if (context.HttpContext.User.Identity?.IsAuthenticated != true)
        {
            context.Result = new ChallengeResult(SessionCookie.Scheme);
            return;
        }

        // docs/00 D41: support sees the person's own account but changes nothing of it (password, sign-in methods, settings).
        if (!HttpMethods.IsGet(context.HttpContext.Request.Method) && context.HttpContext.User.FindFirstValue(BidClaims.Support) is not null)
        {
            context.Result = new ObjectResult(ApiResponses.Error(context.HttpContext, "support_session_read_only"))
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }
    }
}
