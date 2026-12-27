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
using Microsoft.EntityFrameworkCore;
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
    /// <summary>Contract 1.87 (docs/00 D170): a partner's person: their name with the partner's.</summary>
    public const string Partner = "bid_partner";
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
                var verdict = hasIds
                    ? await ctx.HttpContext.RequestServices.GetRequiredService<SessionService>()
                        .ValidateAsync(uid, sid, p.FindFirstValue(BidClaims.Stamp) ?? "", ctx.HttpContext.RequestAborted)
                    : null;
                var ok = verdict is { IsValid: true };
                if (ok && await SupportClaimAsync(ctx.HttpContext, (ClaimsIdentity)p.Identity!, verdict!.SupportGrantId))
                {
                    ctx.ShouldRenew = true;
                }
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

                var access = await check.CheckAsync(uid, sid, ctx.HttpContext.Request.Path, ctx.HttpContext.Connection.RemoteIpAddress?.ToString(),
                    ctx.HttpContext.Request.Headers.UserAgent.ToString(), ctx.HttpContext.RequestAborted);
                if (access == Access.SessionAccess.AllowedForPasswordChange)
                {
                    return;
                }

                if (access == Access.SessionAccess.Refused)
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

    /// <summary>
    /// The support claim follows the session row (docs/00 D41): added when the session is a support session — whichever way the cookie
    /// was built (support start, account switcher, guest resume) — removed when it is not. True when the identity changed.
    /// </summary>
    private static async Task<bool> SupportClaimAsync(HttpContext http, ClaimsIdentity id, Guid? grantId)
    {
        var claim = id.FindFirst(BidClaims.Support);
        if (grantId is null)
        {
            if (claim is null)
            {
                return false;
            }

            id.RemoveClaim(claim);
            return true;
        }

        if (claim is not null)
        {
            return false;
        }

        var operatorName = await http.RequestServices.GetRequiredService<BlueIdDbContext>().SupportGrants.IgnoreQueryFilters()
            .Where(g => g.Id == grantId).Select(g => g.OperatorName).FirstAsync(http.RequestAborted);
        id.AddClaim(new Claim(BidClaims.Support, operatorName));
        return true;
    }

    /// <summary>
    /// A support session reads; it writes nothing through BlueID's own APIs and pages (docs/00 D41). A POST that only computes an answer
    /// (what-if) carries [ReadOnlyPost] and stays allowed (BUG-119).
    /// </summary>
    public static bool SupportWriteRefused(HttpContext http) =>
        !HttpMethods.IsGet(http.Request.Method) && !HttpMethods.IsHead(http.Request.Method) && http.User.FindFirstValue(BidClaims.Support) is not null &&
        http.GetEndpoint()?.Metadata.GetMetadata<ReadOnlyPostAttribute>() is null;

    /// <param name="accessChecked">
    /// The sign-in itself evaluated conditional access; false when it left a password change owed (docs/00 D119), so the very next request
    /// is evaluated instead of the one after <see cref="Access.SessionAccessCheck.Interval"/>.
    /// </param>
    public static ClaimsPrincipal Principal(User user, Session session, bool accessChecked = true)
    {
        var id = new ClaimsIdentity(Scheme, BidClaims.Subject, null);
        id.AddClaim(new Claim(BidClaims.Subject, user.Id.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Tenant, user.TenantId.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Session, session.Id.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Stamp, user.SecurityStamp));
        if (user.AccountType == AccountType.Partner)
        {
            id.AddClaim(new Claim(BidClaims.Partner, user.DisplayName));
        }

        if (accessChecked)
        {
            id.AddClaim(new Claim(BidClaims.AccessCheckedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }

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
        // Administration exports are GETs that record an audit entry and stream a whole tenant (BUG-114): they need the header too, so a
        // navigation from another site neither runs them nor leaves a forged "exported" entry. The portal downloads them with fetch.
        var write = !HttpMethods.IsGet(http.Request.Method) && !HttpMethods.IsHead(http.Request.Method) && !HttpMethods.IsOptions(http.Request.Method);
        var adminExport = http.Request.Path.StartsWithSegments("/admin/v1") && http.Request.Path.Value!.Contains("/export", StringComparison.Ordinal);
        if ((write || adminExport) &&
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

    /// <summary>
    /// In a support session every action is recorded as done through support, naming the operator (docs/00 D41); with a bearer token
    /// (contract 1.23) as done through the application, naming it.
    /// </summary>
    public Directory.Actor Actor => new(UserId, Http.User.FindFirstValue(BidClaims.Support) is { } op ? "support: " + op
            : Http.User.FindFirstValue(BidClaims.Partner) is { } partner ? "partner: " + partner
            : Http.User.FindFirstValue(AdminBearerMiddleware.ViaClaim) is { } via ? "via: " + via : null,
        Http.Connection.RemoteIpAddress?.ToString(), Http.Request.Headers.UserAgent.ToString());
}

/// <summary>Endpoint needs a signed-in user holding this permission in their tenant (lesson 3: [Authorize] alone is not a guard).</summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = true)]
public sealed class RequirePermissionAttribute(string permission) : Attribute, IAsyncAuthorizationFilter
{
    public string Permission { get; } = permission;

    /// <summary>Contract 1.48: a group endpoint that org-unit administrators may call too; its handler checks the group's unit.</summary>
    public bool Units { get; init; }

    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var http = context.HttpContext;
        if (http.User.Identity?.IsAuthenticated != true || !Guid.TryParse(http.User.FindFirstValue(BidClaims.Subject), out var uid))
        {
            context.Result = new ChallengeResult(SessionCookie.Scheme);
            return;
        }

        // User and group administration may come from an org-unit-scoped role (the handler then checks the target); everything else
        // needs the permission tenant-wide.
        var service = http.RequestServices.GetRequiredService<PermissionService>();
        var units = Units || Permission is Permissions.UsersRead or Permissions.UsersWrite or Permissions.UsersSecurity;
        var perms = units && Permissions.OrgUnitScoped.Contains(Permission) ? await service.GetAsync(uid, http.RequestAborted) : await service.TenantWideAsync(uid, http.RequestAborted);
        if (!perms.Contains(Permission))
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "forbidden")) { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        // docs/00 D41: support may look at the administration, not change it (no passwords, roles, apps that outlive the grant).
        if (SessionCookie.SupportWriteRefused(http))
        {
            context.Result = new ObjectResult(ApiResponses.Error(http, "support_session_read_only")) { StatusCode = StatusCodes.Status403Forbidden };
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

        // Contract 1.87 (D170): a partner's account is made and ended by the relationship; it has no settings or sign-in methods of its own.
        if (context.HttpContext.User.FindFirstValue(BidClaims.Partner) is not null && !HttpMethods.IsGet(context.HttpContext.Request.Method) &&
            !HttpMethods.IsHead(context.HttpContext.Request.Method) && context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<ReadOnlyPostAttribute>() is null)
        {
            context.Result = new ObjectResult(ApiResponses.Error(context.HttpContext, "partner_account_managed")) { StatusCode = StatusCodes.Status403Forbidden };
            return;
        }

        // docs/00 D41: support sees the person's own account but changes nothing of it (password, sign-in methods, settings).
        if (SessionCookie.SupportWriteRefused(context.HttpContext))
        {
            context.Result = new ObjectResult(ApiResponses.Error(context.HttpContext, "support_session_read_only"))
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }
    }
}

/// <summary>A POST that changes nothing (it only computes an answer): allowed in a support session (docs/00 D41).</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class ReadOnlyPostAttribute : Attribute;

