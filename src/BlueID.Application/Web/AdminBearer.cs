using System.Net;
using System.Security.Claims;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Web;

/// <summary>
/// Contract 1.23 (BlueAdmin B-02, B-07, docs/00 D56): <c>/admin/v1</c> also takes a delegated bearer token for <c>{issuer}/directory</c>
/// with <c>admin.read</c> (reads) or <c>admin.readwrite</c> (everything), next to the portal's session cookie. The token is turned into
/// the same principal the cookie gives (sub, tid, sid, the support marker), so every endpoint keeps its own guard — the administrator's
/// roles are checked by <see cref="RequirePermissionAttribute"/> exactly as for the portal; the token adds no right of its own.
/// Refused: application tokens, guests, a token of an application that is not first-party, a session that ended, a user who is not
/// active, a tenant that is not active. Runs after authentication, before the tenant is set from the principal.
/// </summary>
public sealed class AdminBearerMiddleware(RequestDelegate next)
{
    public const string ReadScope = "admin.read";
    public const string WriteScope = "admin.readwrite";

    /// <summary>Claim on the principal built from a token: the application the administrator works through (audit, <see cref="HttpCurrentUser"/>).</summary>
    public const string ViaClaim = "bid_via";

    public async Task InvokeAsync(HttpContext http, BlueIdDbContext db)
    {
        if (!http.Request.Path.StartsWithSegments("/admin/v1") ||
            !http.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.Ordinal))
        {
            await next(http);
            return;
        }

        var auth = await http.AuthenticateAsync(DirectoryBearer.Scheme);
        if (!auth.Succeeded || auth.Principal is not { } p || !Guid.TryParse(p.FindFirstValue("tid"), out var tid) ||
            !Guid.TryParse(p.FindFirstValue("sub"), out var sub) || !Guid.TryParse(p.FindFirstValue("sid"), out var sid) ||
            p.FindFirstValue("idtyp") == "app")
        {
            await RefuseAsync(http, HttpStatusCode.Unauthorized, "unauthorized", "Bearer error=\"invalid_token\"");
            return;
        }

        var granted = p.FindAll("scp").SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.Ordinal);
        var readOnly = HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method) ||
                       http.GetEndpoint()?.Metadata.GetMetadata<ReadOnlyPostAttribute>() is not null;
        if (!(granted.Contains(WriteScope) || (readOnly && granted.Contains(ReadScope))))
        {
            var needed = readOnly ? $"{ReadScope} {WriteScope}" : WriteScope;
            await RefuseAsync(http, HttpStatusCode.Forbidden, "insufficient_scope", $"Bearer error=\"insufficient_scope\", scope=\"{needed}\"");
            return;
        }

        var clientId = p.FindFirstValue("client_id") ?? p.FindFirstValue("azp");
        // Second lock behind the seeding (only BlueAdmin's application is given admin.*): a first-party application, still enabled.
        var firstParty = clientId is not null && await db.ClientApplications.IgnoreQueryFilters()
            .AnyAsync(a => a.ClientId == clientId && a.FirstParty && a.Enabled && a.DeletedAt == null, http.RequestAborted);
        var tenantStatus = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == tid && t.DeletedAt == null)
            .Select(t => (TenantStatus?)t.Status).FirstOrDefaultAsync(http.RequestAborted);
        if (tenantStatus == TenantStatus.Suspended)
        {
            await RefuseAsync(http, HttpStatusCode.Forbidden, "tenant_suspended", null);
            return;
        }

        // The person is still signed in (the session the token came from), active, a member (guests administer nothing). Every rule of
        // the cookie's session check applies (BUG-144: a support session ends with its grant and operator), so it is the same code.
        var loaded = firstParty && tenantStatus is TenantStatus.Active or TenantStatus.Trial
            ? await http.RequestServices.GetRequiredService<Auth.SessionService>().LoadValidAsync(sub, sid, http.RequestAborted)
            : null;
        var session = loaded is not null && loaded.User.TenantId == tid && loaded.User.AccountType != AccountType.Guest ? loaded.Session : null;
        if (session is null)
        {
            await RefuseAsync(http, HttpStatusCode.Unauthorized, "unauthorized", "Bearer error=\"invalid_token\"");
            return;
        }

        var id = new ClaimsIdentity(DirectoryBearer.Scheme, BidClaims.Subject, null);
        id.AddClaim(new Claim(BidClaims.Subject, sub.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Tenant, tid.ToString("D")));
        id.AddClaim(new Claim(BidClaims.Session, sid.ToString("D")));
        id.AddClaim(new Claim(ViaClaim, clientId!));
        if (loaded!.User.AccountType == AccountType.Partner)
        {
            id.AddClaim(new Claim(BidClaims.Partner, loaded.User.DisplayName));
        }

        if (session.SupportGrantId is { } grant)
        {
            // docs/00 D41: a token from a support session reads only, like the support cookie.
            var operatorName = await db.SupportGrants.IgnoreQueryFilters().Where(g => g.Id == grant).Select(g => g.OperatorName).FirstAsync(http.RequestAborted);
            id.AddClaim(new Claim(BidClaims.Support, operatorName));
        }

        http.User = new ClaimsPrincipal(id);
        await next(http);
    }

    private static Task RefuseAsync(HttpContext http, HttpStatusCode status, string code, string? challenge)
    {
        if (challenge is not null)
        {
            http.Response.Headers.WWWAuthenticate = challenge;
        }

        return ApiResponses.WriteErrorAsync(http, status, code);
    }
}
