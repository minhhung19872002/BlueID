using System.Security.Claims;
using System.Text.Json;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Web.Pages;

/// <summary>
/// Consent for third-party applications (PROMPT 6.1): application name, publisher and the permissions asked. Blue
/// products (first party) never reach this page. The decision goes back to /connect/authorize.
/// Contract 1.33 (B-28, docs/00 D73): when the person may not consent (the tenant turned it off, or a permission needs an administrator) the
/// page is in request mode: the person asks the administrators with a reason, or sees the request already waiting, and goes back to the
/// application with access_denied.
/// </summary>
public sealed class ConsentModel(BlueIdDbContext db, IOpenIddictScopeManager scopeManager, TimeProvider clock, ConsentRequests requests) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>The scopes of a pushed request (PAR), which its URL does not show (BUG-218).</summary>
    [BindProperty(SupportsGet = true)]
    public string? Scope { get; set; }

    public ClientApplication? App { get; private set; }
    public IReadOnlyList<(string Scope, string Text)> Permissions { get; private set; } = [];

    /// <summary>The person may not consent here: ask an administrator instead (1.33).</summary>
    public bool RequestMode { get; private set; }

    /// <summary>Contract 1.34 (B-29): the person's organisation blocked the application: no consent and no request, only the way back.</summary>
    public bool Blocked { get; private set; }

    /// <summary>The person's request for this application already waiting (request mode).</summary>
    public ConsentRequest? Pending { get; private set; }

    [BindProperty]
    public string? Reason { get; set; }

    public bool ReasonInvalid { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LoadAsync(ct) ? Page() : Redirect("/login");

    public async Task<IActionResult> OnPostAsync(string decision, CancellationToken ct)
    {
        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        if (!cookie.Succeeded || !await LoadAsync(ct))
        {
            return Redirect("/login");
        }

        var denied = ReturnUrl + "&" + Controllers.OidcController.DeniedMarker + "=1";
        // docs/00 D41: a support session leaves no consent (and no request) behind in the person's name.
        if (decision is not ("allow" or "request") || SessionCookie.SupportWriteRefused(HttpContext))
        {
            return LocalRedirect(denied);
        }

        // Contract 1.34 (B-29): blocked since the page was shown — neither a consent nor a request is written.
        if (Blocked)
        {
            return LocalRedirect(denied);
        }

        var userId = Guid.Parse(cookie.Principal!.FindFirstValue(BidClaims.Subject)!);
        var tenantId = Guid.Parse(cookie.Principal!.FindFirstValue(BidClaims.Tenant)!);
        if (decision == "request")
        {
            if (!RequestMode)
            {
                return LocalRedirect(denied);
            }

            if (Pending is null)
            {
                var reason = Infrastructure.Text.Identifiers.CleanText(Reason ?? "");
                if (reason.Length is 0 or > 500)
                {
                    ReasonInvalid = true;
                    return Page();
                }

                Pending = await requests.RequestAsync(tenantId, userId, App!, Permissions.Select(p => p.Scope), reason,
                    new BlueID.Application.Directory.Actor(userId, null, HttpContext.Connection.RemoteIpAddress?.ToString(),
                        Request.Headers.UserAgent.ToString()), ct);
            }

            return Page();
        }

        // The page offers no consent in request mode (tenant forbids it, or a permission needs an administrator); a direct POST is refused.
        if (RequestMode)
        {
            return LocalRedirect(denied);
        }

        var scopes = Permissions.Select(p => p.Scope).ToHashSet(StringComparer.Ordinal);
        // A person's consent never covers what needs an administrator's (BUG-103), whatever the return URL asked for.
        scopes.ExceptWith(await Application.OAuth.AdminConsentScopes.OfAsync(db, scopes, ct));
        var existing = await db.Consents.IgnoreQueryFilters()
            .FirstOrDefaultAsync(c => c.ApplicationId == App!.Id && c.TenantId == tenantId && c.UserId == userId && c.RevokedAt == null && c.DeletedAt == null, ct);
        if (existing is null)
        {
            db.Consents.Add(new Consent { TenantId = tenantId, ApplicationId = App!.Id, UserId = userId, Scopes = JsonSerializer.Serialize(scopes), GrantedAt = clock.GetUtcNow() });
        }
        else
        {
            scopes.UnionWith(JsonSerializer.Deserialize<string[]>(existing.Scopes) ?? []);
            existing.Scopes = JsonSerializer.Serialize(scopes.Order(StringComparer.Ordinal));
            existing.GrantedAt = clock.GetUtcNow();
        }

        await db.SaveChangesAsync(ct);
        return LocalRedirect(ReturnUrl!);
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        // Only a local authorize URL comes back here (no open redirect).
        if (string.IsNullOrEmpty(ReturnUrl) || !ReturnUrl.StartsWith("/connect/authorize?", StringComparison.Ordinal) || !Url.IsLocalUrl(ReturnUrl))
        {
            return false;
        }

        var query = QueryHelpers.ParseQuery(new Uri("http://x" + ReturnUrl).Query);
        var clientId = query.TryGetValue("client_id", out var c) ? c.ToString() : null;
        App = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == clientId && a.DeletedAt == null && a.Enabled, ct);
        if (App is null)
        {
            return false;
        }

        var list = new List<(string, string)>();
        foreach (var scope in (query.TryGetValue("scope", out var s) ? s.ToString() : Scope ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal))
        {
            var text = ApplicationRegistry.OidcScopes.Contains(scope, StringComparer.Ordinal)
                ? "consent.scope." + scope.Replace('.', '_')
                : (await scopeManager.FindByNameAsync(scope, ct) is { } entity ? await scopeManager.GetDescriptionAsync(entity, ct) : null) ?? scope;
            list.Add((scope, text));
        }

        Permissions = list;
        if (await HttpContext.AuthenticateAsync(SessionCookie.Scheme) is { Succeeded: true } signedIn)
        {
            var tenantId = Guid.Parse(signedIn.Principal!.FindFirstValue(BidClaims.Tenant)!);
            var userId = Guid.Parse(signedIn.Principal!.FindFirstValue(BidClaims.Subject)!);
            Blocked = await BlockedApps.IsBlockedAsync(db, App.Id, tenantId, ct);
            if (Blocked)
            {
                return true;
            }

            var scopes = list.Select(p => p.Item1).ToList();
            var adminOnly = await AdminConsentScopes.OfAsync(db, scopes, ct);
            RequestMode = !await BlueID.Application.OAuth.UserConsent.MayConsentAsync(db, tenantId, App, scopes, ct) ||
                          (adminOnly.Count > 0 && !adminOnly.IsSubsetOf(await AdminConsentScopes.GrantedByAdminAsync(db, App.Id, tenantId, ct)));
            Pending = RequestMode ? await requests.PendingAsync(tenantId, userId, App.Id, ct) : null;
        }

        return true;
    }
}
