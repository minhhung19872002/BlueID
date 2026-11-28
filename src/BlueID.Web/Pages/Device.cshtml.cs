using System.Security.Claims;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Device authorization (RFC 8628, docs/05 4): the person signed in to BlueID types the code shown by the device, sees
/// which application asks for what, and allows or refuses. Always asked, also for Blue products: a code typed from an
/// e-mail or a chat message is the classic remote phishing of this flow (RFC 8628 5.4).
/// </summary>
public sealed class DeviceModel(BlueIdDbContext db, OAuthTargets targets, DirectoryClaims directoryClaims, BackchannelLogoutQueue backchannel,
    IOpenIddictScopeManager scopeManager, Application.Access.ConditionalAccess access, Application.Auth.SignInService signIn) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "user_code")]
    public string? UserCode { get; set; }

    public ClientApplication? App { get; private set; }
    public IReadOnlyList<string> Permissions { get; private set; } = [];
    /// <summary>A localisation key shown above the form (done, denied, invalid code…).</summary>
    public string? Message { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Request.Query.ContainsKey("done"))
        {
            Message = "device.done";
            return Page();
        }

        if (Request.Query.ContainsKey("denied"))
        {
            Message = "device.denied";
            return Page();
        }

        if (!(await HttpContext.AuthenticateAsync(SessionCookie.Scheme)).Succeeded)
        {
            return Redirect("/login?ReturnUrl=" + Uri.EscapeDataString(Request.Path + Request.QueryString));
        }

        if (!string.IsNullOrWhiteSpace(UserCode) && !await LoadAsync(ct))
        {
            Message = "device.invalid_code";
        }

        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string decision, CancellationToken ct)
    {
        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        if (!cookie.Succeeded)
        {
            return Redirect("/login?ReturnUrl=" + Uri.EscapeDataString("/device"));
        }

        var request = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (!request.Succeeded || request.Principal is null || !await LoadAsync(ct))
        {
            Message = "device.invalid_code";
            return Page();
        }

        if (decision != "allow")
        {
            return Forbid(new AuthenticationProperties { RedirectUri = "/device?denied=1" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var scopes = request.Principal.GetScopes().ToList();
        var (resource, error) = await targets.ValidateAsync(scopes, request.Principal.GetResources(), ct);
        var sessionId = Guid.Parse(cookie.Principal!.FindFirstValue(BidClaims.Session)!);
        var session = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstAsync(s => s.Id == sessionId, ct);
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == session.UserId, ct);
        if (error is not null || (!App!.MultiTenant && App.TenantId != user.TenantId))
        {
            // Same rules as the authorize endpoint: a refused request ends the device's wait with access_denied.
            return Forbid(new AuthenticationProperties { RedirectUri = "/device?denied=1" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        // Conditional access for the device's application (docs/00 D23): blocked → the device is refused; a stronger sign-in
        // needed → the person signs in again here and comes back to the same code.
        var policy = await access.EvaluateAsync(new Application.Access.AccessContext(user, App.ClientId, HttpContext.Connection.RemoteIpAddress?.ToString(),
            Application.Access.ClientTypes.MobileDesktop, TokenClaims.AmrOf(session), session.CreatedAt), ct);
        if (policy.Block)
        {
            await signIn.LogPolicyBlockAsync(user, App.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                policy, ct);
            return Forbid(new AuthenticationProperties { RedirectUri = "/device?denied=1" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (!policy.Satisfied)
        {
            return Redirect("/login?fresh=true" + (policy.RequiredAcr is { } acr ? "&acr=" + acr : "") + "&ReturnUrl=" +
                            Uri.EscapeDataString("/device?user_code=" + UserCode));
        }

        await backchannel.RecordClientAsync(session.Id, user.TenantId, user.Id, App.ClientId, ct);
        var principal = TokenClaims.ForUser(user, new TokenClaims.SessionFacts(session.Id, session.CreatedAt, TokenClaims.AmrOf(session)), scopes, resource,
            await directoryClaims.ForUserAsync(user, resource, ct));
        return SignIn(principal, new AuthenticationProperties { RedirectUri = "/device?done=1" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (!result.Succeeded || result.Principal?.GetPresenters().FirstOrDefault() is not { } clientId)
        {
            return false;
        }

        App = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == clientId && a.DeletedAt == null && a.Enabled, ct);
        if (App is null)
        {
            return false;
        }

        var list = new List<string>();
        foreach (var scope in result.Principal.GetScopes())
        {
            list.Add(ApplicationRegistry.OidcScopes.Contains(scope, StringComparer.Ordinal)
                ? "consent.scope." + scope.Replace('.', '_')
                : (await scopeManager.FindByNameAsync(scope, ct) is { } entity ? await scopeManager.GetDescriptionAsync(entity, ct) : null) ?? scope);
        }

        Permissions = list;
        return true;
    }
}
