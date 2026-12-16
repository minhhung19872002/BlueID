using System.Security.Claims;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Terms of use (docs/00 D96, docs/13 rows 1g, 12h): a conditional access policy requires them for an application; the person reads and
/// accepts the current version here with their session, then the protocol request (authorize, SAML, device) continues. Declining lets
/// nothing through. Only the person's own tenant's terms are shown.
/// </summary>
public sealed class TermsModel(BlueIdDbContext db, IDirectoryWriter writer) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public Guid Id { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public int Version { get; set; }

    public TermsOfUse? Terms { get; private set; }

    public bool Declined { get; private set; }

    public bool Changed { get; private set; }

    public IEnumerable<string> Paragraphs =>
        (Terms?.Text ?? "").Split("\n\n", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public string Back => SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Signed() is not { } who)
        {
            return Redirect("/login?ReturnUrl=" + Uri.EscapeDataString(Request.Path + Request.QueryString));
        }

        Terms = await LoadAsync(who.Tenant, ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAcceptAsync(CancellationToken ct)
    {
        if (Signed() is not { } who || SessionCookie.SupportWriteRefused(HttpContext))
        {
            return LocalRedirect(Back);
        }

        try
        {
            await writer.AcceptTermsOfUseAsync(who.Tenant, who.User, Id, Version, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        }
        catch (AppException e) when (e.Code == "terms_changed")
        {
            // Changed while the person read it: show the new version.
            Terms = await LoadAsync(who.Tenant, ct);
            Changed = true;
            return Page();
        }
        catch (AppException e) when (e.Code == "terms_not_found")
        {
        }

        return LocalRedirect(Back);
    }

    public async Task<IActionResult> OnPostDeclineAsync(CancellationToken ct)
    {
        if (Signed() is not { } who)
        {
            return LocalRedirect(Back);
        }

        Terms = await LoadAsync(who.Tenant, ct);
        Declined = true;
        return Page();
    }

    private Task<TermsOfUse?> LoadAsync(Guid tenant, CancellationToken ct) =>
        db.TermsOfUse.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == Id && t.TenantId == tenant && t.DeletedAt == null, ct);

    private (Guid User, Guid Tenant)? Signed() =>
        User.Identity?.IsAuthenticated == true && Guid.TryParse(User.FindFirstValue(BidClaims.Subject), out var u) &&
        Guid.TryParse(User.FindFirstValue(BidClaims.Tenant), out var t)
            ? (u, t)
            : null;
}
