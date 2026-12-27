using BlueID.Application.Auth;
using BlueID.Application.Guests;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Work in another organisation as its guest (PROMPT 6.4, docs/00 D21): the person signed in at home opens a guest
/// session in the organisation that invited them, tied to the home session. The organisation's cross-tenant settings
/// decide whether the home MFA counts; when it does not and the organisation requires MFA, a code goes to the invited
/// address. Back to the home organisation is the home session itself.
/// </summary>
[Microsoft.AspNetCore.RateLimiting.EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class SwitchTenantModel(BlueIdDbContext db, GuestSessions guestSessions, GuestAccess access, Invitations invitations, PolicyReader policies,
    ReturnAddress returns, PartnerEntries partners)
    : PageModel
{
    [BindProperty(SupportsGet = true, Name = "tenant")]
    public string? Tenant { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    public string? OrganisationName { get; private set; }
    public string? Message { get; private set; }
    public bool CodeStep { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        // docs/00 D41: a support session opens nothing in the person's other organisations — not even a code sent to their mailbox.
        if (User.FindFirst(Application.Web.BidClaims.Support) is not null)
        {
            Message = "switch.refused";
            return Page();
        }

        return await RunAsync(null, ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct) => await RunAsync(Code ?? "", ct);

    private async Task<IActionResult> RunAsync(string? code, CancellationToken ct)
    {
        var current = await guestSessions.CurrentAsync(HttpContext, ct);
        if (current is null)
        {
            return Redirect("/login?ReturnUrl=" + Uri.EscapeDataString(Request.Path + Request.QueryString));
        }

        // After the code form only a page of BlueID: browsers apply form-action to the redirect that follows a form.
        var back = code is null
            ? await returns.ResolveAsync(HttpContext, Url, ReturnUrl, ct)
            : SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl);
        var target = await ResolveTenantAsync(Tenant, ct);
        if (target is null)
        {
            Message = "switch.unknown";
            return Page();
        }

        OrganisationName = target.Name;
        if (target.Id == current.User.TenantId)
        {
            return Redirect(back);
        }

        if (target.Id == current.BaseUser.TenantId)
        {
            await guestSessions.ResumeAsync(HttpContext, current);
            return Redirect(back);
        }

        var guest = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.TenantId == target.Id && u.HomeUserId == current.BaseUser.Id && u.DeletedAt == null && u.AccountType == AccountType.Guest, ct);
        if (guest is null && await partners.OpenForAsync(current.BaseUser.Id, target.Id, ct) is { } partnership)
        {
            // Contract 1.87 (docs/00 D170): a person of a partner: that entry asks for the second factor and checks everything itself.
            return Redirect($"/partner/{partnership:D}/start?returnUrl=" + Uri.EscapeDataString(ReturnUrl ?? ""));
        }

        if (guest is null || await access.CheckAsync(guest, ct) is { } refused)
        {
            Message = "switch." + (guest is null ? "not_invited" : await access.CheckAsync(guest, ct));
            return Page();
        }

        var settings = await access.SettingsAsync(target.Id, current.BaseUser.TenantId, ct);
        var amr = GuestAccess.GuestAmr(TokenClaims.AmrOf(current.BaseSession), settings.InboundTrustMfa).ToList();
        if ((await policies.MfaAsync(target.Id, ct)).Required && !amr.Contains("mfa"))
        {
            // The organisation does not take the home MFA: its own second step, a code to the invited address.
            if (code is null)
            {
                await invitations.SendCodeAsync(guest, ct);
                CodeStep = true;
                return Page();
            }

            if (!await invitations.VerifyCodeAsync(guest, code, ct))
            {
                CodeStep = true;
                Message = "switch.code_wrong";
                return Page();
            }

            amr.AddRange(["otp", "mfa"]);
        }

        var session = await guestSessions.OpenAsync(HttpContext, guest, amr, current.BaseSession.Id, ct);
        if (session is null)
        {
            Message = "switch.refused";
            return Page();
        }

        return Redirect(back);
    }

    /// <summary>A tenant id, or one of its verified domains.</summary>
    private async Task<Tenant?> ResolveTenantAsync(string? value, CancellationToken ct)
    {
        if (Guid.TryParse(value, out var id))
        {
            return await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == id && t.DeletedAt == null, ct);
        }

        if (!Identifiers.TryNormalizeDomain(value ?? "", out var domain))
        {
            return null;
        }

        return await (from d in db.Domains.IgnoreQueryFilters()
                      join t in db.Tenants.IgnoreQueryFilters() on d.TenantId equals t.Id
                      where d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null && t.DeletedAt == null
                      select t).AsNoTracking().FirstOrDefaultAsync(ct);
    }
}
