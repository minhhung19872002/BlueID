using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Guests;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace BlueID.Web.Pages;

/// <summary>
/// Redeeming a guest invitation (PROMPT 6.4): an address that belongs to a BlueID account is redeemed by signing in with
/// that account (then working there through /switch); any other address proves itself with a code sent to it.
/// </summary>
[Microsoft.AspNetCore.RateLimiting.EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class InviteModel(Invitations invitations, GuestSessions guestSessions, GuestAccess access, IDirectoryWriter writer, PolicyReader policies)
    : PageModel
{
    [BindProperty(SupportsGet = true, Name = "token")]
    public string? Token { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    public OpenInvitation? Invitation { get; private set; }
    /// <summary>The invitation belongs to a BlueID account and someone else (or nobody) is signed in.</summary>
    public bool SignInNeeded { get; private set; }
    public bool CodeStep { get; private set; }
    public string? Message { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
        {
            return Page();
        }

        if (Invitation!.HomeUserId is { } homeId)
        {
            var current = await guestSessions.CurrentAsync(HttpContext, ct);
            SignInNeeded = current?.BaseUser.Id != homeId;
        }

        return Page();
    }

    /// <summary>Accept with the signed-in home account.</summary>
    public async Task<IActionResult> OnPostAcceptAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || Invitation!.HomeUserId is not { } homeId)
        {
            return Page();
        }

        var current = await guestSessions.CurrentAsync(HttpContext, ct);
        if (current?.BaseUser.Id != homeId)
        {
            SignInNeeded = true;
            return Page();
        }

        if (!await access.AllowedAsync(Invitation.Tenant.Id, current.BaseUser.TenantId, ct))
        {
            Message = "invite.cross_tenant_blocked";
            return Page();
        }

        await writer.AcceptInvitationAsync(Invitation.Tenant.Id, Invitation.Guest.Id, homeId, Actor(current.BaseUser.Id, current.BaseUser.UserPrincipalName), ct);
        return Redirect("/switch?tenant=" + Invitation.Tenant.Id + "&ReturnUrl=" + Uri.EscapeDataString("/portal/"));
    }

    /// <summary>No BlueID account: a code to the invited address.</summary>
    public async Task<IActionResult> OnPostSendCodeAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || Invitation!.HomeUserId is not null)
        {
            return Page();
        }

        await invitations.SendCodeAsync(Invitation.Guest, ct);
        CodeStep = true;
        return Page();
    }

    public async Task<IActionResult> OnPostVerifyAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || Invitation!.HomeUserId is not null)
        {
            return Page();
        }

        if (!await invitations.VerifyCodeAsync(Invitation.Guest, Code, ct))
        {
            CodeStep = true;
            Message = "invite.code_wrong";
            return Page();
        }

        // docs/00 D21: an e-mail code is one factor; an organisation that requires MFA cannot take code-only guests.
        if ((await policies.MfaAsync(Invitation.Tenant.Id, ct)).Required)
        {
            Message = "invite.mfa_unavailable";
            return Page();
        }

        await writer.AcceptInvitationAsync(Invitation.Tenant.Id, Invitation.Guest.Id, null, Actor(Invitation.Guest.Id, Invitation.Guest.Mail), ct);
        var accepted = Invitation.Guest;
        accepted.InvitationState = GuestStates.Accepted;
        return await guestSessions.OpenAsync(HttpContext, accepted, ["otp"], null, ct) is null ? RedirectToPage("/Invite") : LocalRedirect("/portal/");
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        Invitation = await invitations.OpenAsync(Token, ct);
        if (Invitation is null)
        {
            Message = "invite.invalid";
            return false;
        }

        return true;
    }

    private Actor Actor(Guid id, string? name) =>
        new(id, name, HttpContext.Connection.RemoteIpAddress?.ToString(), HttpContext.Request.Headers.UserAgent.ToString());
}
