using BlueID.Application.Web;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace BlueID.Web.Services;

/// <summary>
/// docs/00 D41 (BUG-068): a support session acts as nobody on BlueID's own pages. Every page POST is refused in a support session except
/// the pages that start a new sign-in or move between the browser's accounts — those act for whoever signs in next, not for the person
/// being supported. A new page must be classified here (scan test <c>Every_page_post_is_classified_for_support_sessions</c>).
/// </summary>
public sealed class SupportPageFilter : IAsyncPageFilter
{
    /// <summary>Pages whose POST starts or ends a sign-in instead of acting for the signed-in person.</summary>
    public static readonly IReadOnlySet<string> SignInPages = new HashSet<string>(StringComparer.Ordinal)
    {
        "/Accounts", "/Logout", "/Login", "/LoginMfa", "/LoginEnrol", "/ForgotPassword", "/ResetPassword", "/ChangePassword", "/GuestSignIn",
        "/SignUp", "/SignUpComplete", "/LoginCertificate", "/LoginCertificateComplete",
    };

    /// <summary>Pages whose POST acts for the signed-in person (consent, device approval, accepting an invitation, opening a guest session).</summary>
    public static readonly IReadOnlySet<string> PersonPages = new HashSet<string>(StringComparer.Ordinal)
    {
        "/Device", "/Invite", "/SwitchTenant", "/LoginNudge", "/Terms",
    };

    /// <summary>
    /// Pages that refuse support writes themselves in a way the protocol needs: the consent page turns any answer into a denial and
    /// sends it back to the application (access_denied at its redirect URI), where a bare 403 would leave the sign-in hanging.
    /// </summary>
    public static readonly IReadOnlySet<string> SelfGuardedPages = new HashSet<string>(StringComparer.Ordinal) { "/Consent" };

    public Task OnPageHandlerSelectionAsync(PageHandlerSelectedContext context) => Task.CompletedTask;

    public async Task OnPageHandlerExecutionAsync(PageHandlerExecutingContext context, PageHandlerExecutionDelegate next)
    {
        var page = context.ActionDescriptor.ViewEnginePath;
        if (SessionCookie.SupportWriteRefused(context.HttpContext) && !SignInPages.Contains(page) && !SelfGuardedPages.Contains(page))
        {
            context.Result = new ContentResult
            {
                StatusCode = StatusCodes.Status403Forbidden, ContentType = "text/plain; charset=utf-8",
                Content = BlueID.Infrastructure.Localization.JsonStringLocalizerFactory.Get("error.support_session_read_only", System.Globalization.CultureInfo.CurrentUICulture),
            };
            return;
        }

        await next();
    }
}
