using System.Net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace BlueID.Web.Services;

/// <summary>
/// R6 of BlueMail (contract 1.19, BUG-121a): the sign-in pages send <c>form-action 'self'</c>, and Chrome applies form-action to every
/// redirect that follows a form submission. A page POST that ends with a redirect into the protocol (<c>/connect/authorize</c>, the SAML
/// continuation) would then be stopped at the last hop — the 302 from /connect/authorize to the application's redirect URI with
/// <c>response_mode=query</c>. Such a POST answers instead with a small page that navigates by meta refresh: a new navigation, not a
/// form redirect, so form-action no longer applies (the same way the federation start avoids it, BUG-032). Every redirect target here
/// is local (the pages only ever redirect to their checked return URL), and it is HTML-encoded.
/// </summary>
public sealed class ProtocolContinuationFilter : IAsyncPageFilter
{
    private static readonly string[] ProtocolPrefixes = ["/connect/", "/saml/"];

    public Task OnPageHandlerSelectionAsync(PageHandlerSelectedContext context) => Task.CompletedTask;

    public async Task OnPageHandlerExecutionAsync(PageHandlerExecutingContext context, PageHandlerExecutionDelegate next)
    {
        var executed = await next();
        if (!HttpMethods.IsPost(context.HttpContext.Request.Method))
        {
            return;
        }

        var target = executed.Result switch
        {
            LocalRedirectResult l => l.Url,
            RedirectResult r when r.Url.StartsWith('/') && !r.Url.StartsWith("//", StringComparison.Ordinal) => r.Url,
            _ => null,
        };
        if (target is not null && ProtocolPrefixes.Any(p => target.StartsWith(p, StringComparison.Ordinal)))
        {
            executed.Result = Continue(target);
        }
    }

    /// <summary>The navigation page: meta refresh plus a link for browsers that do not follow it; no script (CSP).</summary>
    public static ContentResult Continue(string localUrl)
    {
        var url = WebUtility.HtmlEncode(localUrl);
        return new ContentResult
        {
            ContentType = "text/html; charset=utf-8",
            StatusCode = StatusCodes.Status200OK,
            Content = "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">" +
                      $"<meta http-equiv=\"refresh\" content=\"0;url={url}\"><title>BlueID</title></head>" +
                      $"<body><p><a id=\"continue\" href=\"{url}\">Continue</a></p></body></html>",
        };
    }
}
