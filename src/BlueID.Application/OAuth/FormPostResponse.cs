using System.Text;
using System.Text.Encodings.Web;
using BlueID.Application.Web;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Http;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// The form_post response page (OAuth 2.0 Form Post Response Mode) under BlueID's strict CSP (BUG-024): OpenIddict's own
/// page submits with an inline script, which <c>script-src 'self'</c> blocks, and posts to the client, which
/// <c>form-action 'self'</c> blocks. This page loads <c>/js/form-post.js</c> instead, keeps a button for browsers without
/// scripts, and widens form-action to the redirect URI's origin for this response only.
/// </summary>
public sealed class FormPostResponse : IOpenIddictServerHandler<ApplyAuthorizationResponseContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyAuthorizationResponseContext>()
        .UseSingletonHandler<FormPostResponse>()
        .SetOrder(OpenIddictServerAspNetCoreHandlers.Authentication.ProcessFormPostResponse.Descriptor.Order - 1)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public async ValueTask HandleAsync(ApplyAuthorizationResponseContext context)
    {
        if (context.ResponseMode != OpenIddictConstants.ResponseModes.FormPost || string.IsNullOrEmpty(context.RedirectUri) ||
            !Uri.TryCreate(context.RedirectUri, UriKind.Absolute, out var target) || context.Transaction.GetHttpRequest()?.HttpContext is not { } http)
        {
            return;
        }

        var html = HtmlEncoder.Default;
        var page = new StringBuilder("<!doctype html><html><head><meta charset=\"utf-8\"><title>BlueID</title><script src=\"/js/form-post.js\" defer></script></head><body>");
        page.Append("<form method=\"post\" id=\"form-post\" action=\"").Append(html.Encode(context.RedirectUri)).Append("\">");
        foreach (var (name, value) in context.Response.GetParameters())
        {
            if ((string?)value is { } v)
            {
                page.Append("<input type=\"hidden\" name=\"").Append(html.Encode(name)).Append("\" value=\"").Append(html.Encode(v)).Append("\">");
            }
        }

        page.Append("<noscript><button type=\"submit\">Continue</button></noscript></form></body></html>");
        http.Items[SecurityHeadersMiddleware.FormActionKey] = target.GetLeftPart(UriPartial.Authority);
        http.Response.StatusCode = StatusCodes.Status200OK;
        http.Response.ContentType = "text/html; charset=utf-8";
        http.Response.Headers.CacheControl = "no-store";
        await http.Response.WriteAsync(page.ToString(), http.RequestAborted);
        context.HandleRequest();
    }
}
