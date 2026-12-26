using BlueID.Infrastructure.Localization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace BlueID.Application.Web;

/// <summary>
/// The language asked for with <c>ui_locales</c> (the picker of the pages, or the application that started the sign-in), kept for the
/// following pages until the browser closes (docs/00 D80, BUG-215). Only a language code: nothing is granted by it. Choosing a language
/// in the account settings ends it, so that the newer choice counts.
/// </summary>
public sealed class LanguageCookie : RequestCultureProvider
{
    public static string Name(bool plainHttp) => plainHttp ? "bid_lang" : "__Host-bid_lang";

    public override Task<ProviderCultureResult?> DetermineProviderCultureResult(HttpContext httpContext) =>
        Task.FromResult(Read(httpContext) is { } language ? new ProviderCultureResult(language) : null);

    /// <summary>Keeps the language of this request when <c>ui_locales</c> decided it. Runs right after request localisation.</summary>
    public static void Remember(HttpContext http)
    {
        if (http.Features.Get<IRequestCultureFeature>() is { Provider: QueryStringRequestCultureProvider } chosen
            && chosen.RequestCulture.UICulture.TwoLetterISOLanguageName is var language && Read(http) != language)
        {
            http.Response.Cookies.Append(CookieName(http), language, CookieSettings(http));
        }
    }

    public static void Forget(HttpContext http) => http.Response.Cookies.Delete(CookieName(http), CookieSettings(http));

    private static string? Read(HttpContext http) =>
        http.Request.Cookies[CookieName(http)] is { } value && JsonStringLocalizerFactory.Languages.Contains(value) ? value : null;

    private static string CookieName(HttpContext http) => Name(Plain(http));

    private static bool Plain(HttpContext http)
    {
        var env = http.RequestServices.GetRequiredService<IWebHostEnvironment>();
        return env.IsDevelopment() || env.IsEnvironment("Testing");
    }

    private static CookieOptions CookieSettings(HttpContext http) => new()
    {
        HttpOnly = true,
        Secure = !Plain(http) || http.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        Path = "/",
        IsEssential = true,
    };
}
