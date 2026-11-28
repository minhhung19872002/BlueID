using System.Globalization;
using BlueID.Application.Common;
using BlueID.Infrastructure.Localization;
using Microsoft.Extensions.Localization;

namespace BlueID.Web;

public static class LocalizerExtensions
{
    /// <summary>A text with named placeholders ({days}) filled in the page's culture.</summary>
    public static string F(this IStringLocalizer t, string key, params (string Name, object? Value)[] args) =>
        JsonStringLocalizerFactory.Format(t[key].Value, CultureInfo.CurrentUICulture, args.ToDictionary(a => a.Name, a => a.Value));

    /// <summary>The first field error of a validation failure as the person reads it (error.&lt;code&gt; with its arguments).</summary>
    public static string ErrorText(this IStringLocalizer t, AppException ex)
    {
        var (code, args) = ex is ValidationFailedException v && v.Errors.Count > 0 ? (v.Errors[0].Code, v.Errors[0].Args) : (ex.Code, ex.Args);
        return JsonStringLocalizerFactory.Format(t["error." + code].Value, CultureInfo.CurrentUICulture, args);
    }
}
