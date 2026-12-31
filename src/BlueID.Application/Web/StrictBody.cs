using System.Text.Json;
using BlueID.Application.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace BlueID.Application.Web;

/// <summary>
/// Contract 1.90 (B-54, docs/00 D172): a caller that sends <c>Prefer: handling=strict</c> (RFC 7240) is told about body fields BlueID does not know
/// instead of having them ignored. Never the default: a field added by a newer client must not break an older server inside a major version.
/// </summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class StrictBodyAttribute : Attribute, IAsyncResourceFilter
{
    public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
    {
        var http = context.HttpContext;
        var body = context.ActionDescriptor.Parameters.FirstOrDefault(p => p.BindingInfo?.BindingSource == BindingSource.Body);
        if (body is not null && Asked(http.Request))
        {
            http.Response.Headers["Preference-Applied"] = "handling=strict";
            http.Request.EnableBuffering();
            var unknown = new List<FieldError>();
            try
            {
                using var json = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: http.RequestAborted);
                Collect(json.RootElement, body.ParameterType, "", unknown);
            }
            catch (JsonException)
            {
                // Not JSON: model binding answers bad_request as it always does.
            }

            http.Request.Body.Position = 0;
            if (unknown.Count > 0)
            {
                throw new ValidationFailedException(unknown);
            }
        }

        await next();
    }

    private static bool Asked(HttpRequest request) =>
        request.Headers["Prefer"].SelectMany(v => (v ?? "").Split(',', ';'))
            .Any(p => p.Replace(" ", "", StringComparison.Ordinal).Replace("\"", "", StringComparison.Ordinal).Equals("handling=strict", StringComparison.OrdinalIgnoreCase));

    /// <summary>Follows BlueID's own body records; dictionaries and lists take whatever names they are given.</summary>
    private static void Collect(JsonElement element, Type type, string prefix, List<FieldError> unknown)
    {
        if (element.ValueKind != JsonValueKind.Object || type.Namespace?.StartsWith("BlueID.", StringComparison.Ordinal) != true)
        {
            return;
        }

        var known = type.GetProperties().ToDictionary(p => p.Name, p => p.PropertyType, StringComparer.OrdinalIgnoreCase);
        foreach (var field in element.EnumerateObject())
        {
            if (known.TryGetValue(field.Name, out var inner))
            {
                Collect(field.Value, inner, prefix + field.Name + ".", unknown);
            }
            else if (unknown.Count < 50)
            {
                unknown.Add(new FieldError(prefix + field.Name, "field_unknown"));
            }
        }
    }
}
