using System.Text.Json;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace BlueID.Infrastructure.Health;

/// <summary>
/// Contract 1.23 (BlueAdmin B-09, docs/05 2): <c>GET {issuer}/health/status</c>, public, a stable shape for status pages and probes —
/// <c>{ "status": "healthy|degraded|unhealthy", "components": [ { "name": "sign-in|database", "status": … } ] }</c>. Names and statuses
/// only: never an exception, a host name or a timing. <c>/health</c> (liveness) and <c>/health/ready</c> (proxy) stay as they are.
/// </summary>
public static class PublicStatus
{
    public const string Path = "/health/status";

    /// <summary>The ready checks under their public names (shutdown = this node still takes sign-ins).</summary>
    private static readonly IReadOnlyDictionary<string, string> Names = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["shutdown"] = "sign-in",
        ["database"] = "database",
    };

    public static HealthCheckOptions Options => new()
    {
        Predicate = c => Names.ContainsKey(c.Name),
        ResponseWriter = WriteAsync,
        ResultStatusCodes =
        {
            [HealthStatus.Healthy] = StatusCodes.Status200OK,
            [HealthStatus.Degraded] = StatusCodes.Status200OK,
            [HealthStatus.Unhealthy] = StatusCodes.Status503ServiceUnavailable,
        },
    };

    private static Task WriteAsync(HttpContext http, HealthReport report)
    {
        http.Response.ContentType = "application/json";
        http.Response.Headers.CacheControl = "no-store";
        var body = new
        {
            status = Name(report.Status),
            components = Names.Select(n => new
            {
                name = n.Value,
                status = report.Entries.TryGetValue(n.Key, out var e) ? Name(e.Status) : Name(HealthStatus.Unhealthy),
            }),
        };
        return http.Response.WriteAsync(JsonSerializer.Serialize(body));
    }

    private static string Name(HealthStatus s) => s switch
    {
        HealthStatus.Healthy => "healthy",
        HealthStatus.Degraded => "degraded",
        _ => "unhealthy",
    };
}
