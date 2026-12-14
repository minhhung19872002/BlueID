using System.Net;
using BlueID.Api;
using BlueID.Application;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Infrastructure;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Health;
using BlueID.Infrastructure.Localization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Serilog;

InfrastructureServices.UseInvariantProcessCulture();

var builder = WebApplication.CreateBuilder(args);
var settings = BidSettings.Load(builder.Configuration);
var testing = builder.Environment.IsEnvironment("Testing");
var plainHttpAllowed = testing || builder.Environment.IsDevelopment();

builder.AddBlueIdLogging(settings, "api");
// Proxy-to-node TLS with client certificates when the proxy is on another machine (docs/00 D34).
InternalTls.Configure(builder);
builder.Services.AddBlueIdInfrastructure(settings);
builder.Services.AddBlueIdApplication();
builder.Services.AddBlueIdOAuthCore(builder.Configuration);
builder.Services.AddBlueIdSessionCookie(plainHttpAllowed, isApi: true);
// Bearer tokens for the directory API (docs/05 8), checked against the key ring in the database.
builder.Services.AddBlueIdDirectoryBearer();
// /internal/v1 is limited per calling application (docs/05 10), generously: a mail server checks many logins.
BlueID.Infrastructure.RateLimiting.SharedCounter.Register(builder.Services, builder.Configuration);
builder.Services.AddRateLimiter(o =>
{
    // Counted in Valkey across every api copy (docs/00 D29).
    var internalLimit = testing ? 100_000 : int.TryParse(builder.Configuration["BID_INTERNAL_LIMIT_PER_MINUTE"], out var n) ? n : 6000;
    o.AddPolicy(BlueID.Api.Controllers.InternalLimits.PerClient, http => BlueID.Infrastructure.RateLimiting.SharedCounter.FixedWindow(
        http.RequestServices.GetRequiredService<BlueID.Infrastructure.RateLimiting.SharedCounter>(), BlueID.Api.Controllers.InternalLimits.PerClient,
        // BUG-098: the bucket of a verified caller only (set by the middleware below); anything else is counted per address, so a forged
        // client_id never empties a product's bucket and junk tokens never get fresh ones.
        http.Items[VerifiedInternalClient] as string ?? "ip:" + http.Connection.RemoteIpAddress, internalLimit, TimeSpan.FromMinutes(1)));
    o.OnRejected = (ctx, _) => new ValueTask(ApiResponses.WriteRateLimitedAsync(ctx));
});
builder.Services.AddControllers()
    .AddJsonOptions(o => WebJson.Configure(o.JsonSerializerOptions))
    .ConfigureApiBehaviorOptions(o =>
    {
        // Model binding errors use the same envelope and stable code as everything else; (contract 1.29) each field that could not be read is
        // named by its JSON path without "$." (query/route parameters by their name).
        o.InvalidModelStateResponseFactory = ctx =>
        {
            var keys = ctx.ModelState.Where(e => e.Value?.Errors.Count > 0 && e.Key.Length > 0 && e.Key != "$").Select(e => e.Key).ToList();
            var json = keys.Where(k => k.StartsWith("$.", StringComparison.Ordinal) || k.StartsWith("$[", StringComparison.Ordinal)).ToList();
            var fields = (json.Count > 0 ? json.Select(k => k[1] == '.' ? k[2..] : k[1..]) : keys)
                .Distinct(StringComparer.Ordinal).Select(k => new BlueID.Application.Common.FieldError(k, "bad_request")).ToList();
            return new BadRequestObjectResult(ApiResponses.Error(ctx.HttpContext, "bad_request", fields: fields));
        };
    });
builder.Services.AddHealthChecks().AddCheck<DatabaseHealthCheck>("database", tags: ["ready"])
    .AddCheck<BlueID.Infrastructure.Health.ShutdownDrain>("shutdown", tags: ["ready"]);
BlueID.Infrastructure.Health.ShutdownDrain.Register(builder.Services, builder.Configuration);
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(o =>
{
    // Development: every endpoint. Contract 1.23 (B-03): "v1" = the administration API only, published at /admin/v1/openapi.json and kept
    // equal to docs/openapi/admin-v1.json (AdminOpenApiTests) — a change of it is a contract change (docs/05 9a).
    o.SwaggerDoc("all", new Microsoft.OpenApi.OpenApiInfo { Title = "BlueID API (development)", Version = "dev" });
    o.SwaggerDoc("v1", new Microsoft.OpenApi.OpenApiInfo { Title = "BlueID administration API", Version = "1.23" });
    // Contract 1.39 (PROMPT 5 "OpenAPI đầy đủ", BUG-140): the directory, self-service and internal APIs are published the same way,
    // at /{area}/v1/openapi.json, kept equal to docs/openapi/{area}-v1.json. SCIM is described by RFC 7643/7644 (/scim/v2/.../Schemas).
    foreach (var area in PublishedApis.Areas)
    {
        o.SwaggerDoc(area, new Microsoft.OpenApi.OpenApiInfo { Title = $"BlueID {area} API", Version = "1.39" });
    }

    o.DocInclusionPredicate((doc, api) => doc == "all" ||
        (doc == "v1" ? api.RelativePath?.StartsWith("admin/v1/", StringComparison.Ordinal) == true
            : PublishedApis.Areas.Contains(doc) && api.RelativePath?.StartsWith(doc + "/v1/", StringComparison.Ordinal) == true));
    o.CustomSchemaIds(SchemaIds.Of);
    o.SupportNonNullableReferenceTypes();
});
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
    foreach (var cidr in settings.TrustedProxies)
    {
        o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(cidr));
    }
});

var app = builder.Build();
await app.Services.GetRequiredService<BlueID.Infrastructure.Security.KeyRing>().ReloadAsync(CancellationToken.None);

app.UseForwardedHeaders();
BlueID.Infrastructure.Health.ShutdownDrain.UseShutdownDrain(app);
app.UseSerilogRequestLogging();
app.UseMiddleware<ErrorHandlingMiddleware>();
app.UseMiddleware<SecurityHeadersMiddleware>("default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
app.UseMiddleware<InputFilterMiddleware>();
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
}

// Contract 1.23 (B-03): the administration API's description, public like the contract itself.
app.UseWhen(http => http.Request.Path.Equals("/admin/v1/openapi.json", StringComparison.Ordinal),
    b => b.UseSwagger(o => o.RouteTemplate = "admin/{documentName}/openapi.json"));
app.UseWhen(http => PublishedApis.Areas.Any(a => http.Request.Path.Equals($"/{a}/v1/openapi.json", StringComparison.Ordinal)),
    b => b.UseSwagger(o => o.RouteTemplate = "{documentName}/v1/openapi.json"));

app.UseRequestLocalization(o =>
{
    o.SetDefaultCulture(JsonStringLocalizerFactory.Fallback);
    var cultures = JsonStringLocalizerFactory.Languages.Select(l => new System.Globalization.CultureInfo(l)).ToArray();
    o.SupportedCultures = cultures;
    o.SupportedUICultures = cultures;
    o.FallBackToParentCultures = true;
    // The signed-in person's own setting, then the caller's Accept-Language (docs/05 7: messages follow it; the portal sends its own
    // language), else English (docs/00 D80: no tenant default).
    o.RequestCultureProviders.Insert(0, new UserCultureProvider());
});
app.UseRouting();
// /internal/v1: authenticate the bearer before the limiter so it can count per verified application (the handler keeps the result, so
// [RequireScope] does not validate twice).
app.Use(async (http, next) =>
{
    if (http.Request.Path.StartsWithSegments("/internal/v1") && http.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.Ordinal))
    {
        var auth = await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.AuthenticateAsync(http, BlueID.Application.Web.DirectoryBearer.Scheme);
        if (auth.Succeeded && auth.Principal?.FindFirst("client_id")?.Value is { Length: > 0 } client)
        {
            http.Items[VerifiedInternalClient] = "client:" + client;
        }
    }

    await next();
});
app.UseRateLimiter();
app.UseAuthentication();
// Contract 1.23 (B-02): /admin/v1 with a delegated bearer token (admin.read / admin.readwrite) becomes the same principal as the portal cookie.
app.UseMiddleware<AdminBearerMiddleware>();
app.UseMiddleware<TenantFromSessionMiddleware>();
app.UseMiddleware<CsrfHeaderMiddleware>();
app.UseAuthorization();
app.MapHealthChecks("/health", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") }).AllowAnonymous();
app.MapControllers();
app.MapFallback((HttpContext http) => ApiResponses.WriteErrorAsync(http, HttpStatusCode.NotFound, "not_found")).AllowAnonymous();

app.Run();

/// <summary>Readable, unique OpenAPI schema names: ApiResponseOfPageOfDirectoryUserDto, AdminUsersController.PasswordBody.</summary>
internal static class SchemaIds
{
    public static string Of(Type t)
    {
        var name = t.IsGenericType ? t.Name[..t.Name.IndexOf('`', StringComparison.Ordinal)] + "Of" + string.Join("And", t.GetGenericArguments().Select(Of)) : t.Name;
        return t.IsNested && !t.IsGenericParameter && t.DeclaringType is { } d ? d.Name + "." + name : name;
    }
}

public partial class Program
{
    /// <summary>HttpContext.Items key: the client_id of an /internal/v1 caller whose bearer token validated.</summary>
    public const string VerifiedInternalClient = "bid_internal_client";
}

/// <summary>Contract 1.39: APIs whose OpenAPI description is published and kept in docs/openapi (besides /admin/v1).</summary>
internal static class PublishedApis
{
    public static readonly string[] Areas = ["directory", "me", "internal"];
}
