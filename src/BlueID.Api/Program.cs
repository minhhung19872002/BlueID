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
        // Model binding errors use the same envelope and stable code as everything else.
        o.InvalidModelStateResponseFactory = ctx => new BadRequestObjectResult(ApiResponses.Error(ctx.HttpContext, "bad_request"));
    });
builder.Services.AddHealthChecks().AddCheck<DatabaseHealthCheck>("database", tags: ["ready"])
    .AddCheck<BlueID.Infrastructure.Health.ShutdownDrain>("shutdown", tags: ["ready"]);
BlueID.Infrastructure.Health.ShutdownDrain.Register(builder.Services, builder.Configuration);
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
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

app.UseRequestLocalization(o =>
{
    o.SetDefaultCulture(JsonStringLocalizerFactory.Fallback);
    var cultures = JsonStringLocalizerFactory.Languages.Select(l => new System.Globalization.CultureInfo(l)).ToArray();
    o.SupportedCultures = cultures;
    o.SupportedUICultures = cultures;
    o.FallBackToParentCultures = true;
    // The user's language, then the tenant default (PROMPT 0.2), then Accept-Language.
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
app.UseMiddleware<TenantFromSessionMiddleware>();
app.UseMiddleware<CsrfHeaderMiddleware>();
app.UseAuthorization();
app.MapHealthChecks("/health", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") }).AllowAnonymous();
app.MapControllers();
app.MapFallback((HttpContext http) => ApiResponses.WriteErrorAsync(http, HttpStatusCode.NotFound, "not_found")).AllowAnonymous();

app.Run();

public partial class Program
{
    /// <summary>HttpContext.Items key: the client_id of an /internal/v1 caller whose bearer token validated.</summary>
    public const string VerifiedInternalClient = "bid_internal_client";
}
