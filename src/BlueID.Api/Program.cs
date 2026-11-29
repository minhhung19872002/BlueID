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
        ClientOf(http.Request.Headers.Authorization.ToString()), internalLimit, TimeSpan.FromMinutes(1)));
    o.OnRejected = (ctx, _) => new ValueTask(ApiResponses.WriteErrorAsync(ctx.HttpContext, HttpStatusCode.TooManyRequests, "rate_limited"));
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

// The partition key only: the token is fully validated afterwards by [RequireScope].
static string ClientOf(string authorization)
{
    try
    {
        return authorization.StartsWith("Bearer ", StringComparison.Ordinal) &&
               new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(authorization[7..]).TryGetPayloadValue<string>("client_id", out var id) ? id : "anonymous";
    }
    catch (ArgumentException)
    {
        return "anonymous";
    }
}
