using System.Net;
using System.Threading.RateLimiting;
using BlueID.Application;
using BlueID.Application.OAuth;
using BlueID.Application.Seeding;
using BlueID.Application.Web;
using BlueID.Infrastructure;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using BlueID.Web;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Localization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Localization;
using Serilog;

InfrastructureServices.UseInvariantProcessCulture();

var builder = WebApplication.CreateBuilder(args);
var settings = BidSettings.Load(builder.Configuration);
var testing = builder.Environment.IsEnvironment("Testing");
// Plain HTTP only for local development and tests; production is HTTPS end to end.
var plainHttpAllowed = testing || builder.Environment.IsDevelopment();

builder.AddBlueIdLogging(settings, "web");
// Proxy-to-node TLS with client certificates when the proxy is on another machine (docs/00 D34).
InternalTls.Configure(builder);
builder.Services.AddBlueIdInfrastructure(settings);
builder.Services.AddBlueIdApplication();
builder.Services.AddBlueIdOAuthCore(builder.Configuration);
var conformanceMode = string.Equals(builder.Configuration["BID_CONFORMANCE_MODE"], "true", StringComparison.OrdinalIgnoreCase);
builder.Services.AddBlueIdOAuthServer(settings, plainHttpAllowed, conformanceMode,
    builder.Environment.IsDevelopment() ? builder.Configuration["BID_DEV_HOSTS"] : null);
builder.Services.AddControllers();
builder.Services.AddSingleton<IStringLocalizerFactory, JsonStringLocalizerFactory>();
builder.Services.AddSingleton<IStringLocalizer, JsonStringLocalizer>();
builder.Services.AddBlueIdSessionCookie(plainHttpAllowed, isApi: false);
// Bearer tokens of products for the SET poll endpoint (docs/05 7.4).
builder.Services.AddBlueIdDirectoryBearer();
builder.Services.AddSingleton<PendingPasswordChange>();
builder.Services.AddSingleton<PendingSignIn>();
builder.Services.AddScoped<BlueID.Web.Services.SamlLogoutChain>();
builder.Services.AddScoped<SignInFinisher>();
builder.Services.AddScoped<BlueID.Web.Services.GuestSessions>();
builder.Services.AddScoped<BlueID.Web.Services.ReturnAddress>();
builder.Services.AddScoped<BlueID.Web.Services.PartnerEntries>();
builder.Services.AddScoped<BlueID.Web.Services.BrandingLookup>();
// System mail: queued in the database by every process, delivered by the Web nodes (docs/00 D17).
builder.Services.AddSingleton(BlueID.Infrastructure.Mail.SmtpSettings.Load(builder.Configuration, plainHttpAllowed));
builder.Services.AddSingleton<BlueID.Infrastructure.Mail.IMailTransport, BlueID.Infrastructure.Mail.SmtpMailTransport>();
builder.Services.AddSingleton<BlueID.Application.Mail.MailSender>();
builder.Services.AddSingleton<BlueID.Application.Features.Directory.DeletedUserPurger>();
builder.Services.AddSingleton<BlueID.Application.Directory.SubscriptionMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.GroupExpiryMonitor>();
builder.Services.AddSingleton<BlueID.Application.Monitoring.CredentialExpiryMonitor>();
builder.Services.AddSingleton<BlueID.Application.Monitoring.ConnectionMonitor>();
builder.Services.AddSingleton<BlueID.Application.Monitoring.JobHeartbeat>();
builder.Services.AddSingleton<BlueID.Application.Monitoring.AuditChainMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.RoleActivationMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.PartnerMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.AccessReviewMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.LifecycleWorkflowMonitor>();
builder.Services.AddSingleton<BlueID.Application.Directory.TenantPurger>();
builder.Services.AddSingleton<BlueID.Application.Features.Admin.SignInLogRetention>();
if (settings.RunsBackgroundWork)
{
    // BID_ROLE=web leaves these to the worker container (docs/00 D30); every sender is safe on several nodes anyway.
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Mail.MailSender>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Features.Directory.DeletedUserPurger>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.SubscriptionMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.GroupExpiryMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Monitoring.CredentialExpiryMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Monitoring.ConnectionMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Monitoring.JobHeartbeat>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Monitoring.AuditChainMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.RoleActivationMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.PartnerMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.AccessReviewMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.LifecycleWorkflowMonitor>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Directory.TenantPurger>());
    builder.Services.AddHostedService(sp => sp.GetRequiredService<BlueID.Application.Features.Admin.SignInLogRetention>());
}
// Razor would otherwise write every non-ASCII letter as &#x...; (BUG-003): Vietnamese pages become unreadable source
// and three times larger. HTML-significant characters are still encoded.
builder.Services.Configure<Microsoft.Extensions.WebEncoders.WebEncoderOptions>(o =>
    o.TextEncoderSettings = new System.Text.Encodings.Web.TextEncoderSettings(System.Text.Unicode.UnicodeRanges.All));
builder.Services.AddRazorPages(o =>
{
    // Pages are anonymous by nature (sign-in); each page that needs a session says so with [Authorize]-like checks in code.
    o.Conventions.AllowAnonymousToFolder("/");
}).AddMvcOptions(o =>
{
    o.Filters.Add<BlueID.Web.Services.SupportPageFilter>();
    // R6 of BlueMail (BUG-121a): a page POST that continues the protocol navigates by meta refresh, out of form-action's reach.
    o.Filters.Add<BlueID.Web.Services.ProtocolContinuationFilter>();
}).AddViewLocalization();
builder.Services.AddHealthChecks().AddCheck<BlueID.Infrastructure.Health.DatabaseHealthCheck>("database", tags: ["ready"])
    .AddCheck<BlueID.Infrastructure.Health.ShutdownDrain>("shutdown", tags: ["ready"]);
BlueID.Infrastructure.Health.ShutdownDrain.Register(builder.Services, builder.Configuration);
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    // The client IP comes only from trusted proxies (PROMPT 7).
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
    foreach (var cidr in settings.TrustedProxies)
    {
        o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(cidr));
    }
});
BlueID.Infrastructure.RateLimiting.SharedCounter.Register(builder.Services, builder.Configuration);
builder.Services.AddRateLimiter(o =>
{
    // Per client IP, generous: whole offices sign in from one NAT address (BUG-012). Guessing is stopped by the per-account
    // soft lockout (docs/00 D12), not by this. Counted in Valkey across every web copy (D29).
    var signInLimit = testing ? 10_000 : int.TryParse(builder.Configuration["BID_SIGNIN_IP_LIMIT_PER_MINUTE"], out var perMinute) ? perMinute : 300;
    o.AddPolicy(WebRateLimits.SignIn, http => BlueID.Infrastructure.RateLimiting.SharedCounter.FixedWindow(
        http.RequestServices.GetRequiredService<BlueID.Infrastructure.RateLimiting.SharedCounter>(), WebRateLimits.SignIn,
        BlueID.Application.Auth.SignInService.GuessingKeyOf(http.Connection.RemoteIpAddress?.ToString()), signInLimit, TimeSpan.FromMinutes(1)));
    o.OnRejected = (ctx, _) => new ValueTask(ApiResponses.WriteRateLimitedAsync(ctx));
});

if (!settings.ServesHttp)
{
    builder.Services.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter, HealthOnly>();
}

var app = builder.Build();

if (args is [BlueID.Application.Seeding.OperatorCommand.Name, ..])
{
    // A command on the server, not a start: no migrations, no listener, no background work (docs/00 D160).
    Environment.ExitCode = await BlueID.Application.Seeding.OperatorCommand.RunAsync(app.Services, args, Console.Out, Console.Error);
    return;
}

await StartupTasks.RunAsync(app.Services, builder.Configuration);

app.UseForwardedHeaders();
if (settings.CertAuthHost is { } certAuthHost)
{
    // Contract 1.42 (docs/00 D117): the host where the proxy asks for client certificates serves one page and the sign-in stylesheet, nothing else.
    app.Use(async (ctx, next) =>
    {
        var path = ctx.Request.Path.Value ?? "";
        if (string.Equals(ctx.Request.Host.Value, certAuthHost, StringComparison.OrdinalIgnoreCase) &&
            !(path is "/login/certificate" or "/login/device" || path.StartsWith("/css/", StringComparison.Ordinal)))
        {
            ctx.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        await next();
    });
}

BlueID.Infrastructure.Health.ShutdownDrain.UseShutdownDrain(app);
if (!settings.ServesHttp)
{
    // BID_ROLE=worker: background work only; HTTP is just the health endpoints the orchestrator asks (docs/00 D30).
    app.MapHealthChecks("/health", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = _ => false });
    app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") });
    app.Run();
    return;
}

app.UseSerilogRequestLogging();
app.UseMiddleware<ErrorHandlingMiddleware>();
app.UseMiddleware<SecurityHeadersMiddleware>(
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'");
app.UseMiddleware<InputFilterMiddleware>();
// An OAuth error OpenIddict could not send back to the client (status code pages integration): show the person a
// translated page with the error code instead of an empty 400.
app.UseStatusCodePages(ctx =>
{
    // Only the browser-facing endpoints: APIs (token, userinfo, introspection…) keep their 4xx answers (BUG-015).
    var endpoint = Microsoft.AspNetCore.OpenIddictServerAspNetCoreHelpers.GetOpenIddictServerEndpointType(ctx.HttpContext);
    if (endpoint is OpenIddict.Server.OpenIddictServerEndpointType.Authorization or OpenIddict.Server.OpenIddictServerEndpointType.EndSession &&
        Microsoft.AspNetCore.OpenIddictServerAspNetCoreHelpers.GetOpenIddictServerResponse(ctx.HttpContext) is { Error: { Length: > 0 } error })
    {
        ctx.HttpContext.Response.Redirect("/oauth-error?error=" + Uri.EscapeDataString(error));
    }

    return Task.CompletedTask;
});
app.UseStaticFiles();
var portalRoot = Path.Combine(app.Environment.WebRootPath ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"), "portal");
app.UseRequestLocalization(o =>
{
    o.SetDefaultCulture(JsonStringLocalizerFactory.Fallback);
    var cultures = JsonStringLocalizerFactory.Languages.Select(l => new System.Globalization.CultureInfo(l)).ToArray();
    o.SupportedCultures = cultures;
    o.SupportedUICultures = cultures;
    o.FallBackToParentCultures = true;
    // OIDC ui_locales first (PROMPT 0.2), then the language picked on the page (cookie), then the signed-in person's own setting;
    // otherwise English (docs/00 D80): the browser's Accept-Language and the tenant default no longer choose for the person.
    o.RequestCultureProviders.Insert(0, new QueryStringRequestCultureProvider { QueryStringKey = "ui_locales", UIQueryStringKey = "ui_locales" });
    o.RequestCultureProviders.Remove(o.RequestCultureProviders.OfType<AcceptLanguageHeaderRequestCultureProvider>().First());
    o.RequestCultureProviders.Remove(o.RequestCultureProviders.OfType<CookieRequestCultureProvider>().First());
    o.RequestCultureProviders.Insert(o.RequestCultureProviders.Count, new BlueID.Application.Web.LanguageCookie());
    o.RequestCultureProviders.Insert(o.RequestCultureProviders.Count, new BlueID.Application.Web.SessionCultureProvider());
});
app.Use((http, next) =>
{
    BlueID.Application.Web.LanguageCookie.Remember(http);
    return next(http);
});
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseMiddleware<TenantFromSessionMiddleware>();
app.UseAuthorization();

app.MapGet("/", (HttpContext http) => Results.Redirect(http.User.Identity?.IsAuthenticated == true ? "/portal/" : "/login")).AllowAnonymous();
app.MapHealthChecks("/health", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions { Predicate = c => c.Tags.Contains("ready") }).AllowAnonymous();
// Contract 1.23 (B-09): the public status of the sign-in service, a stable JSON shape.
app.MapHealthChecks(BlueID.Infrastructure.Health.PublicStatus.Path, BlueID.Infrastructure.Health.PublicStatus.Options).AllowAnonymous();
app.MapRazorPages();
app.MapControllers();
// The account / admin SPA (web/, built into wwwroot/portal). Client-side routes get its index.html with a fresh
// style nonce (BUG-005); the SPA asks /me/v1 itself and is sent to /login on 401.
if (File.Exists(Path.Combine(portalRoot, "index.html")))
{
    var portalIndex = File.ReadAllText(Path.Combine(portalRoot, "index.html"));
    app.MapGet("/portal/{*path:nonfile}", (HttpContext http) =>
    {
        var nonce = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        http.Items[SecurityHeadersMiddleware.StyleNonceKey] = nonce;
        http.Response.Headers.CacheControl = "no-store";
        return Results.Content(portalIndex.Replace("<head>", $"<head><meta name=\"csp-nonce\" content=\"{nonce}\" />", StringComparison.Ordinal),
            "text/html; charset=utf-8");
    }).AllowAnonymous();
}

app.Run();

namespace BlueID.Web
{
    /// <summary>
    /// BID_ROLE=worker (docs/00 D30): every request but /health and /health/ready gets 404 before any other middleware — the
    /// authentication middleware ASP.NET Core adds on its own would otherwise let OpenIddict answer its endpoints here.
    /// </summary>
    public sealed class HealthOnly : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (http, inner) =>
            {
                if (http.Request.Path == "/health" || http.Request.Path == "/health/ready")
                {
                    await inner(http);
                    return;
                }

                http.Response.StatusCode = StatusCodes.Status404NotFound;
            });
            next(app);
        };
    }

    public static class WebRateLimits
    {
        public const string SignIn = "sign-in";
    }

    /// <summary>Migrations and seed data, once at start (BID_DB_MIGRATE=false skips migrations, e.g. for extra nodes).</summary>
    internal static class StartupTasks
    {
        public static async Task RunAsync(IServiceProvider services, IConfiguration config)
        {
            using var scope = services.CreateScope();
            var sp = scope.ServiceProvider;
            var db = sp.GetRequiredService<BlueIdDbContext>();
            // Several web nodes start together (docs/00 D27): one runs the start-up work at a time, the others wait and then find
            // everything done (each step is idempotent). Session lock on a connection kept open until the end.
            await db.Database.OpenConnectionAsync();
            // The wait has no command timeout: on an empty database the first node's migrations and seed take longer than the
            // default 30 s, and a timeout here only made the waiting nodes crash and restart. The lock goes when its holder ends.
            var commandTimeout = db.Database.GetCommandTimeout();
            db.Database.SetCommandTimeout(0);
            await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_lock({0})", [StartupLockKey]);
            db.Database.SetCommandTimeout(commandTimeout);
            try
            {
                await RunLockedAsync(sp, db, config);
            }
            finally
            {
                await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_unlock({0})", [StartupLockKey]);
            }
        }

        private const long StartupLockKey = 0x426C75654944_01;

        private static async Task RunLockedAsync(IServiceProvider sp, BlueIdDbContext db, IConfiguration config)
        {
            if (!string.Equals(config["BID_DB_MIGRATE"], "false", StringComparison.OrdinalIgnoreCase))
            {
                await db.Database.MigrateAsync();
            }

            await BlueID.Application.Directory.SkeletonBackfill.RunAsync(db, CancellationToken.None);
            await BlueID.Application.Directory.PlatformDomains.BackfillAsync(db, config, CancellationToken.None);
            var seeder = sp.GetRequiredService<SampleDataSeeder>();
            var options = new SeedOptions(config["BID_PLATFORM_DOMAIN"] ?? "blue.test", config["BID_PLATFORM_ADMIN_UPN"], config["BID_PLATFORM_ADMIN_PASSWORD"],
                config["BID_SEED_USER_PASSWORD"]);
            await sp.GetRequiredService<BlueID.Infrastructure.Security.KeyRing>().EnsureAsync(CancellationToken.None);
            await seeder.SeedPlatformAsync(options, CancellationToken.None);
            if (string.Equals(config["BID_SEED_SAMPLE_DATA"], "true", StringComparison.OrdinalIgnoreCase))
            {
                await seeder.SeedSampleTenantsAsync(options, CancellationToken.None);
                await seeder.SeedSampleOrgUnitsAsync(["bluemail", "acme"], CancellationToken.None);
                await seeder.SeedSampleExtrasAsync(["bluemail", "acme"], sp.GetRequiredService<IHostEnvironment>().IsDevelopment(), CancellationToken.None);
            }

            await sp.GetRequiredService<BlueID.Application.Seeding.OAuthSeeder>().SeedAsync(CancellationToken.None);
            // BlueAdmin B-21 (docs/00 D58): a platform operator with a known password, for automated checks — Development only, whatever
            // the setting says elsewhere (a trial or training install with sample data must not get one).
            if (config["BID_SEED_DEV_OPERATOR"] is { Length: > 0 } devOperator)
            {
                if (sp.GetRequiredService<IHostEnvironment>().IsDevelopment())
                {
                    await seeder.SeedDevOperatorAsync(devOperator,
                        config["BID_SEED_USER_PASSWORD"] ?? throw new InvalidOperationException("BID_SEED_DEV_OPERATOR needs BID_SEED_USER_PASSWORD."), CancellationToken.None);
                }
                else
                {
                    sp.GetRequiredService<ILoggerFactory>().CreateLogger("BlueID.Startup").LogWarning("BID_SEED_DEV_OPERATOR ignored outside Development");
                }
            }
            // Docs/00 D71 (BlueMail): platform exchange rules the shared dev needs — Development only, like the dev operator.
            if (config["BID_SEED_DEV_EXCHANGE_RULES"] is { Length: > 0 } devRules)
            {
                if (sp.GetRequiredService<IHostEnvironment>().IsDevelopment())
                {
                    await seeder.SeedDevExchangeRulesAsync(devRules, sp.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>(), CancellationToken.None);
                }
                else
                {
                    sp.GetRequiredService<ILoggerFactory>().CreateLogger("BlueID.Startup").LogWarning("BID_SEED_DEV_EXCHANGE_RULES ignored outside Development");
                }
            }
            // Contract 1.19 (R9): licences for the sample tenants, once the products' SKUs are registered (dev only, own switch).
            if (string.Equals(config["BID_SEED_SAMPLE_DATA"], "true", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(config["BID_SEED_SAMPLE_LICENSES"], "true", StringComparison.OrdinalIgnoreCase))
            {
                await seeder.SeedSampleLicensesAsync(["bluemail", "acme"], CancellationToken.None);
            }
            await sp.GetRequiredService<ApplicationRegistry>().GrantClientCredentialsToTenantAppsAsync(CancellationToken.None);
            await sp.GetRequiredService<ApplicationRegistry>().EnforceConformanceModeAsync(CancellationToken.None);
        }
    }
}
