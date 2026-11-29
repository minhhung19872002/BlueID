using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Application.Seeding;

/// <summary>
/// Resources and clients registered at start (PROMPT 6.5): BlueID's own directory resource always; Blue products when
/// their identifiers are configured (BID_RESOURCE_MAIL, BID_RESOURCE_CHAT, BID_RESOURCE_DRIVE, BID_RESOURCE_SITE); the sample product (BID_SAMPLE_URL); the
/// conformance-suite tenant and clients only with BID_CONFORMANCE_MODE=true (docs/00 D14). Idempotent.
/// </summary>
public sealed class OAuthSeeder(BlueIdDbContext db, ApplicationRegistry registry, IDirectoryWriter writer, BidSettings settings, IConfiguration config,
    ILogger<OAuthSeeder> log, IHostEnvironment env)
{
    public const string DirectoryResourceSuffix = "/directory";

    public static readonly ResourceScope[] DirectoryScopes =
    [
        new("directory.read", "Read the people and groups of your organisation"),
        new("directory.readwrite", "Read and change the people and groups of your organisation", true),
        new("directory.read.all", "Read the whole directory of the organisation (application)", true),
        new("directory.readwrite.all", "Read and change the whole directory of the organisation (application)", true),
        new("directory.delta", "Follow changes of the directory (application)", true),
        new("internal.app_passwords.verify", "Check app passwords (Blue products only)", true),
        new("internal.users.lookup", "Look up users by address (Blue products only)", true),
        new("internal.sessions.read", "Read the state of sign-in sessions (Blue products only)", true),
        new("internal.users.legal_hold", "Report a legal hold on a person's data (Blue products only)", true),
        new("events.poll", "Fetch the security events of the product's resource (RFC 8936)", true),
    ];

    public async Task SeedAsync(CancellationToken ct)
    {
        var platform = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Type == TenantType.Platform, ct);
        if (platform is null)
        {
            log.LogWarning("No platform tenant yet: resources and clients not seeded");
            return;
        }

        await registry.EnsureResourceAsync(platform.Id, new ResourceDefinition(settings.Issuer + DirectoryResourceSuffix, "BlueID directory", DirectoryScopes), ct);
        await SeedProductsAsync(platform.Id, ct);

        if (config["BID_SAMPLE_URL"] is { Length: > 0 } sampleUrl && config["BID_SAMPLE_JWKS_FILE"] is { Length: > 0 } jwksFile)
        {
            var sample = sampleUrl.TrimEnd('/');
            var api = sample + "/api";
            await registry.EnsureResourceAsync(platform.Id, new ResourceDefinition(api, "Sample product", [new("sample.read", "Read sample data")], ["sample.standard"],
                EventEndpoint: sample + "/blueid/events", AppRoles: [new("Sample.Admin", "Sample administrator")], GroupClaims: GroupClaims.Security,
                EventBearerToken: config["BID_SAMPLE_EVENT_TOKEN"]), ct);
            await registry.EnsureClientAsync(platform.Id, new ClientDefinition(
                "sample-product", "Sample product", ApplicationKind.Confidential,
                [sample + "/signin-oidc"], [sample + "/signout-callback-oidc"],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                [api, settings.Issuer + DirectoryResourceSuffix],
                [.. ApplicationRegistry.OidcScopes, "sample.read", "directory.read", "directory.read.all", "directory.delta", "events.poll", "internal.app_passwords.verify",
                    "internal.users.lookup", "internal.sessions.read", "internal.users.legal_hold"],
                Jwks: new JsonWebKeySet(await File.ReadAllTextAsync(jwksFile, ct)),
                FirstParty: true, MultiTenant: true, BackchannelLogoutUri: sample + "/blueid/backchannel-logout", ResourceIdentifier: api), ct);
        }

        if (registry.ConformanceMode)
        {
            await SeedConformanceAsync(ct);
        }
    }

    /// <summary>Blue products (docs/05 3.1): variable with the resource identifier → definition. Registered when the variable is set.</summary>
    public static readonly (string Variable, Func<string, ResourceDefinition> Define)[] Products =
    [
        ("BID_RESOURCE_MAIL", id => new ResourceDefinition(id, "BlueMail",
            [new("mail.read", "Read your mail"), new("mail.send", "Send mail as you"), new("mail.settings", "Change your mail settings")],
            ["mail.standard", "mail.premium"], AppRoles: [new("Mail.Admin", "Mail administrator"), new("Mail.ComplianceReader", "Mail compliance reader")],
            GroupClaims: GroupClaims.Security)),
        ("BID_RESOURCE_CHAT", id => new ResourceDefinition(id, "BlueChat",
            [new("chat.read", "Read your conversations"), new("chat.write", "Send messages as you")], ["chat.standard"],
            AppRoles: [new("Chat.Admin", "Chat administrator"), new("Chat.ComplianceReader", "Chat compliance reader")], GroupClaims: GroupClaims.Security)),
        ("BID_RESOURCE_DRIVE", id => new ResourceDefinition(id, "BlueDrive",
            [new("drive.read", "Read your files"), new("drive.write", "Create and change your files")], ["drive.standard"],
            AppRoles: [new("Drive.Admin", "Drive administrator")], GroupClaims: GroupClaims.Security)),
        ("BID_RESOURCE_SITE", id => new ResourceDefinition(id, "BlueSite",
            [new("site.read", "Read your sites"), new("site.write", "Change the content of your sites"),
                new("site.manage", "Create sites and manage their settings and members")], ["site.standard"],
            AppRoles: [new("Site.Admin", "Site administrator")], GroupClaims: GroupClaims.Security)),
    ];

    /// <summary>What a product's own application may ask for besides its resource's scopes (same set as the sample product).</summary>
    public static readonly string[] ProductClientDirectoryScopes =
    [
        "directory.read", "directory.read.all", "directory.delta", "events.poll", "internal.app_passwords.verify", "internal.users.lookup",
        "internal.sessions.read", "internal.users.legal_hold",
    ];

    private async Task SeedProductsAsync(Guid platformId, CancellationToken ct)
    {
        var clients = config["BID_PRODUCT_CLIENTS_FILE"] is { Length: > 0 } file ? ProductClient.Load(file, allowPlainHttp: !env.IsProduction()) : [];
        var resources = new Dictionary<string, ResourceDefinition>(StringComparer.Ordinal);
        foreach (var (variable, define) in Products)
        {
            if (config[variable] is { Length: > 0 } identifier)
            {
                var d = define(identifier);
                // The product's events are configured with its application (one file for the product's whole registration).
                if (clients.FirstOrDefault(c => c.Resource == identifier) is { } owner)
                {
                    d = d with
                    {
                        EventEndpoint = owner.EventEndpoint, EventBearerToken = owner.EventBearerToken, EventTypes = owner.EventTypes,
                        AccessTokenMinutes = owner.AccessTokenMinutes, RefreshTokenDays = owner.RefreshTokenDays,
                    };
                }

                await registry.EnsureResourceAsync(platformId, d, ct);
                resources[identifier] = d;
            }
        }

        var directory = settings.Issuer + DirectoryResourceSuffix;
        foreach (var c in clients)
        {
            if (!resources.TryGetValue(c.Resource, out var resource))
            {
                throw new InvalidOperationException(
                    $"BID_PRODUCT_CLIENTS_FILE: {c.ClientId} names resource {c.Resource}, which is not one of the BID_RESOURCE_* products set.");
            }

            await registry.EnsureClientAsync(platformId, new ClientDefinition(
                c.ClientId, c.Name, ApplicationKind.Confidential, c.RedirectUris, c.PostLogoutRedirectUris,
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                [c.Resource, directory],
                [.. ApplicationRegistry.OidcScopes, .. resource.Scopes.Select(s => s.Value), .. ProductClientDirectoryScopes],
                Jwks: c.Jwks, FirstParty: true, MultiTenant: true, BackchannelLogoutUri: c.BackchannelLogoutUri, ResourceIdentifier: c.Resource,
                RequirePar: c.RequirePar, TokenSigningAlgorithm: c.TokenSigningAlgorithm), ct);
        }
    }

    /// <summary>The tenant, user and clients the OpenID conformance suite signs in with (docs/06 P2, scripts/conformance).</summary>
    private async Task SeedConformanceAsync(CancellationToken ct)
    {
        var password = config["BID_CONFORMANCE_USER_PASSWORD"] ?? throw new InvalidOperationException("BID_CONFORMANCE_USER_PASSWORD is required in conformance mode.");
        var suite = (config["BID_CONFORMANCE_SUITE_URL"] ?? "https://localhost.emobix.co.uk:8443").TrimEnd('/') + "/test/a/blueid";
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Slug == "conformance" && t.DeletedAt == null, ct);
        if (tenant is null)
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            tenant = await writer.CreateTenantAsync("OpenID conformance", "conformance", TenantType.Customer, "en", "UTC", Actor.System, ct);
            await writer.AddDomainAsync(tenant.Id, "conformance.test", verified: true, isDefault: true, Actor.System, ct);
            await writer.CreateUserAsync(tenant.Id, new NewUser("oidc.tester@conformance.test", "OIDC Tester", "OIDC", "Tester",
                Locale: "en", TimeZone: "Europe/Paris", Password: password), Actor.System, ct);
            await tx.CommitAsync(ct);
        }

        // The suite's client_secret_post module needs a client registered for that method (docs/00 D16).
        await registry.EnsureClientAsync(tenant.Id, new ClientDefinition(
            "conformance-post", "OpenID conformance client (client_secret_post)", ApplicationKind.Confidential,
            [suite + "/callback"], [suite + "/post_logout_redirect"], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [],
            [.. ApplicationRegistry.OidcScopes], ClientSecret: config["BID_CONFORMANCE_CLIENT1_SECRET"], FirstParty: true,
            ConformanceTestClient: true, AllowClientSecretPost: true), ct);

        // Clients 1-2 for every plan; 3-4 (same secrets) register a back-channel logout URI, for that plan only: the other
        // plans' test modules do not serve that path.
        for (var i = 1; i <= 4; i++)
        {
            var secretNo = i <= 2 ? i : i - 2;
            var secret = config[$"BID_CONFORMANCE_CLIENT{secretNo}_SECRET"] ?? throw new InvalidOperationException($"BID_CONFORMANCE_CLIENT{secretNo}_SECRET is required in conformance mode.");
            await registry.EnsureClientAsync(tenant.Id, new ClientDefinition(
                $"conformance-{i}", $"OpenID conformance client {i}", ApplicationKind.Confidential,
                [suite + "/callback"], [suite + "/post_logout_redirect"],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [], [.. ApplicationRegistry.OidcScopes],
                ClientSecret: secret, FirstParty: true, BackchannelLogoutUri: i <= 2 ? null : suite + "/backchannel_logout", ConformanceTestClient: true), ct);
        }
    }
}
