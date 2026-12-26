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
/// their identifiers are configured (BID_RESOURCE_MAIL, BID_RESOURCE_CHAT, BID_RESOURCE_DRIVE, BID_RESOURCE_SITE, BID_RESOURCE_OFFICE, BID_RESOURCE_ADMIN); the sample product (BID_SAMPLE_URL); the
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
        // Contract 1.26 (BlueChat R1, docs/00 D61): invite guests on your behalf; the organisation's guest invitation policy still decides.
        new("directory.guests.invite", "Invite guests to your organisation on your behalf", true),
        // Contract 1.53 (B-45): the admin center's application only.
        new(AdminCenter.OwnerClaimsScope, "Let members take over groups without an owner (admin center only, application)", true),
        new("internal.app_passwords.verify", "Check app passwords (Blue products only)", true),
        new("internal.users.lookup", "Look up users by address (Blue products only)", true),
        new("internal.sessions.read", "Read the state of sign-in sessions (Blue products only)", true),
        new("internal.users.legal_hold", "Report a legal hold on a person's data (Blue products only)", true),
        new("internal.tenants.read", "List the organisations the product serves and their subscriptions (Blue products only)", true),
        // Contract 1.82: the product that delivers BlueID's mail says which one came back.
        new("internal.mail.returns", "Report system mail that its receiver returned (Blue products only)", true),
        new("events.poll", "Fetch the security events of the product's resource (RFC 8936)", true),
        // Contract 1.23 (B-02): /admin/v1 on an administrator's behalf, the admin center only (AdminCenter); their roles still decide.
        new("admin.read", "Read the administration of your organisation on your behalf (admin center only)", true),
        new("admin.readwrite", "Administer your organisation on your behalf (admin center only)", true),
    ];

    public async Task SeedAsync(CancellationToken ct)
    {
        var platform = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Type == TenantType.Platform, ct);
        if (platform is null)
        {
            log.LogWarning("No platform tenant yet: resources and clients not seeded");
            return;
        }

        // A new issuer renames the directory resource (B10): the former one moves to the new identifier first.
        var directory = new ResourceDefinition(settings.Issuer + DirectoryResourceSuffix, "BlueID directory", DirectoryScopes);
        await registry.RenameSeededAsync(platform.Id, directory, ct);
        await registry.EnsureResourceAsync(platform.Id, directory, ct);
        await SeedProductsAsync(platform.Id, ct);

        if (config["BID_SAMPLE_URL"] is { Length: > 0 } sampleUrl && config["BID_SAMPLE_JWKS_FILE"] is { Length: > 0 } jwksFile)
        {
            var sample = sampleUrl.TrimEnd('/');
            var api = sample + "/api";
            await registry.EnsureResourceAsync(platform.Id, new ResourceDefinition(api, "Sample product", [new("sample.read", "Read sample data")], ["sample.standard"],
                EventEndpoint: sample + "/blueid/events", AppRoles: [new("Sample.Admin", "Sample administrator")], GroupClaims: GroupClaims.Security,
                EventBearerToken: config["BID_SAMPLE_EVENT_TOKEN"],
                ServicePlans: new Dictionary<string, IReadOnlyList<Directory.ServicePlan>> { ["sample.standard"] = [new("sample.reports", "Reports"), new("sample.export", "Export")] }), ct);
            await registry.EnsureClientAsync(platform.Id, new ClientDefinition(
                "sample-product", "Sample product", ApplicationKind.Confidential,
                [sample + "/signin-oidc"], [sample + "/signout-callback-oidc"],
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                [api, settings.Issuer + DirectoryResourceSuffix],
                [.. ApplicationRegistry.OidcScopes, "sample.read", "directory.read", "directory.read.all", "directory.delta", "events.poll", "internal.app_passwords.verify",
                    "internal.users.lookup", "internal.sessions.read", "internal.users.legal_hold"],
                Jwks: new JsonWebKeySet(await File.ReadAllTextAsync(jwksFile, ct)),
                FirstParty: true, MultiTenant: true, BackchannelLogoutUri: sample + "/blueid/backchannel-logout", ResourceIdentifier: api,
                TokenSigningAlgorithm: "ES256"), ct); // D46: like every Blue product application
        }

        if (registry.ConformanceMode)
        {
            await SeedConformanceAsync(ct);
        }
    }

    /// <summary>Roles of the products a tenant gives its own applications (idtyp = app), not people: not in the admin role catalogue.</summary>
    public static readonly IReadOnlySet<string> ApplicationOnlyRoles = new HashSet<string>(StringComparer.Ordinal)
    {
        "Site.Read.All", "Site.ReadWrite.All", "Lists.ReadWrite.All",
        // Contract 1.26 (BlueChat R4).
        "Chat.Messages.Read.All", "Chat.Create.All", "Channel.Messages.Read.All", "Team.Read.All", "Team.Manage.All", "Meetings.ReadWrite.All",
        "Presence.Read.All", "Chat.Bot",
    };

    /// <summary>Blue products (docs/05 3.1): variable with the resource identifier → definition. Registered when the variable is set.</summary>
    public static readonly (string Variable, Func<string, ResourceDefinition> Define)[] Products =
    [
        ("BID_RESOURCE_MAIL", id => new ResourceDefinition(id, "BlueMail",
            [new("mail.read", "Read your mail"), new("mail.send", "Send mail as you"), new("mail.settings", "Change your mail settings"),
                new("mail.admin", "Administer BlueMail on your behalf (admin center only)", true)],
            ["mail.standard", "mail.premium"], AppRoles: [new("Mail.Admin", "Mail administrator"), new("Mail.ComplianceReader", "Mail compliance reader"),
                new(AdminCenter.ReadRole, "Admin center (application)")],
            GroupClaims: GroupClaims.Security)),
        ("BID_RESOURCE_CHAT", id => new ResourceDefinition(id, "BlueChat",
            [new("chat.read", "Read your conversations"), new("chat.write", "Send messages as you"),
                // Contract 1.26 (BlueChat R4): Bot API and public API on a person's behalf; subscriptions follow the matching read scope.
                new("channel.read", "Read the teams, channels and members of the teams you are in"),
                new("channel.messages.read", "Read the channel messages you can read", true),
                new("channel.messages.send", "Post channel messages as you"),
                new("team.manage", "Create teams and channels and manage their members and settings, within your rights", true),
                new("meetings.readwrite", "Read and change your meetings"),
                new("meetings.artifacts.read", "Read recordings and transcripts of your meetings", true),
                new("presence.read", "Read the presence of people in your organisation"),
                new("chat.admin", "Administer BlueChat on your behalf (admin center only)", true)], ["chat.standard"],
            AppRoles:
            [
                new("Chat.Admin", "Chat administrator"), new("Chat.ComplianceReader", "Chat compliance reader"),
                // Contract 1.26 (BlueChat R4): roles a tenant gives applications (idtyp = app) — the assignment is the administrator's consent.
                new("Chat.Messages.Read.All", "Read all chat messages (application)"), new("Chat.Create.All", "Start chats (application)"),
                new("Channel.Messages.Read.All", "Read all channel messages (application)"), new("Team.Read.All", "Read all teams, channels and members (application)"),
                new("Team.Manage.All", "Create and manage all teams and channels (application)"), new("Meetings.ReadWrite.All", "Read and change all meetings (application)"),
                new("Presence.Read.All", "Read everyone's presence (application)"), new("Chat.Bot", "Act as a bot where installed (application)"),
                new(AdminCenter.ReadRole, "Admin center (application)"),
            ],
            GroupClaims: GroupClaims.Security)),
        // Contract 1.19 (R2 of BlueDrive): BlueDrive and BlueSite are one server, one web application, one sign-in — one resource, like
        // OneDrive and SharePoint. BID_RESOURCE_SITE is no longer a product of its own (MergedProducts).
        ("BID_RESOURCE_DRIVE", id => new ResourceDefinition(id, "BlueDrive",
            [new("drive.read", "Read your files"), new("drive.write", "Create and change your files"),
                new("site.read", "Read your sites"), new("site.write", "Change the content of your sites"),
                new("site.manage", "Create sites and manage their settings and members"),
                new("drive.admin", "Administer BlueDrive and BlueSite on your behalf (admin center only)", true)],
            ["drive.standard", "site.standard"],
            AppRoles:
            [
                new("Drive.Admin", "Drive administrator"), new("Site.Admin", "Site administrator"),
                // Contract 1.19 (R6): roles a tenant gives its own applications (client credentials, idtyp = app) for the BlueSite API.
                new("Site.Read.All", "Read all sites (application)"), new("Site.ReadWrite.All", "Read and change all sites (application)"),
                new("Lists.ReadWrite.All", "Read and change all lists (application)"),
                new(AdminCenter.ReadRole, "Admin center (application)"),
            ],
            GroupClaims: GroupClaims.Security)),
        // Contract 1.26 (BlueOffice R-OFFICE-01): BlueDoc, BlueSheet and BlueSlide — one server, one resource, one SKU (a higher tier is a later
        // MINOR change if the platform wants one).
        ("BID_RESOURCE_OFFICE", id => new ResourceDefinition(id, "BlueOffice",
            [new("office.read", "Open and read your documents"), new("office.write", "Edit your documents and work on them with others"),
                new("office.admin", "Administer BlueOffice on your behalf (admin center only)", true)], ["office.standard"],
            AppRoles: [new("Office.Admin", "Office administrator"), new(AdminCenter.ReadRole, "Admin center (application)")],
            GroupClaims: GroupClaims.Security)),
        // Contract 1.22 (BlueAdmin B-01): the shared admin center. Its own resource only names it (audience of events pushed to it); it
        // works with delegated directory tokens and decides nothing itself — BlueID and each product check the person's roles.
        // Contract 1.38 (B-31, D79): launcher.read — Blue products read the organisation's custom launcher tiles for their member (built-in exchange).
        ("BID_RESOURCE_ADMIN", id => new ResourceDefinition(id, "BlueAdmin",
            [new("admin.center", "Use the admin center"), new(AdminCenter.LauncherScope, "Show your organisation's custom tiles in the app launcher (Blue products only)")], [])),
    ];

    /// <summary>
    /// Contract 1.19: former product variables merged into another product's resource (variable → the variable of the resource it joined).
    /// A resource registered under the old variable before is merged into the new one at start (ApplicationRegistry.MergeResourceAsync).
    /// </summary>
    public static readonly (string Variable, string Into, string FormerName)[] MergedProducts = [("BID_RESOURCE_SITE", "BID_RESOURCE_DRIVE", "BlueSite")];

    /// <summary>What a product's own application may ask for besides its resource's scopes (same set as the sample product).</summary>
    public static readonly string[] ProductClientDirectoryScopes =
    [
        // directory.readwrite (1.19): delegated only — a token writes what the signed-in administrator may (docs/05 3.3), e.g. a product's
        // own migration of its shared mailboxes and rooms to resource accounts (docs/05 13).
        "directory.read", "directory.readwrite", "directory.read.all", "directory.delta", "events.poll", "internal.app_passwords.verify", "internal.users.lookup",
        "internal.sessions.read", "internal.users.legal_hold",
        "internal.tenants.read", "internal.mail.returns",
        // Contract 1.26 (BlueChat R1): obtained by exchanging the person's product token, without an exchange rule (docs/05 4.1).
        "directory.guests.invite",
    ];

    private async Task SeedProductsAsync(Guid platformId, CancellationToken ct)
    {
        var clients = config["BID_PRODUCT_CLIENTS_FILE"] is { Length: > 0 } file ? ProductClient.Load(file, allowPlainHttp: !env.IsProduction()) : [];
        foreach (var (variable, into, formerName) in MergedProducts)
        {
            var target = config[into] is { Length: > 0 } t ? t : null;
            var old = config[variable] is { Length: > 0 } o ? o : null;
            if (target is null)
            {
                if (old is not null)
                {
                    throw new InvalidOperationException($"{variable} is merged into {into} (contract 1.19): set {into} to the product's resource identifier.");
                }

                continue;
            }

            // The former resource (the old variable's value, or one seeded under the former name) joins the merged one: scopes, role
            // assignments, legal holds, app passwords, exchange rules and bound applications move; the old row is retired.
            var formers = await db.ApiResources.IgnoreQueryFilters()
                .Where(r => r.TenantId == platformId && r.DeletedAt == null && r.Identifier != target && (r.Identifier == old || r.Name == formerName))
                .Select(r => r.Identifier).ToListAsync(ct);
            foreach (var former in formers)
            {
                await registry.MergeResourceAsync(former, target, ct);
                log.LogWarning("Resource {Former} merged into {Target} (contract 1.19: {Variable} joined {Into})", former, target, variable, into);
            }
        }

        var resources = new Dictionary<string, ResourceDefinition>(StringComparer.Ordinal);
        foreach (var (variable, define) in Products)
        {
            if (config[variable] is { Length: > 0 } identifier)
            {
                var d = define(identifier);
                // The product's events and token lifetimes are configured with its confidential application (one file for the
                // product's whole registration; public clients carry none of it).
                if (clients.FirstOrDefault(c => c.Resource == identifier && !c.Public) is { } owner)
                {
                    d = d with
                    {
                        EventEndpoint = owner.EventEndpoint, EventBearerToken = owner.EventBearerToken, EventTypes = owner.EventTypes,
                        AccessTokenMinutes = owner.AccessTokenMinutes, RefreshTokenDays = owner.RefreshTokenDays,
                        PublicClientRefreshTokenDays = owner.PublicClientRefreshTokenDays, StatusBaseUrl = owner.TenantStatusBaseUrl,
                        SkuLimits = owner.SkuLimits, ServicePlans = owner.ServicePlans, LaunchTiles = owner.LaunchTiles,
                    };
                }

                await registry.RenameSeededAsync(platformId, d, ct);
                await registry.EnsureResourceAsync(platformId, d, ct);
                resources[identifier] = d;
            }
        }

        var directory = settings.Issuer + DirectoryResourceSuffix;
        // Contract 1.23 (docs/00 D56): the admin center's application also reaches every Blue product's resource with its *.admin scope.
        var products = Products.Where(p => p.Variable != "BID_RESOURCE_ADMIN" && config[p.Variable] is { Length: > 0 })
            .Select(p => (Identifier: config[p.Variable]!, Scope: AdminCenter.ProductScopes[p.Variable])).ToList();
        foreach (var c in clients)
        {
            if (!resources.TryGetValue(c.Resource, out var resource))
            {
                throw new InvalidOperationException(
                    $"BID_PRODUCT_CLIENTS_FILE: {c.ClientId} names resource {c.Resource}, which is not one of the BID_RESOURCE_* products set" +
                    (c.Resource == config["BID_RESOURCE_SITE"] ? " (BlueSite is part of the BlueDrive resource since contract 1.19: use BID_RESOURCE_DRIVE's identifier)." : "."));
            }

            if (c.Public)
            {
                // Contract 1.19: a desktop or mobile application of the product. Code (PKCE S256, required by the registry) and
                // refresh only, the product's own resource and scopes only: no client credentials, no token exchange, nothing of
                // the directory, the internal API or the event poll. Contract 1.31 (D70): "deviceCode" adds the device grant (a CLI);
                // without redirect URIs such a client has no code grant at all.
                await registry.EnsureClientAsync(platformId, new ClientDefinition(
                    c.ClientId, c.Name, ApplicationKind.Public, c.RedirectUris, c.PostLogoutRedirectUris,
                    [.. c.RedirectUris.Count > 0 ? [GrantTypes.AuthorizationCode] : Array.Empty<string>(), GrantTypes.RefreshToken,
                        .. c.DeviceCode ? [GrantTypes.DeviceCode] : Array.Empty<string>()], [c.Resource],
                    [.. ApplicationRegistry.OidcScopes, .. OwnScopes(resource)],
                    FirstParty: true, MultiTenant: true, ResourceIdentifier: c.Resource, RequirePar: c.RequirePar,
                    TokenSigningAlgorithm: c.TokenSigningAlgorithm), ct);
                continue;
            }

            var adminCenter = c.Resource == settings.AdminCenterResource;
            await registry.EnsureClientAsync(platformId, new ClientDefinition(
                c.ClientId, c.Name, ApplicationKind.Confidential, c.RedirectUris, c.PostLogoutRedirectUris,
                [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                [c.Resource, directory, .. adminCenter ? products.Select(p => p.Identifier) : []],
                [.. ApplicationRegistry.OidcScopes, .. OwnScopes(resource), .. ProductClientDirectoryScopes,
                    .. adminCenter ? [.. AdminCenter.DirectoryScopes, AdminCenter.OwnerClaimsScope, .. products.Select(p => p.Scope)] : Array.Empty<string>()],
                Jwks: c.Jwks, FirstParty: true, MultiTenant: true, BackchannelLogoutUri: c.BackchannelLogoutUri, ResourceIdentifier: c.Resource,
                RequirePar: c.RequirePar, TokenSigningAlgorithm: c.TokenSigningAlgorithm), ct);
        }
    }

    /// <summary>A product's own scopes for its applications: not the ones reserved for the admin center (contract 1.23).</summary>
    private static IEnumerable<string> OwnScopes(ResourceDefinition resource) =>
        resource.Scopes.Select(s => s.Value).Where(s => !AdminCenter.Reserved(s));

    /// <summary>The tenant, user and clients the OpenID conformance suite signs in with (docs/06 P2, scripts/conformance).</summary>
    private async Task SeedConformanceAsync(CancellationToken ct)
    {
        var password = config["BID_CONFORMANCE_USER_PASSWORD"] ?? throw new InvalidOperationException("BID_CONFORMANCE_USER_PASSWORD is required in conformance mode.");
        var suite = (config["BID_CONFORMANCE_SUITE_URL"] ?? "https://localhost.emobix.co.uk:8443").TrimEnd('/') + "/test/a/blueid";
        var tenant = await SampleDataSeeder.SeededTenants(db, ["conformance"]).FirstOrDefaultAsync(ct);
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
