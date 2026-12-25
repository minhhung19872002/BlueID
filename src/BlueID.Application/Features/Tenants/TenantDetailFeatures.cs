using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Features.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Features.Tenants;

public sealed record TenantDomainDto(string Domain, bool Verified, bool IsDefault, string TxtName, string TxtValue);
public sealed record TenantUserCountsDto(long Members, long Guests, long Disabled);
public sealed record TenantAuditDto(DateTimeOffset At, string Action, string? Actor, AuditResult Result, string? Detail);

/// <summary>The platform operators' tenant page (docs/00 D39).</summary>
public sealed record TenantDetailDto(TenantDto Tenant, IReadOnlyList<TenantDomainDto> Domains, TenantUserCountsDto Users,
    IReadOnlyList<SubscriptionDto> Subscriptions, IReadOnlyList<TenantAuditDto> Suspensions, IReadOnlyList<TenantAuditDto> Audit,
    DateTimeOffset? DeletionScheduledFor, IReadOnlyList<string>? FormerSlugs = null);

public sealed record GetTenantDetail(Guid TenantId) : IRequest<TenantDetailDto>;

/// <summary>Contract 1.80 (docs/00 D161): a new short name. Addresses of products made of the old one lead to the new one; domains stay.</summary>
public sealed record RenameTenantSlug(Guid TenantId, string? Slug) : IRequest<TenantDetailDto>;

public sealed class RenameTenantSlugHandler(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, Microsoft.Extensions.Configuration.IConfiguration config,
    ISender mediator) : IRequestHandler<RenameTenantSlug, TenantDetailDto>
{
    public async Task<TenantDetailDto> Handle(RenameTenantSlug r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var slug = r.Slug?.Trim().ToLowerInvariant();
        if (!PlatformDomains.IsAddressName(slug))
        {
            throw new ValidationFailedException([new FieldError("slug", "slug_not_an_address")]);
        }

        if (PlatformDomains.IsReserved(config, slug!))
        {
            throw new ValidationFailedException([new FieldError("slug", "slug_reserved")]);
        }

        await writer.RenameSlugAsync(r.TenantId, slug!, PlatformDomains.Suffix(config), me.Actor, ct);
        return await mediator.Send(new GetTenantDetail(r.TenantId), ct);
    }
}

public sealed class GetTenantDetailHandler(BlueIdDbContext db, ICurrentUser me, Licensing licensing, TimeProvider clock, ISender mediator)
    : IRequestHandler<GetTenantDetail, TenantDetailDto>
{
    public async Task<TenantDetailDto> Handle(GetTenantDetail r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var tenant = (await mediator.Send(new ListTenants(), ct)).FirstOrDefault(t => t.Id == r.TenantId) ?? throw AppException.NotFound("tenant_not_found");
        var row = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == r.TenantId, ct);
        var domains = await db.Domains.IgnoreQueryFilters().AsNoTracking().Where(d => d.TenantId == r.TenantId && d.DeletedAt == null)
            .OrderByDescending(d => d.IsDefault).ThenBy(d => d.Domain)
            .Select(d => new TenantDomainDto(d.Domain, d.VerifiedAt != null, d.IsDefault, d.Domain, d.VerificationToken)).ToListAsync(ct);
        var users = db.Users.IgnoreQueryFilters().Where(u => u.TenantId == r.TenantId && u.DeletedAt == null);
        var counts = new TenantUserCountsDto(
            await users.LongCountAsync(u => u.AccountType == AccountType.Member, ct),
            await users.LongCountAsync(u => u.AccountType == AccountType.Guest, ct),
            await users.LongCountAsync(u => u.Status != UserStatus.Active, ct));
        var audit = db.AuditLogs.IgnoreQueryFilters().AsNoTracking().Where(a => a.TenantId == r.TenantId);
        var suspensionRows = await audit.Where(a => a.Action == "tenant.suspended" || a.Action == "tenant.resumed").OrderByDescending(a => a.Id).Take(50).ToListAsync(ct);
        var recentRows = await audit.OrderByDescending(a => a.Id).Take(50).ToListAsync(ct);
        // The trail keeps the actor's id; the page names them (operators included) unless the row already carries a name (support).
        var actorIds = suspensionRows.Concat(recentRows).Where(a => a.ActorId != null).Select(a => a.ActorId!.Value).Distinct().ToList();
        var names = await db.Users.IgnoreQueryFilters().Where(u => actorIds.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.UserPrincipalName, ct);
        TenantAuditDto Dto(AuditLog a) => new(a.OccurredAt, a.Action,
            a.ActorName ?? (a.ActorId is { } id && names.TryGetValue(id, out var n) ? n : null), a.Result, a.NewValue);
        var suspensions = suspensionRows.Select(Dto).ToList();
        var recent = recentRows.Select(Dto).ToList();
        return new TenantDetailDto(tenant, domains, counts, await EntitlementHandlers.ForTenantAsync(db, licensing, clock, r.TenantId, ct),
            suspensions, recent, row.DeletionScheduledFor,
            await db.TenantSlugs.IgnoreQueryFilters().Where(s => s.TenantId == r.TenantId && s.Slug != row.Slug).OrderBy(s => s.CreatedAt).Select(s => s.Slug).ToListAsync(ct));
    }
}

/// <summary>One product's answer about a tenant (docs/05 7.7); State "reported" or "not_reported" (no endpoint, error, timeout).</summary>
public sealed record ProductTenantStatusDto(string Resource, string Name, string State, bool? Provisioned, long? ActiveUsers, long? StorageBytes);

public sealed record GetTenantProductStatus(Guid TenantId) : IRequest<IReadOnlyList<ProductTenantStatusDto>>;

/// <summary>
/// Asks every platform product <c>GET {resource}/blueid/tenants/{tid}/status</c> with a two-minute JWT signed by BlueID (typ
/// <c>blueid-status+jwt</c>, aud = the resource, tid). Five seconds each, all in parallel; anything but a well-formed 200 is
/// "not_reported" (docs/00 D39).
/// </summary>
public sealed class GetTenantProductStatusHandler(BlueIdDbContext db, ICurrentUser me, IHttpClientFactory http, KeyRing keys, BidSettings settings,
    ILogger<GetTenantProductStatusHandler> log) : IRequestHandler<GetTenantProductStatus, IReadOnlyList<ProductTenantStatusDto>>
{
    public const string TokenType = "blueid-status+jwt";
    public const string HttpClientName = "blueid-product-status";

    public async Task<IReadOnlyList<ProductTenantStatusDto>> Handle(GetTenantProductStatus r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        if (!await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == r.TenantId, ct))
        {
            throw AppException.NotFound("tenant_not_found");
        }

        var platform = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstAsync(ct);
        var directory = settings.Issuer + Seeding.OAuthSeeder.DirectoryResourceSuffix;
        var products = await db.ApiResources.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.TenantId == platform && x.DeletedAt == null && x.Identifier != directory)
            .OrderBy(x => x.Name).Select(x => new { x.Identifier, x.Name, x.StatusBaseUrl }).ToListAsync(ct);
        return await Task.WhenAll(products.Select(p => AskAsync(p.Identifier, p.Name, r.TenantId, ct, p.StatusBaseUrl)));
    }

    private async Task<ProductTenantStatusDto> AskAsync(string resource, string name, Guid tenantId, CancellationToken ct, string? statusBaseUrl = null)
    {
        var notReported = new ProductTenantStatusDto(resource, name, "not_reported", null, null, null);
        try
        {
            var now = DateTime.UtcNow;
            var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = settings.Issuer + "/",
                Audience = resource,
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddMinutes(2),
                TokenType = TokenType,
                SigningCredentials = new SigningCredentials(keys.Active.Key, SecurityAlgorithms.RsaSha256),
                Claims = new Dictionary<string, object> { ["tid"] = tenantId.ToString("D"), ["jti"] = Guid.NewGuid().ToString("N") },
            });
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            // Contract 1.19: the product may name where it answers (dev: the identifier does not reach the machine); aud stays the identifier.
            using var req = new HttpRequestMessage(HttpMethod.Get, (statusBaseUrl ?? resource).TrimEnd('/') + "/blueid/tenants/" + tenantId.ToString("D") + "/status");
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            using var res = await http.CreateClient(HttpClientName).SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!res.IsSuccessStatusCode)
            {
                return notReported;
            }

            // The answer is three small fields: read at most 64 KB of it, a larger one counts as no answer.
            const int MaxStatusBytes = 64 * 1024;
            await using var body = await res.Content.ReadAsStreamAsync(timeout.Token);
            var buffer = new byte[MaxStatusBytes + 1];
            var read = 0;
            int n;
            while (read < buffer.Length && (n = await body.ReadAsync(buffer.AsMemory(read), timeout.Token)) > 0)
            {
                read += n;
            }

            if (read > MaxStatusBytes)
            {
                return notReported;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(buffer.AsMemory(0, read));
            var root = doc.RootElement;
            static long? Number(System.Text.Json.JsonElement e, string n) =>
                e.TryGetProperty(n, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.Number && v.TryGetInt64(out var x) && x >= 0 ? x : null;
            if (!root.TryGetProperty("provisioned", out var provisioned) || provisioned.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
            {
                return notReported;
            }

            return new ProductTenantStatusDto(resource, name, "reported", provisioned.GetBoolean(), Number(root, "activeUsers"), Number(root, "storageBytes"));
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or InvalidOperationException)
        {
            log.LogInformation("Tenant status of {Resource} not reported: {Error}", resource, e.GetType().Name);
            return notReported;
        }
    }
}

/// <summary>What the tenant wizard and subscription editor offer (docs/00 D38): data regions, SKUs with their product, platform domain.</summary>
public sealed record PlatformCatalogDto(IReadOnlyList<string> DataRegions, string? PlatformDomain, IReadOnlyList<SkuDto> Skus);

public sealed record SkuDto(string Sku, string Product);

public sealed record GetPlatformCatalog : IRequest<PlatformCatalogDto>;

public sealed class GetPlatformCatalogHandler(BlueIdDbContext db, ICurrentUser me, Microsoft.Extensions.Configuration.IConfiguration config)
    : IRequestHandler<GetPlatformCatalog, PlatformCatalogDto>
{
    public async Task<PlatformCatalogDto> Handle(GetPlatformCatalog r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var resources = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => x.DeletedAt == null).OrderBy(x => x.Name)
            .Select(x => new { x.Name, x.LicenseSkus }).ToListAsync(ct);
        var skus = resources.SelectMany(x => (System.Text.Json.JsonSerializer.Deserialize<string[]>(x.LicenseSkus) ?? []).Select(s => new SkuDto(s, x.Name)))
            .OrderBy(s => s.Sku, StringComparer.Ordinal).ToList();
        return new PlatformCatalogDto(CreateTenantHandler.Regions(config), config["BID_PLATFORM_DOMAIN"], skus);
    }
}

/// <summary>People of a tenant for a platform operator (the support picker, docs/00 D41): search, first 20.</summary>
public sealed record SearchTenantUsers(Guid TenantId, string? Search) : IRequest<Page<BlueID.Application.Directory.DirectoryUserDto>>;

public sealed class SearchTenantUsersHandler(BlueIdDbContext db, ICurrentUser me, DirectoryQueries queries)
    : IRequestHandler<SearchTenantUsers, Page<BlueID.Application.Directory.DirectoryUserDto>>
{
    public async Task<Page<BlueID.Application.Directory.DirectoryUserDto>> Handle(SearchTenantUsers r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        return await queries.UsersAsync(r.TenantId, null, r.Search, "displayName", 20, null, false, null, ct);
    }
}
