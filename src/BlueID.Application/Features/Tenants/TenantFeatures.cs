using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Tenants;

public sealed record TenantDto(Guid Id, string Name, string Slug, TenantStatus Status, TenantType Type, string DefaultLocale, string DefaultTimeZone,
    IReadOnlyList<string> Domains, long Users, string DataRegion = "default", DomainVerificationDto? DomainVerification = null, string? InvitationSentTo = null);

/// <summary>The DNS record that proves the domain (docs/05 8: TXT at the domain itself).</summary>
public sealed record DomainVerificationDto(string Domain, bool Verified, string TxtName, string TxtValue);

/// <summary>Platform administrators only (guarded by platform permissions, and the caller must belong to the platform tenant).</summary>
public sealed record ListTenants : IRequest<IReadOnlyList<TenantDto>>;

public sealed class ListTenantsHandler(BlueIdDbContext db, ICurrentUser me) : IRequestHandler<ListTenants, IReadOnlyList<TenantDto>>
{
    public async Task<IReadOnlyList<TenantDto>> Handle(ListTenants r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var tenants = await db.Tenants.IgnoreQueryFilters().Where(t => t.DeletedAt == null).OrderBy(t => t.Name).ThenBy(t => t.Id).AsNoTracking().ToListAsync(ct);
        var domains = await db.Domains.IgnoreQueryFilters().Where(d => d.DeletedAt == null).AsNoTracking()
            .Select(d => new { d.TenantId, d.Domain }).ToListAsync(ct);
        var counts = await db.Users.IgnoreQueryFilters().Where(u => u.DeletedAt == null).GroupBy(u => u.TenantId)
            .Select(g => new { g.Key, N = g.LongCount() }).ToDictionaryAsync(x => x.Key, x => x.N, ct);
        return tenants.Select(t => new TenantDto(t.Id, t.Name, t.Slug, t.Status, t.Type, t.DefaultLocale, t.DefaultTimeZone,
            domains.Where(d => d.TenantId == t.Id).Select(d => d.Domain).Order(StringComparer.Ordinal).ToList(), counts.GetValueOrDefault(t.Id), t.DataRegion)).ToList();
    }
}

/// <summary>
/// The tenant wizard (docs/00 D38). Older callers give AdminPassword (and get a domain marked verified, as before); the wizard gives
/// AdminContactEmail instead — the first administrator gets a one-time "choose your password" link there — and DomainVerified = false,
/// and gets back the TXT record that proves the domain.
/// </summary>
public sealed record CreateTenant(string Name, string Slug, string Domain, string DefaultLocale, string DefaultTimeZone,
    string AdminUserPrincipalName, string AdminDisplayName, string? AdminPassword = null, string? AdminContactEmail = null, string? DataRegion = null,
    bool DomainVerified = true) : IRequest<TenantDto>;

/// <summary>Creates a customer tenant with its first domain and a global administrator, in one transaction.</summary>
public sealed class CreateTenantHandler(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, Auth.PasswordResetService invitations,
    Microsoft.Extensions.Configuration.IConfiguration config) : IRequestHandler<CreateTenant, TenantDto>
{
    /// <summary>BID_DATA_REGIONS: the data regions this deployment serves (comma list, default "default").</summary>
    public static IReadOnlyList<string> Regions(Microsoft.Extensions.Configuration.IConfiguration config) =>
        (config["BID_DATA_REGIONS"] is { Length: > 0 } list ? list : "default")
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static readonly HashSet<string> ReservedSlugs = new(StringComparer.Ordinal)
    {
        "id", "www", "api", "app", "apps", "admin", "portal", "auth", "login", "sso", "oauth", "saml", "scim", "platform", "support", "status",
        "static", "cdn", "assets", "mail", "chat", "drive", "site", "sites", "smtp", "imap", "pop", "mx", "autoconfig", "autodiscover",
        "mta-sts", "dns", "ns1", "ns2", "blueid", "localhost",
    };

    /// <summary>The label of the issuer's host directly under the platform domain (id.blue.example → "id"), or null.</summary>
    private static string? IssuerLabel(Microsoft.Extensions.Configuration.IConfiguration config)
    {
        if (config["BID_PLATFORM_DOMAIN"] is not { Length: > 0 } platform || !Uri.TryCreate(config["BID_ISSUER"], UriKind.Absolute, out var issuer))
        {
            return null;
        }

        var host = issuer.Host;
        if (!host.EndsWith("." + platform, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var rest = host[..^(platform.Length + 1)];
        return rest[(rest.LastIndexOf('.') + 1)..].ToLowerInvariant();
    }

    public async Task<TenantDto> Handle(CreateTenant r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        if (!System.Text.RegularExpressions.Regex.IsMatch(r.Slug ?? "", "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"))
        {
            throw new ValidationFailedException([new FieldError("slug", "slug_invalid")]);
        }

        // The initial domain {slug}.{platform domain} is verified by construction: a slug must not take a name the service itself uses
        // under that domain (BUG-071) — the issuer's label and the usual service host names.
        if (ReservedSlugs.Contains(r.Slug!) || IssuerLabel(config) == r.Slug)
        {
            throw new ValidationFailedException([new FieldError("slug", "slug_reserved")]);
        }

        var regions = Regions(config);
        var region = string.IsNullOrWhiteSpace(r.DataRegion) ? regions[0] : r.DataRegion.Trim();
        if (!regions.Contains(region, StringComparer.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("dataRegion", "data_region_unsupported")]);
        }

        string? contact = null;
        if (string.IsNullOrEmpty(r.AdminPassword))
        {
            if (!Infrastructure.Text.Identifiers.TryNormalizeAddress(r.AdminContactEmail ?? "", out var address))
            {
                throw new ValidationFailedException([new FieldError("adminContactEmail", "tenant_admin_contact_required")]);
            }

            contact = address;
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var tenant = await writer.CreateTenantAsync(r.Name, r.Slug!, TenantType.Customer, r.DefaultLocale, r.DefaultTimeZone, me.Actor, ct, region);
        var domain = await writer.AddDomainAsync(tenant.Id, r.Domain, verified: r.DomainVerified, isDefault: true, me.Actor, ct);
        // The initial domain {slug}.{platform domain} (docs/00 D38): verified by construction — the platform owns the parent — so the
        // first administrator has a sign-in name before the customer's own domain is proven by DNS.
        var initial = config["BID_PLATFORM_DOMAIN"] is { Length: > 0 } platformDomain && !string.Equals(domain.Domain, $"{tenant.Slug}.{platformDomain}", StringComparison.OrdinalIgnoreCase)
            ? await writer.AddDomainAsync(tenant.Id, $"{tenant.Slug}.{platformDomain}", verified: true, isDefault: false, me.Actor, ct)
            : null;
        var admin = await writer.CreateUserAsync(tenant.Id, contact is null
            ? new NewUser(r.AdminUserPrincipalName, r.AdminDisplayName, Password: r.AdminPassword, MustChangePassword: true)
            : new NewUser(r.AdminUserPrincipalName, r.AdminDisplayName), me.Actor, ct);
        await writer.AssignAdminRoleAsync(tenant.Id, admin.Id, Security.AdminRoles.GlobalAdmin, me.Actor, ct);
        if (contact is not null)
        {
            await invitations.InviteAsync(admin, tenant, contact, ct);
        }

        await tx.CommitAsync(ct);
        return new TenantDto(tenant.Id, tenant.Name, tenant.Slug, tenant.Status, tenant.Type, tenant.DefaultLocale, tenant.DefaultTimeZone,
            [domain.Domain, .. initial is null ? Array.Empty<string>() : [initial.Domain]], 1,
            tenant.DataRegion, new DomainVerificationDto(domain.Domain, domain.VerifiedAt is not null, domain.Domain, domain.VerificationToken), contact);
    }
}

public static class PlatformGuard
{
    /// <summary>Platform permissions are only honoured for members of the platform tenant (a customer GLOBAL_ADMIN never gets them).</summary>
    public static async Task EnsureAsync(BlueIdDbContext db, ICurrentUser me, CancellationToken ct)
    {
        var tenantId = me.TenantId;
        var isPlatform = await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == tenantId && t.Type == TenantType.Platform, ct);
        if (!isPlatform)
        {
            throw AppException.Forbidden();
        }
    }
}

/// <summary>Suspends or resumes a customer tenant (platform operators; docs/05 7.2 tenant.suspended / tenant.resumed).</summary>
public sealed record SetTenantSuspended(Guid TenantId, bool Suspended, string? Reason) : IRequest<TenantDto>;

public sealed class SetTenantSuspendedHandler(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, ISender mediator)
    : IRequestHandler<SetTenantSuspended, TenantDto>
{
    public async Task<TenantDto> Handle(SetTenantSuspended r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        await writer.SetTenantSuspendedAsync(r.TenantId, r.Suspended, r.Reason, me.Actor, ct);
        return (await mediator.Send(new ListTenants(), ct)).Single(t => t.Id == r.TenantId);
    }
}
