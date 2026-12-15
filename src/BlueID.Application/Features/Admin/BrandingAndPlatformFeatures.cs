using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// PROMPT 6.8: branding of the tenant; platform administration (resources, health of event delivery, signing keys).

public sealed record GetBranding : IRequest<TenantBranding>;

/// <summary>Localized (contract 1.40, docs/00 D89): texts per page language; left out = unchanged, {} = none.</summary>
public sealed record SetBranding(string? DisplayName, string? AccentColor, string? SignInMessage, string? TermsUrl = null, string? PrivacyUrl = null,
    IReadOnlyDictionary<string, BrandingText>? Localized = null)
    : IRequest<TenantBranding>;

/// <summary>ImageBase64 (PNG or JPEG) null removes the background.</summary>
public sealed record SetBackground(string? ImageBase64) : IRequest<TenantBranding>;

/// <summary>PngBase64 null removes the logo.</summary>
public sealed record SetLogo(string? PngBase64) : IRequest<TenantBranding>;

public sealed record PlatformResourceDto(Guid Id, string Identifier, string Name, string Owner, string? EventEndpoint, bool EventsEnabled, int Clients);

public sealed record ListPlatformResources : IRequest<IReadOnlyList<PlatformResourceDto>>;

public sealed record EventHealthDto(Guid ResourceId, string Identifier, string Name, int Pending, int Failed, int DeliveredLastHour,
    DateTimeOffset? OldestPendingAt, string? LastError);

public sealed record GetEventHealth : IRequest<IReadOnlyList<EventHealthDto>>;

public sealed record SigningKeyDto(string Kid, string Algorithm, string Status, DateTimeOffset CreatedAt, DateTimeOffset? ActivatedAt, DateTimeOffset? RetireAt,
    bool CanBecomeActive);

public sealed record ListSigningKeys : IRequest<IReadOnlyList<SigningKeyDto>>;

/// <summary>Promotes the NEXT key of an algorithm now (it must have been published for 48 hours).</summary>
public sealed record RotateSigningKey(string Algorithm) : IRequest<IReadOnlyList<SigningKeyDto>>;

public sealed class BrandingHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetBranding, TenantBranding>, IRequestHandler<SetBranding, TenantBranding>, IRequestHandler<SetLogo, TenantBranding>,
      IRequestHandler<SetBackground, TenantBranding>
{
    public async Task<TenantBranding> Handle(GetBranding r, CancellationToken ct) =>
        TenantBranding.Parse(await db.Tenants.AsNoTracking().Where(t => t.Id == me.TenantId).Select(t => t.Branding).FirstAsync(ct));

    public Task<TenantBranding> Handle(SetBranding r, CancellationToken ct) =>
        writer.SetBrandingAsync(me.TenantId, r.DisplayName, r.AccentColor, r.SignInMessage, me.Actor, ct, r.TermsUrl, r.PrivacyUrl, r.Localized);

    public Task<TenantBranding> Handle(SetBackground r, CancellationToken ct)
    {
        byte[]? image = null;
        if (r.ImageBase64 is { } b64)
        {
            if (b64.Length > (DirectoryWriter.BackgroundMaxBytes * 4 / 3) + 8)
            {
                throw new ValidationFailedException([new FieldError("background", "branding_background_invalid")]);
            }

            try
            {
                image = Convert.FromBase64String(b64);
            }
            catch (FormatException)
            {
                throw new ValidationFailedException([new FieldError("background", "branding_background_invalid")]);
            }
        }

        return writer.SetBackgroundAsync(me.TenantId, image, me.Actor, ct);
    }

    public Task<TenantBranding> Handle(SetLogo r, CancellationToken ct)
    {
        byte[]? png = null;
        if (r.PngBase64 is { } b64)
        {
            if (b64.Length > (DirectoryWriter.LogoMaxBytes * 4 / 3) + 8)
            {
                throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
            }

            try
            {
                png = Convert.FromBase64String(b64);
            }
            catch (FormatException)
            {
                throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
            }
        }

        return writer.SetLogoAsync(me.TenantId, png, me.Actor, ct);
    }
}

public sealed class PlatformHandlers(BlueIdDbContext db, ICurrentUser me, KeyRing ring, AuditWriter audit, TimeProvider clock)
    : IRequestHandler<ListPlatformResources, IReadOnlyList<PlatformResourceDto>>, IRequestHandler<GetEventHealth, IReadOnlyList<EventHealthDto>>,
      IRequestHandler<ListSigningKeys, IReadOnlyList<SigningKeyDto>>, IRequestHandler<RotateSigningKey, IReadOnlyList<SigningKeyDto>>
{
    public async Task<IReadOnlyList<PlatformResourceDto>> Handle(ListPlatformResources r, CancellationToken ct) =>
        await (from res in db.ApiResources.IgnoreQueryFilters()
               join t in db.Tenants.IgnoreQueryFilters() on res.TenantId equals t.Id
               where res.DeletedAt == null
               orderby res.Identifier
               select new PlatformResourceDto(res.Id, res.Identifier, res.Name, t.Name, res.EventEndpoint, res.EventsEnabled,
                   db.ClientApplications.IgnoreQueryFilters().Count(a => a.ResourceId == res.Id && a.DeletedAt == null))).AsNoTracking().ToListAsync(ct);

    public async Task<IReadOnlyList<EventHealthDto>> Handle(GetEventHealth r, CancellationToken ct)
    {
        var hourAgo = clock.GetUtcNow().AddHours(-1);
        var resources = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => x.DeletedAt == null && x.EventsEnabled).OrderBy(x => x.Identifier).ToListAsync(ct);
        var list = new List<EventHealthDto>();
        foreach (var res in resources)
        {
            var d = db.EventDeliveries.AsNoTracking().Where(x => x.ResourceId == res.Id);
            list.Add(new EventHealthDto(res.Id, res.Identifier, res.Name,
                await d.CountAsync(x => x.Status == DeliveryStatus.Pending, ct),
                await d.CountAsync(x => x.Status == DeliveryStatus.Failed, ct),
                await d.CountAsync(x => x.Status == DeliveryStatus.Delivered && x.DeliveredAt >= hourAgo, ct),
                await d.Where(x => x.Status == DeliveryStatus.Pending).OrderBy(x => x.CreatedAt).Select(x => (DateTimeOffset?)x.CreatedAt).FirstOrDefaultAsync(ct),
                await d.Where(x => x.LastError != null).OrderByDescending(x => x.Id).Select(x => x.LastError).FirstOrDefaultAsync(ct)));
        }

        return list;
    }

    public async Task<IReadOnlyList<SigningKeyDto>> Handle(ListSigningKeys r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.SigningKeys.AsNoTracking().Where(k => k.Status != SigningKeyStatus.Retired).OrderBy(k => k.Algorithm).ThenBy(k => k.CreatedAt).ToListAsync(ct);
        return rows.Select(k => new SigningKeyDto(k.Kid, k.Algorithm, EnumConversions.ToUpperName(k.Status), k.CreatedAt, k.ActivatedAt, k.RetireAt,
            k.Status == SigningKeyStatus.Next && k.CreatedAt + KeyRing.PublishBeforeUse <= now)).ToList();
    }

    public async Task<IReadOnlyList<SigningKeyDto>> Handle(RotateSigningKey r, CancellationToken ct)
    {
        if (!KeyRing.Algorithms.Contains(r.Algorithm, StringComparer.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("algorithm", "signing_algorithm_unsupported")]);
        }

        var before = ring.ActiveOf(r.Algorithm).Kid;
        await ring.RotateNowAsync(r.Algorithm, ct);
        var after = ring.ActiveOf(r.Algorithm).Kid;
        if (after == before)
        {
            throw AppException.Conflict("key_not_published_long_enough");
        }

        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("platform.signing_key_rotated", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "signing_key",
            after, new { kid = before }, new { kid = after, r.Algorithm }), ct);
        return await Handle(new ListSigningKeys(), ct);
    }
}
