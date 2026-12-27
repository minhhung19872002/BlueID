using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Web.Services;

/// <summary>
/// Where the browser goes after it changed organisation (/partner/{id}/start, /switch): a page of BlueID, or of the admin center — an address on the
/// origin of one of its registered redirect URIs (contract 1.87, docs/00 D170). Anything else becomes the portal: never an open redirect.
/// </summary>
public sealed class ReturnAddress(BlueIdDbContext db, BidSettings settings, IOpenIddictApplicationManager applications)
{
    public async Task<string> ResolveAsync(HttpContext http, IUrlHelper urls, string? returnUrl, CancellationToken ct)
    {
        if (Uri.TryCreate(returnUrl, UriKind.Absolute, out var url) && url.Scheme is "https" or "http" && settings.AdminCenterResource is { } resource)
        {
            var clients = await (from a in db.ClientApplications.IgnoreQueryFilters()
                                 join r in db.ApiResources.IgnoreQueryFilters() on a.ResourceId equals r.Id
                                 where a.FirstParty && a.Enabled && a.DeletedAt == null && r.Identifier == resource && r.DeletedAt == null
                                 select a.ClientId).ToListAsync(ct);
            foreach (var client in clients)
            {
                if (await applications.FindByClientIdAsync(client, ct) is { } known &&
                    (await applications.GetRedirectUrisAsync(known, ct)).Any(u => Uri.TryCreate(u, UriKind.Absolute, out var x) && x.Scheme == url!.Scheme &&
                                                                                  x.IdnHost == url.IdnHost && x.Port == url.Port))
                {
                    return url!.AbsoluteUri;
                }
            }
        }

        return SignInFinisher.SafeReturnUrl(new PageContextLike(http, urls.IsLocalUrl), returnUrl);
    }
}

/// <summary>Finds the relationship through which a person of a partner may enter a customer now (docs/00 D170).</summary>
public sealed class PartnerEntries(BlueIdDbContext db, TimeProvider clock)
{
    public async Task<Guid?> OpenForAsync(Guid homeUserId, Guid customerTenantId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return await (from p in db.PartnerPeople.IgnoreQueryFilters()
                      join r in db.PartnerRelationships.IgnoreQueryFilters() on p.RelationshipId equals r.Id
                      where p.UserId == homeUserId && p.DeletedAt == null && r.CustomerTenantId == customerTenantId && r.DeletedAt == null &&
                            r.Status == PartnerRelationshipStatus.Active && r.EndsAt > now
                      orderby r.EndsAt descending
                      select (Guid?)r.Id).FirstOrDefaultAsync(ct);
    }
}
