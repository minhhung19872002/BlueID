using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Access;

/// <summary>Who a partner account stands for (claim <c>bid_partner</c>, docs/05 5.3).</summary>
public sealed record PartnerFacts(Guid Id, Guid Tid, string Name, Guid Sub);

/// <summary>
/// Contract 1.87 (B-58, docs/00 D170): the rules of partner relationships in one place: which roles may be delegated, whether a partner account works
/// right now, and which applications it opens.
/// </summary>
public static class PartnerAccess
{
    public const int MaxDays = 730;
    public const int MaxPeople = 100;
    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromDays(30);
    public static readonly TimeSpan AccountKept = TimeSpan.FromDays(30);

    /// <summary>
    /// Built-in roles that hand out no roles: with <c>roles.write</c> a partner could give itself a role that outlives the relationship.
    /// </summary>
    public static readonly IReadOnlyList<string> DelegableRoles =
        [.. AdminRoles.BuiltIn.Where(r => r.Key != AdminRoles.PlatformAdmin && !r.Value.Contains(Permissions.RolesWrite)).Select(r => r.Key).Order(StringComparer.Ordinal)];

    /// <summary>
    /// Null when the account may work in the customer now. Asked on every request of its session: the relationship is live, both organisations are
    /// active, and the person is still active at home and still named for this customer.
    /// </summary>
    public static async Task<string?> CheckAsync(BlueIdDbContext db, Guid accountId, DateTimeOffset now, CancellationToken ct) =>
        await (from p in db.PartnerPeople.IgnoreQueryFilters()
               join r in db.PartnerRelationships.IgnoreQueryFilters() on p.RelationshipId equals r.Id
               join home in db.Users.IgnoreQueryFilters() on p.UserId equals home.Id
               join partner in db.Tenants.IgnoreQueryFilters() on r.TenantId equals partner.Id
               join customer in db.Tenants.IgnoreQueryFilters() on r.CustomerTenantId equals customer.Id
               where p.AccountId == accountId && p.DeletedAt == null && r.DeletedAt == null && r.Status == PartnerRelationshipStatus.Active && r.EndsAt > now &&
                     home.DeletedAt == null && home.Status == UserStatus.Active && home.AccountType == AccountType.Member &&
                     (partner.Status == TenantStatus.Active || partner.Status == TenantStatus.Trial) &&
                     (customer.Status == TenantStatus.Active || customer.Status == TenantStatus.Trial)
               select p.Id).AnyAsync(ct) ? null : "partner_access_ended";

    public static async Task<PartnerFacts?> FactsAsync(BlueIdDbContext db, User account, CancellationToken ct) =>
        account.AccountType != AccountType.Partner
            ? null
            : await (from p in db.PartnerPeople.IgnoreQueryFilters()
                     join r in db.PartnerRelationships.IgnoreQueryFilters() on p.RelationshipId equals r.Id
                     join t in db.Tenants.IgnoreQueryFilters() on r.TenantId equals t.Id
                     where p.AccountId == account.Id
                     select new PartnerFacts(r.Id, t.Id, t.Name, p.UserId)).FirstOrDefaultAsync(ct);

    /// <summary>A partner account opens the admin center only; no product knows this kind of person as one of its users.</summary>
    public static async Task<bool> MayOpenAsync(BlueIdDbContext db, User user, ClientApplication app, string? adminCenterResource, CancellationToken ct) =>
        user.AccountType != AccountType.Partner || (app.FirstParty && adminCenterResource is not null &&
            await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Id == app.ResourceId && r.Identifier == adminCenterResource && r.DeletedAt == null, ct));

    public const string RefusedDescription = "A partner's account opens only the admin center of the organisation.";
}
