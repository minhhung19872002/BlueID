using System.Linq.Expressions;
using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public sealed record AddressDto(string Address, AddressType Type);

public sealed record PhotoDto(string Etag);

/// <summary>Contract 1.19: what a resource account (accountType RESOURCE) stands for; null for people.</summary>
public sealed record ResourceAccountDto(ResourceKind Kind, int? Capacity, string? Location);

/// <summary>Contract 1.19: the resource part of a request that creates a resource account (a missing kind is an error, not a default).</summary>
public sealed record ResourceAccountInput(ResourceKind? Kind, int? Capacity, string? Location);

/// <summary>The User object of docs/05 8.3 (directory API and admin portal).</summary>
public sealed record DirectoryUserDto(
    Guid Id, Guid TenantId, string UserPrincipalName, string DisplayName, string? GivenName, string? FamilyName, string? Mail,
    IReadOnlyList<AddressDto> Addresses, string? JobTitle, string? Department, string? Office, string? MobilePhone, string? BusinessPhone,
    string? EmployeeId, Guid? ManagerId, Guid? OrgUnitId, AccountType AccountType, Guid? HomeTenantId, UserSource Source, string? ExternalId,
    UserStatus Status, bool AccountEnabled, string? Locale, string? TimeZone, string? HourCycle, string? UsageLocation, IReadOnlyList<string> Licenses,
    PhotoDto? Photo, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, DateTimeOffset? LastSignInAt, DateTimeOffset? DeletedAt, DateTimeOffset? RestoreUntil,
    ResourceAccountDto? Resource = null, string? Pronouns = null, string? NamePronunciation = null,
    IReadOnlyDictionary<string, System.Text.Json.JsonElement>? Extensions = null, DateOnly? EmployeeHireDate = null, DateOnly? EmployeeLeaveDate = null)
{
    /// <summary>Weak validator for If-Match (changes whenever the row changes).</summary>
    public string ETag => DirectoryQueries.ETagOf(UpdatedAt);
}

/// <summary>The Group object of docs/05 8.3.</summary>
/// <param name="Addresses">Contract 1.44 (B-36): every address of the group, the primary one (= <c>mail</c>) first; empty without mail.</param>
/// <param name="OrgUnitId">Contract 1.48 (B-40): the org unit whose administrators manage the group; null = none.</param>
/// <param name="IsAssignableToRole">Contract 1.86 (B-57): the group was made to hold admin roles; only a global administrator changes it.</param>
/// <param name="AllowGuests">Contract 1.84 (B-59): whether a collaboration group takes guests; null for the other types.</param>
/// <param name="GuestAccess">Contract 1.89 (B-61): guests in the group may see its content (the organisation's switch; AllowGuests only says whether new ones may join); null for the other types.</param>
public sealed record DirectoryGroupDto(
    Guid Id, string DisplayName, string? Description, string? Mail, GroupType Type, GroupMembership Membership, string? DynamicRule,
    GroupVisibility Visibility, UserSource Source, string? ExternalId, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, IReadOnlyList<AddressDto> Addresses,
    Guid? OrgUnitId, bool? AllowGuests, bool? GuestAccess, bool IsAssignableToRole);

/// <summary>Contract 1.25 (B-19): a deleted group that can still be restored (until <paramref name="RestoreUntil"/>).</summary>
public sealed record DeletedGroupDto(Guid Id, string DisplayName, string? Description, string? Mail, GroupType Type, GroupMembership Membership,
    UserSource Source, DateTimeOffset DeletedAt, DateTimeOffset RestoreUntil);

public sealed record DomainDto(Guid Id, string Name, string UnicodeName, bool Verified, DateTimeOffset? VerifiedAt, bool IsDefault, bool Federated,
    string VerificationRecord, IReadOnlyList<string> SupportedServices, bool IsPlatform = false, bool IsFallback = false);

/// <param name="Plans">Contract 1.54 (B-46): the SKU's service plans; empty when the product declares none.</param>
/// <param name="DisabledPlans">What the direct assignment turns off; null when the licence comes through groups only.</param>
public sealed record LicenseDto(string Sku, string? Resource, IReadOnlyList<string> AssignedVia, IReadOnlyList<LicensePlanDto> Plans, IReadOnlyList<string>? DisabledPlans);

/// <summary>Contract 1.54 (B-46): a licence of a group and the service plans it does not give.</summary>
public sealed record GroupLicenseDto(string Sku, IReadOnlyList<ServicePlan> Plans, IReadOnlyList<string> DisabledPlans);

/// <summary>A member of a group: a user or a group, with the few fields a list needs.</summary>
public sealed record MemberDto(string Type, Guid Id, string DisplayName, string? Mail);

public sealed record OrgUnitDto(Guid Id, Guid? ParentId, string Name);

/// <param name="Helpdesk">Contract 1.30 (B-25): the organisation's own support contact; null when none is set.</param>
/// <param name="Slug">Contract 1.80: the organisation's short name; it can change (event tenant.slug_changed), the id never does.</param>
public sealed record TenantInfoDto(Guid Id, string Name, string DefaultLocale, string DefaultTimeZone, string DataRegion, TenantStatus Status,
    HelpdeskContact? Helpdesk = null, string? Slug = null);

/// <summary>A delta page (docs/05 8.5): items, and either the next page or the token for next time.</summary>
public sealed record DeltaPage(IReadOnlyList<JsonElement> Items, string? NextCursor, string? DeltaToken);

/// <summary>
/// Read side of the directory, shared by /directory/v1 and /admin/v1. Lists: filter (docs/05 8.2), keyset pages ordered
/// by a sort key then id, count on the same row set (lesson 9). Delta follows the per-tenant change_seq.
/// </summary>
public sealed class DirectoryQueries(BlueIdDbContext db, GroupGraph graph, Licensing licensing, IDataProtectionProvider protection, TimeProvider clock)
{
    public const int MaxTop = 999;
    public static readonly TimeSpan DeltaTokenLifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// Weak ETag of a row version. PostgreSQL keeps microseconds, .NET ticks are 100 ns: the value is cut to microseconds so the tag of a row just
    /// saved (still in memory) equals the tag of the same row read back (BUG-127).
    /// </summary>
    public static string ETagOf(DateTimeOffset updatedAt) =>
        "W/\"" + (updatedAt.UtcTicks - updatedAt.UtcTicks % 10).ToString(System.Globalization.CultureInfo.InvariantCulture) + "\"";

    // ---------------- Users ----------------

    public async Task<Page<DirectoryUserDto>> UsersAsync(Guid tenantId, string? filter, string? search, string? orderBy, int top, string? cursor, bool count,
        Expression<Func<User, bool>>? scope, CancellationToken ct, bool? isAdmin = null, bool? licensed = null, string? withoutLicense = null)
    {
        top = Math.Clamp(top, 1, MaxTop);
        var q = db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.TenantId == tenantId && u.DeletedAt == null && u.AccountType != AccountType.Partner);
        if (scope is not null)
        {
            q = q.Where(scope);
        }

        // Contract 1.23 (B-03, /admin/v1/users): holds a BlueID admin role (any scope); has a licence assignment, direct or through a
        // group (as seats are counted, docs/05 3.1).
        if (isAdmin is { } admin)
        {
            q = q.Where(u => db.AdminRoleAssignments.IgnoreQueryFilters().Any(a => a.UserId == u.Id && a.DeletedAt == null) == admin);
        }

        if (licensed is { } lic)
        {
            q = q.Where(u => (db.LicenseAssignments.IgnoreQueryFilters().Any(a => a.UserId == u.Id && a.DeletedAt == null) ||
                              db.GroupMembers.IgnoreQueryFilters().Any(m => m.MemberUserId == u.Id && m.DeletedAt == null &&
                                  db.Groups.IgnoreQueryFilters().Any(g => g.Id == m.GroupId && g.DeletedAt == null) &&
                                  db.LicenseAssignments.IgnoreQueryFilters().Any(a => a.GroupId == m.GroupId && a.DeletedAt == null))) == lic);
        }

        // Contract 1.90 (B-62): people whose "licenses" name no SKU of this resource (Licensing.EffectiveAsync: live subscriptions only).
        if (withoutLicense is not null)
        {
            var skus = await LiveSkusOfAsync(tenantId, withoutLicense, ct);
            q = q.Where(u => u.AccountType != AccountType.Resource &&
                             !db.LicenseAssignments.IgnoreQueryFilters().Any(a => a.UserId == u.Id && a.DeletedAt == null && skus.Contains(a.ProductSku)) &&
                             !db.GroupMembers.IgnoreQueryFilters().Any(m => m.MemberUserId == u.Id && m.DeletedAt == null &&
                                 db.Groups.IgnoreQueryFilters().Any(g => g.Id == m.GroupId && g.DeletedAt == null) &&
                                 db.LicenseAssignments.IgnoreQueryFilters().Any(a => a.GroupId == m.GroupId && a.DeletedAt == null && skus.Contains(a.ProductSku))));
        }

        if (!string.IsNullOrWhiteSpace(filter))
        {
            q = q.Where(Filter.Parse(filter, await db.WithExtensionsAsync(tenantId, FilterAttributes.Users, filter, ct)));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = Like(search);
            q = q.Where(u => EF.Functions.ILike(u.DisplayName, s) || EF.Functions.ILike(u.UserPrincipalName, s));
        }

        long? total = count ? await q.LongCountAsync(ct) : null;
        var pos = Cursor.Decode(cursor);
        List<User> rows;
#pragma warning disable CA1309 // translated to SQL comparisons in the database collation, the one ORDER BY uses
        switch (orderBy ?? "displayName")
        {
            case "displayName":
                if (pos is not null)
                {
                    q = q.Where(u => string.Compare(u.DisplayName, pos.Key) > 0 || (u.DisplayName == pos.Key && u.Id > pos.Id));
                }

                rows = await q.OrderBy(u => u.DisplayName).ThenBy(u => u.Id).Take(top + 1).ToListAsync(ct);
                break;
            case "userPrincipalName":
                if (pos is not null)
                {
                    q = q.Where(u => string.Compare(u.UserPrincipalName, pos.Key) > 0 || (u.UserPrincipalName == pos.Key && u.Id > pos.Id));
                }

                rows = await q.OrderBy(u => u.UserPrincipalName).ThenBy(u => u.Id).Take(top + 1).ToListAsync(ct);
                break;
            default:
                throw new AppException(HttpStatusCode.BadRequest, "order_by_invalid");
        }
#pragma warning restore CA1309
        string? next = null;
        if (rows.Count > top)
        {
            var last = rows[top - 1];
            next = Cursor.Encode(orderBy == "userPrincipalName" ? last.UserPrincipalName : last.DisplayName, last.Id);
        }

        return new Page<DirectoryUserDto>(await ToDtosAsync(rows.Take(top).ToList(), ct), next, total);
    }

    /// <summary>SKUs of a resource the tenant has a live subscription of; a resource that has no licences is refused, not answered with everybody.</summary>
    private async Task<List<string>> LiveSkusOfAsync(Guid tenantId, string identifier, CancellationToken ct)
    {
        var declared = await db.ApiResources.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.Identifier == identifier && r.DeletedAt == null &&
                        (r.TenantId == tenantId || db.Tenants.IgnoreQueryFilters().Any(t => t.Id == r.TenantId && t.Type == TenantType.Platform)))
            .Select(r => r.LicenseSkus).FirstOrDefaultAsync(ct);
        var skus = declared is null ? [] : JsonSerializer.Deserialize<List<string>>(declared)!;
        if (skus.Count == 0)
        {
            throw new ValidationFailedException([new FieldError("withoutLicense", "license_resource_unknown")]);
        }

        var now = clock.GetUtcNow();
        return await db.Subscriptions.IgnoreQueryFilters()
            .Where(s => s.TenantId == tenantId && s.DeletedAt == null && skus.Contains(s.ProductSku) && s.Status == SubscriptionStatus.Active &&
                        s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now))
            .Select(s => s.ProductSku).ToListAsync(ct);
    }

    /// <summary>A user by id or by "upn:&lt;address&gt;" (docs/05 8.4); null when not in the tenant (or not in scope).</summary>
    public async Task<User?> FindUserAsync(Guid tenantId, string idOrUpn, CancellationToken ct, bool includeDeleted = false)
    {
        var q = db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.TenantId == tenantId && u.AccountType != AccountType.Partner && (includeDeleted || u.DeletedAt == null));
        if (idOrUpn.StartsWith("upn:", StringComparison.Ordinal))
        {
            return Identifiers.TryNormalizeAddress(idOrUpn[4..], out var upn) ? await q.FirstOrDefaultAsync(u => u.UserPrincipalName == upn, ct) : null;
        }

        return Guid.TryParse(idOrUpn, out var id) ? await q.FirstOrDefaultAsync(u => u.Id == id, ct) : null;
    }

    public async Task<IReadOnlyList<DirectoryUserDto>> ToDtosAsync(IReadOnlyList<User> users, CancellationToken ct)
    {
        var ids = users.Select(u => u.Id).ToList();
        var addresses = (await db.UserAddresses.IgnoreQueryFilters().AsNoTracking().Where(a => a.UserId != null && ids.Contains(a.UserId.Value) && a.DeletedAt == null)
                .OrderBy(a => a.Type).ThenBy(a => a.Address).ToListAsync(ct))
            .ToLookup(a => a.UserId!.Value);
        var lic = await licensing.EffectiveAsync(ids, ct);
        // Contract 1.30 (B-24): optional profile fields only where the tenant has them on.
        var tenantIds = users.Select(u => u.TenantId).Distinct().ToList();
        var fields = await db.ProfileFieldPolicies.IgnoreQueryFilters().AsNoTracking().Where(p => tenantIds.Contains(p.TenantId) && p.DeletedAt == null)
            .ToDictionaryAsync(p => p.TenantId, ct);
        string? Pronouns(User u) => fields.TryGetValue(u.TenantId, out var f) && f.Pronouns ? u.Pronouns : null;
        string? Pronunciation(User u) => fields.TryGetValue(u.TenantId, out var f) && f.NamePronunciation ? u.NamePronunciation : null;
        return users.Select(u => new DirectoryUserDto(u.Id, u.TenantId, u.UserPrincipalName, u.DisplayName, u.GivenName, u.FamilyName, u.Mail,
            addresses[u.Id].Select(a => new AddressDto(a.Address, a.Type)).ToList(), u.JobTitle, u.Department, u.Office, u.MobilePhone, u.BusinessPhone,
            u.EmployeeId, u.ManagerId, u.OrgUnitId, u.AccountType, u.HomeTenantId, u.Source, u.ExternalId, u.Status, u.Status == UserStatus.Active, u.Locale,
            u.TimeZone, u.HourCycle, u.UsageLocation, lic[u.Id].Order(StringComparer.Ordinal).ToList(), u.PhotoKey is null ? null : new PhotoDto(u.PhotoKey),
            u.CreatedAt, u.UpdatedAt, u.LastSignInAt, u.DeletedAt, u.DeletedRestoreUntil,
            u.ResourceKind is { } kind ? new ResourceAccountDto(kind, u.Capacity, u.Location) : null, Pronouns(u), Pronunciation(u),
            ExtensionAttributes.Read(u.Extensions), u.EmployeeHireDate, u.EmployeeLeaveDate)).ToList();
    }

    public async Task<DirectoryUserDto> UserDtoAsync(User user, CancellationToken ct) => (await ToDtosAsync([user], ct))[0];

    public async Task<IReadOnlyList<DirectoryUserDto>> DeletedUsersAsync(Guid tenantId, CancellationToken ct) =>
        await ToDtosAsync(await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => u.TenantId == tenantId && u.DeletedAt != null && u.AccountType != AccountType.Partner && u.DeletedRestoreUntil > clock.GetUtcNow())
            .OrderBy(u => u.DeletedAt).ThenBy(u => u.Id).Take(MaxTop).ToListAsync(ct), ct);

    public async Task<IReadOnlyList<DeletedGroupDto>> DeletedGroupsAsync(Guid tenantId, Expression<Func<Group, bool>>? scope, CancellationToken ct) =>
        (await db.Groups.IgnoreQueryFilters().AsNoTracking().Where(scope ?? (g => true))
            .Where(g => g.TenantId == tenantId && g.DeletedAt != null && g.RestoreUntil > clock.GetUtcNow())
            .OrderByDescending(g => g.DeletedAt).ThenBy(g => g.Id).Take(MaxTop).ToListAsync(ct))
        .Select(g => new DeletedGroupDto(g.Id, g.DisplayName, g.Description, g.Mail, g.Type, g.Membership, g.Source, g.DeletedAt!.Value, g.RestoreUntil!.Value)).ToList();

    /// <param name="scope">The people the caller may see (an org-unit administrator); null = everyone.</param>
    public async Task<DirectoryUserDto?> ManagerAsync(User user, CancellationToken ct, Expression<Func<User, bool>>? scope = null) =>
        user.ManagerId is { } m && await db.Users.IgnoreQueryFilters().AsNoTracking().Where(scope ?? (u => true))
            .FirstOrDefaultAsync(u => u.Id == m && u.TenantId == user.TenantId && u.DeletedAt == null, ct) is { } mgr
            ? await UserDtoAsync(mgr, ct)
            : null;

    public async Task<IReadOnlyList<DirectoryUserDto>> DirectReportsAsync(User user, CancellationToken ct, Expression<Func<User, bool>>? scope = null) =>
        await ToDtosAsync(await db.Users.IgnoreQueryFilters().AsNoTracking().Where(scope ?? (u => true)).Where(u => u.ManagerId == user.Id && u.TenantId == user.TenantId && u.DeletedAt == null)
            .OrderBy(u => u.DisplayName).ThenBy(u => u.Id).Take(MaxTop).ToListAsync(ct), ct);

    public async Task<IReadOnlyList<LicenseDto>> LicensesAsync(User user, CancellationToken ct)
    {
        var owners = await licensing.SkuOwnersAsync(ct);
        var resources = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Select(r => new { r.Id, r.Identifier, r.ServicePlans }).ToDictionaryAsync(r => r.Id, ct);
        return (await licensing.SourcesAsync(user.Id, ct)).GroupBy(x => x.Sku, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g =>
            {
                var resource = owners.TryGetValue(g.Key, out var r) ? resources.GetValueOrDefault(r) : null;
                var plans = ServicePlans.Of(resource?.ServicePlans, g.Key);
                var direct = g.Where(x => x.Via == "direct").ToList();
                return new LicenseDto(g.Key, resource?.Identifier, g.Select(x => x.Via).Distinct().ToList(),
                    [.. plans.Select(p => new LicensePlanDto(p.Id, p.Name, g.Any(x => x.DisabledPlans?.Contains(p.Id) != true)))],
                    direct.Count == 0 ? null : [.. plans.Select(p => p.Id).Where(id => direct[0].DisabledPlans?.Contains(id) == true)]);
            }).ToList();
    }

    public async Task<IReadOnlyList<GroupLicenseDto>> GroupLicensesAsync(Group group, CancellationToken ct)
    {
        var owners = await licensing.SkuOwnersAsync(ct);
        var plans = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Select(r => new { r.Id, r.ServicePlans }).ToDictionaryAsync(r => r.Id, r => r.ServicePlans, ct);
        return (await db.LicenseAssignments.IgnoreQueryFilters().AsNoTracking().Where(a => a.GroupId == group.Id && a.DeletedAt == null).OrderBy(a => a.ProductSku).ToListAsync(ct))
            .Select(a =>
            {
                var of = ServicePlans.Of(owners.TryGetValue(a.ProductSku, out var r) ? plans.GetValueOrDefault(r) : null, a.ProductSku);
                return new GroupLicenseDto(a.ProductSku, of, [.. of.Select(p => p.Id).Where(id => a.DisabledPlans?.Contains(id) == true)]);
            }).ToList();
    }

    public async Task<IReadOnlyList<DirectoryGroupDto>> MemberOfAsync(User user, bool transitive, CancellationToken ct)
    {
        var ids = transitive
            ? await graph.GroupsOfUserAsync(user.Id, ct)
            : await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == user.Id && m.DeletedAt == null).Select(m => m.GroupId).ToListAsync(ct);
        return await GroupDtosAsync(await db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => ids.Contains(g.Id) && g.DeletedAt == null)
            .OrderBy(g => g.DisplayName).ThenBy(g => g.Id).ToListAsync(ct), ct);
    }

    // ---------------- Groups ----------------

    public async Task<DirectoryGroupDto> GroupDtoAsync(Group group, CancellationToken ct) => (await GroupDtosAsync([group], ct))[0];

    public async Task<IReadOnlyList<DirectoryGroupDto>> GroupDtosAsync(IReadOnlyList<Group> groups, CancellationToken ct)
    {
        var ids = groups.Where(g => g.Mail != null).Select(g => g.Id).ToList();
        var addresses = (ids.Count == 0 ? [] : await db.UserAddresses.IgnoreQueryFilters().AsNoTracking()
                .Where(a => a.GroupId != null && ids.Contains(a.GroupId.Value) && a.DeletedAt == null).ToListAsync(ct))
            .ToLookup(a => a.GroupId!.Value);
        var tenants = groups.Where(g => g.Type == GroupType.Collaboration).Select(g => g.TenantId).Distinct().ToList();
        var blocked = tenants.Count == 0 ? [] : await CollaborationGuests.BlockedAsync(db, tenants, ct);
        return groups.Select(g => new DirectoryGroupDto(g.Id, g.DisplayName, g.Description, g.Mail, g.Type, g.Membership, g.DynamicRule, g.Visibility, g.Source,
            g.ExternalId, g.CreatedAt, g.UpdatedAt,
            addresses[g.Id].OrderByDescending(a => a.Type == AddressType.Primary).ThenBy(a => a.Address, StringComparer.Ordinal)
                .Select(a => new AddressDto(a.Address, a.Type)).ToList(), g.OrgUnitId, g.GuestSetting, g.Type == GroupType.Collaboration ? !blocked.Contains(g.TenantId) : null, g.AssignableToRoles)).ToList();
    }

    public async Task<Page<DirectoryGroupDto>> GroupsAsync(Guid tenantId, string? filter, string? search, int top, string? cursor, bool count,
        Expression<Func<Group, bool>>? scope, CancellationToken ct, bool? hasOwner = null)
    {
        top = Math.Clamp(top, 1, MaxTop);
        var q = db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => g.TenantId == tenantId && g.DeletedAt == null);
        if (scope is not null)
        {
            q = q.Where(scope);
        }

        // Contract 1.90 (B-62): a deleted owner owns nothing, as in OwnersAsync.
        if (hasOwner is { } owned)
        {
            q = q.Where(g => db.GroupOwners.IgnoreQueryFilters().Any(o => o.GroupId == g.Id && o.DeletedAt == null &&
                db.Users.IgnoreQueryFilters().Any(u => u.Id == o.UserId && u.DeletedAt == null)) == owned);
        }

        if (!string.IsNullOrWhiteSpace(filter))
        {
            q = q.Where(Filter.Parse(filter, FilterAttributes.Groups));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = Like(search);
            q = q.Where(g => EF.Functions.ILike(g.DisplayName, s) || (g.Mail != null && EF.Functions.ILike(g.Mail, s)));
        }

        long? total = count ? await q.LongCountAsync(ct) : null;
        if (Cursor.Decode(cursor) is { } pos)
        {
#pragma warning disable CA1309
            q = q.Where(g => string.Compare(g.DisplayName, pos.Key) > 0 || (g.DisplayName == pos.Key && g.Id > pos.Id));
#pragma warning restore CA1309
        }

        var rows = await q.OrderBy(g => g.DisplayName).ThenBy(g => g.Id).Take(top + 1).ToListAsync(ct);
        var next = rows.Count > top ? Cursor.Encode(rows[top - 1].DisplayName, rows[top - 1].Id) : null;
        return new Page<DirectoryGroupDto>(await GroupDtosAsync(rows.Take(top).ToList(), ct), next, total);
    }

    public Task<Group?> FindGroupAsync(Guid tenantId, Guid id, CancellationToken ct) =>
        db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(g => g.Id == id && g.TenantId == tenantId && g.DeletedAt == null, ct);

    public async Task<IReadOnlyList<MemberDto>> MembersAsync(Group group, bool transitive, CancellationToken ct)
    {
        List<Guid> userIds, groupIds;
        if (transitive)
        {
            userIds = await graph.TransitiveUsersAsync(group.Id, ct);
            groupIds = await graph.DescendantGroupsAsync(group.Id, ct);
        }
        else
        {
            var rows = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == group.Id && m.DeletedAt == null).ToListAsync(ct);
            userIds = rows.Where(r => r.MemberUserId != null).Select(r => r.MemberUserId!.Value).ToList();
            groupIds = rows.Where(r => r.MemberGroupId != null).Select(r => r.MemberGroupId!.Value).ToList();
        }

        var users = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => userIds.Contains(u.Id) && u.DeletedAt == null)
            .Select(u => new MemberDto("user", u.Id, u.DisplayName, u.Mail)).ToListAsync(ct);
        var groups = await db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => groupIds.Contains(g.Id) && g.DeletedAt == null)
            .Select(g => new MemberDto("group", g.Id, g.DisplayName, g.Mail)).ToListAsync(ct);
        return users.Concat(groups).OrderBy(m => m.DisplayName, StringComparer.CurrentCulture).ThenBy(m => m.Id).ToList();
    }

    public async Task<IReadOnlyList<MemberDto>> OwnersAsync(Group owned, CancellationToken ct) =>
        await (from o in db.GroupOwners.IgnoreQueryFilters()
               join u in db.Users.IgnoreQueryFilters() on o.UserId equals u.Id
               where o.GroupId == owned.Id && o.DeletedAt == null && u.DeletedAt == null
               orderby u.DisplayName, u.Id
               select new MemberDto("user", u.Id, u.DisplayName, u.Mail)).ToListAsync(ct);

    /// <summary>Whether a person may see a private group: member (directly or nested) or owner.</summary>
    public async Task<HashSet<Guid>> VisiblePrivateGroupsAsync(Guid userId, CancellationToken ct)
    {
        var set = (await graph.GroupsOfUserAsync(userId, ct)).ToHashSet();
        set.UnionWith(await db.GroupOwners.IgnoreQueryFilters().Where(o => o.UserId == userId && o.DeletedAt == null).Select(o => o.GroupId).ToListAsync(ct));
        return set;
    }

    // ---------------- Tenant ----------------

    public async Task<IReadOnlyList<DomainDto>> DomainsAsync(Guid tenantId, bool verifiedOnly, CancellationToken ct) =>
        (await db.Domains.IgnoreQueryFilters().AsNoTracking().Where(d => d.TenantId == tenantId && d.DeletedAt == null && (!verifiedOnly || d.VerifiedAt != null))
            .OrderByDescending(d => d.IsDefault).ThenBy(d => d.Domain).ToListAsync(ct))
        .Select(d => new DomainDto(d.Id, d.Domain, Identifiers.DomainForDisplay(d.Domain), d.VerifiedAt != null, d.VerifiedAt, d.IsDefault, d.FederationId != null,
            d.VerificationToken, d.SupportedServices, d.IsPlatform, d.IsFallback)).ToList();

    public async Task<TenantInfoDto> TenantAsync(Guid tenantId, CancellationToken ct)
    {
        var t = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == tenantId, ct);
        return new TenantInfoDto(t.Id, t.Name, t.DefaultLocale, t.DefaultTimeZone, t.DataRegion, t.Status, TenantProfile.Read(t.Profile).Helpdesk, t.Slug);
    }

    public async Task<IReadOnlyList<OrgUnitDto>> OrgUnitsAsync(Guid tenantId, CancellationToken ct) =>
        await db.OrgUnits.IgnoreQueryFilters().AsNoTracking().Where(o => o.TenantId == tenantId && o.DeletedAt == null)
            .OrderBy(o => o.Name).ThenBy(o => o.Id).Select(o => new OrgUnitDto(o.Id, o.ParentId, o.Name)).ToListAsync(ct);

    /// <summary>An org unit and all units below it.</summary>
    public async Task<HashSet<Guid>> OrgUnitSubtreeAsync(Guid tenantId, IEnumerable<Guid> roots, CancellationToken ct)
    {
        var all = await db.OrgUnits.IgnoreQueryFilters().AsNoTracking().Where(o => o.TenantId == tenantId && o.DeletedAt == null)
            .Select(o => new { o.Id, o.ParentId }).ToListAsync(ct);
        var children = all.Where(o => o.ParentId != null).ToLookup(o => o.ParentId!.Value, o => o.Id);
        var result = new HashSet<Guid>();
        var stack = new Stack<Guid>(roots);
        while (stack.Count > 0)
        {
            var c = stack.Pop();
            if (result.Add(c))
            {
                foreach (var child in children[c])
                {
                    stack.Push(child);
                }
            }
        }

        return result;
    }

    // ---------------- Delta (docs/05 8.5) ----------------

    private sealed record DeltaState(string Kind, Guid Tenant, long From, long To, long? AfterSeq, Guid? AfterId, long IssuedTicks);

    private IDataProtector DeltaProtector => protection.CreateProtector("blueid.directory.delta");

    /// <summary>
    /// One page of users/groups delta. Without a token: every live object (initial sync); with one: each object changed
    /// after it, once, in its latest state, removed ones as @removed. The upper bound is fixed when a round starts, so a
    /// change during paging lands in the next round, never lost.
    /// </summary>
    public async Task<DeltaPage> DeltaAsync(Guid tenantId, string kind, string? deltaToken, string? cursor, int top, CancellationToken ct)
    {
        top = Math.Clamp(top, 1, MaxTop);
        DeltaState state;
        if (!string.IsNullOrEmpty(cursor))
        {
            state = ReadDelta(cursor, tenantId, kind, page: true);
        }
        else
        {
            // The counter, not the newest row: old rows are cleaned up (docs/00 D149).
            var to = await db.TenantSequences.Where(s => s.TenantId == tenantId).Select(s => (long?)s.LastSeq).FirstOrDefaultAsync(ct) ?? 0;
            var from = string.IsNullOrEmpty(deltaToken) ? -1 : ReadDelta(deltaToken, tenantId, kind, page: false).To;
            if (from >= 0 && await IsLostAsync(tenantId, from, ct))
            {
                throw new AppException(HttpStatusCode.Gone, "delta_token_expired");
            }

            state = new DeltaState(kind, tenantId, from, to, null, null, clock.GetUtcNow().UtcTicks);
        }

        // Contract 1.20 (R4 of BlueDrive): organisation units too, on the same change_seq (org_unit rows since 1.19).
        var objectType = kind switch { "users" => "user", "orgUnits" => "org_unit", _ => "group" };
        List<(Guid Id, long Seq)> page;
        if (state.From < 0)
        {
            // Initial round: live objects by id.
            var after = state.AfterId ?? Guid.Empty;
            var ids = kind switch
            {
                "users" => await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId && u.DeletedAt == null && u.AccountType != AccountType.Partner && u.Id > after).OrderBy(u => u.Id).Select(u => u.Id).Take(top + 1).ToListAsync(ct),
                "orgUnits" => await db.OrgUnits.IgnoreQueryFilters().Where(o => o.TenantId == tenantId && o.DeletedAt == null && o.Id > after).OrderBy(o => o.Id).Select(o => o.Id).Take(top + 1).ToListAsync(ct),
                _ => await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && g.Id > after).OrderBy(g => g.Id).Select(g => g.Id).Take(top + 1).ToListAsync(ct),
            };
            page = ids.Select(i => (i, 0L)).ToList();
        }
        else
        {
            var afterSeq = state.AfterSeq ?? 0;
            var afterId = state.AfterId ?? Guid.Empty;
            var rows = await db.ChangeLog.IgnoreQueryFilters()
                .Where(c => c.TenantId == tenantId && c.ObjectType == objectType && c.ChangeSeq > state.From && c.ChangeSeq <= state.To)
                .GroupBy(c => c.ObjectId).Select(g => new { Id = g.Key, Seq = g.Max(c => c.ChangeSeq) })
                .Where(x => x.Seq > afterSeq || (x.Seq == afterSeq && x.Id.CompareTo(afterId) > 0))
                .OrderBy(x => x.Seq).ThenBy(x => x.Id).Take(top + 1).ToListAsync(ct);
            page = rows.Select(r => (r.Id, r.Seq)).ToList();
        }

        var more = page.Count > top;
        page = page.Take(top).ToList();
        var items = kind switch
        {
            "users" => await UserDeltaItemsAsync(tenantId, page.Select(p => p.Id).ToList(), ct),
            "orgUnits" => await OrgUnitDeltaItemsAsync(tenantId, page.Select(p => p.Id).ToList(), ct),
            _ => await GroupDeltaItemsAsync(tenantId, page.Select(p => p.Id).ToList(), state, ct),
        };
        if (more)
        {
            var last = page[^1];
            return new DeltaPage(items, WriteDelta(state with { AfterSeq = last.Seq, AfterId = last.Id }), null);
        }

        return new DeltaPage(items, null, WriteDelta(new DeltaState(kind, tenantId, state.To, state.To, null, null, clock.GetUtcNow().UtcTicks)));
    }

    /// <summary>
    /// Whether this number was given out after the backup this database was restored from (docs/00 D150, scripts/ops/after-restore.sql): the
    /// caller then knows changes this database does not, and must start again.
    /// </summary>
    private async Task<bool> IsLostAsync(Guid tenantId, long seq, CancellationToken ct)
    {
        var restores = await db.ChangeLog.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.ObjectType == "restore" && c.ChangeSeq > seq).Select(c => c.Payload).ToListAsync(ct);
        return restores.Any(p =>
        {
            using var doc = JsonDocument.Parse(p!);
            return doc.RootElement.GetProperty("from").GetInt64() < seq;
        });
    }

    /// <summary>Contract 1.20: an org unit as GET /orgUnits shows it, or @removed (units are only soft-deleted: "deleted").</summary>
    private async Task<List<JsonElement>> OrgUnitDeltaItemsAsync(Guid tenantId, List<Guid> ids, CancellationToken ct)
    {
        var units = await db.OrgUnits.IgnoreQueryFilters().AsNoTracking().Where(o => ids.Contains(o.Id) && o.TenantId == tenantId).ToDictionaryAsync(o => o.Id, ct);
        return ids.Select(id => units.TryGetValue(id, out var o) && o.DeletedAt == null
                ? JsonSerializer.SerializeToElement(new OrgUnitDto(o.Id, o.ParentId, o.Name), Web.WebJson.Options)
                : JsonSerializer.SerializeToElement(new Dictionary<string, object>
                {
                    ["id"] = id, ["@removed"] = new { reason = units.ContainsKey(id) ? "deleted" : "hardDeleted" },
                }, Web.WebJson.Options))
            .ToList();
    }

    private async Task<List<JsonElement>> UserDeltaItemsAsync(Guid tenantId, List<Guid> ids, CancellationToken ct)
    {
        var users = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => ids.Contains(u.Id) && u.TenantId == tenantId).ToListAsync(ct);
        var live = (await ToDtosAsync(users.Where(u => u.DeletedAt == null && u.AccountType != AccountType.Partner).ToList(), ct)).ToDictionary(d => d.Id);
        var byId = users.ToDictionary(u => u.Id);
        // Contract 1.87 (D170): partner accounts are in the change log (their roles and sessions) but not in the directory.
        return ids.Where(id => !byId.TryGetValue(id, out var u) || u.AccountType != AccountType.Partner).Select(id => live.TryGetValue(id, out var dto)
                ? JsonSerializer.SerializeToElement(dto, Web.WebJson.Options)
                : JsonSerializer.SerializeToElement(new Dictionary<string, object>
                {
                    ["id"] = id, ["@removed"] = new { reason = byId.ContainsKey(id) ? "deleted" : "hardDeleted" },
                }, Web.WebJson.Options))
            .ToList();
    }

    private async Task<List<JsonElement>> GroupDeltaItemsAsync(Guid tenantId, List<Guid> ids, DeltaState state, CancellationToken ct)
    {
        var groups = await db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => ids.Contains(g.Id) && g.TenantId == tenantId).ToDictionaryAsync(g => g.Id, ct);
        var membership = state.From < 0
            ? Array.Empty<(Guid ObjectId, string Payload)>().ToLookup(x => x.ObjectId, x => x.Payload)
            : (await db.ChangeLog.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.TenantId == tenantId && c.ObjectType == "group" && ids.Contains(c.ObjectId) && c.Change == "members" &&
                            c.ChangeSeq > state.From && c.ChangeSeq <= state.To)
                .OrderBy(c => c.ChangeSeq).Select(c => new { c.ObjectId, c.Payload }).ToListAsync(ct))
            .ToLookup(c => c.ObjectId, c => c.Payload!);
        var dtos = (await GroupDtosAsync(groups.Values.Where(g => g.DeletedAt == null).ToList(), ct)).ToDictionary(d => d.Id);
        var result = new List<JsonElement>();
        foreach (var id in ids)
        {
            if (!groups.TryGetValue(id, out var g) || g.DeletedAt is not null)
            {
                // BUG-219: a purged group keeps its row without a restore window (so do groups deleted before contract 1.25): it never comes back.
                result.Add(JsonSerializer.SerializeToElement(
                    new Dictionary<string, object> { ["id"] = id, ["@removed"] = new { reason = g?.RestoreUntil is null ? "hardDeleted" : "deleted" } },
                    Web.WebJson.Options));
                continue;
            }

            var node = JsonSerializer.SerializeToNode(dtos[id], Web.WebJson.Options)!.AsObject();
            if (state.From < 0)
            {
                // Initial round: the full member list as "added".
                var members = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == id && m.DeletedAt == null)
                    .Select(m => new { type = m.MemberUserId != null ? "user" : "group", id = m.MemberUserId ?? m.MemberGroupId }).ToListAsync(ct);
                node["membersDelta"] = JsonSerializer.SerializeToNode(new { added = members, removed = Array.Empty<object>() }, Web.WebJson.Options);
            }
            else if (membership.Contains(id))
            {
                // Net effect over the round: added then removed cancels out, and vice versa.
                var net = new Dictionary<(string, Guid), bool>();
                foreach (var payload in membership[id])
                {
                    using var doc = JsonDocument.Parse(payload);
                    foreach (var (prop, isAdd) in new[] { ("added", true), ("removed", false) })
                    {
                        foreach (var m in doc.RootElement.GetProperty(prop).EnumerateArray())
                        {
                            var key = (m.GetProperty("type").GetString()!, m.GetProperty("id").GetGuid());
                            if (net.TryGetValue(key, out var prev) && prev != isAdd)
                            {
                                net.Remove(key);
                            }
                            else
                            {
                                net[key] = isAdd;
                            }
                        }
                    }
                }

                node["membersDelta"] = JsonSerializer.SerializeToNode(new
                {
                    added = net.Where(n => n.Value).Select(n => new { type = n.Key.Item1, id = n.Key.Item2 }),
                    removed = net.Where(n => !n.Value).Select(n => new { type = n.Key.Item1, id = n.Key.Item2 }),
                }, Web.WebJson.Options);
            }

            result.Add(JsonSerializer.SerializeToElement(node, Web.WebJson.Options));
        }

        return result;
    }

    private string WriteDelta(DeltaState s) => DeltaProtector.Protect(JsonSerializer.Serialize(s));

    private DeltaState ReadDelta(string token, Guid tenantId, string kind, bool page)
    {
        DeltaState? s;
        try
        {
            s = JsonSerializer.Deserialize<DeltaState>(DeltaProtector.Unprotect(token));
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            throw new AppException(HttpStatusCode.BadRequest, page ? "cursor_invalid" : "delta_token_invalid");
        }

        if (s is null || s.Tenant != tenantId || s.Kind != kind)
        {
            throw new AppException(HttpStatusCode.BadRequest, page ? "cursor_invalid" : "delta_token_invalid");
        }

        if (!page && clock.GetUtcNow() - new DateTimeOffset(s.IssuedTicks, TimeSpan.Zero) > DeltaTokenLifetime)
        {
            throw new AppException(HttpStatusCode.Gone, "delta_token_expired");
        }

        return s;
    }

    private static string Like(string search) =>
        Identifiers.CleanText(search).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal) + "%";
}
