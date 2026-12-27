using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Several membership changes of one group in one transaction (SCIM PATCH/PUT of members, Connect sync): the same checks
    /// as one by one (assigned groups only, members of this tenant, no cycles, depth, seats), one event per change.
    /// Adding a present member or removing an absent one is not an error here (SCIM is idempotent about it).
    /// </summary>
    Task ChangeMembersAsync(Guid tenantId, Guid groupId, IReadOnlyCollection<Guid> addUsers, IReadOnlyCollection<Guid> addGroups,
        IReadOnlyCollection<Guid> removeMembers, Actor actor, CancellationToken ct);

    /// <summary>The id the provisioning system knows the user or group by (null clears it).</summary>
    Task SetExternalIdAsync(Guid tenantId, string kind, Guid id, string? externalId, Actor actor, CancellationToken ct);

    Task<ProvisioningClient> CreateProvisioningClientAsync(Guid tenantId, string name, ProvisioningKind kind, byte[]? tokenHash, string? publicKeyJwk,
        bool passThrough, Actor actor, CancellationToken ct);

    /// <summary>Null = unchanged.</summary>
    Task<ProvisioningClient> UpdateProvisioningClientAsync(Guid tenantId, Guid id, bool? enabled, bool? passThrough, string? publicKeyJwk, byte[]? tokenHash,
        Actor actor, CancellationToken ct);

    Task DeleteProvisioningClientAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    Task RecordSyncReportAsync(Guid tenantId, Guid id, string reportJson, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    private static readonly string[] ChangedExternalId = ["externalId"];

    public async Task ChangeMembersAsync(Guid tenantId, Guid groupId, IReadOnlyCollection<Guid> addUsers, IReadOnlyCollection<Guid> addGroups,
        IReadOnlyCollection<Guid> removeMembers, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (group.Membership == GroupMembership.Dynamic)
        {
            throw AppException.Unprocessable("group_is_dynamic");
        }

        if (addUsers.Count + addGroups.Count + removeMembers.Count == 0)
        {
            return;
        }

        var userSet = addUsers.ToHashSet();
        var groupSet = addGroups.ToHashSet();
        var foundUsers = await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId && u.DeletedAt == null && userSet.Contains(u.Id)).CountAsync(ct);
        var foundGroups = await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && groupSet.Contains(g.Id)).CountAsync(ct);
        if (foundUsers != userSet.Count)
        {
            throw AppException.NotFound("user_not_found");
        }

        if (foundGroups != groupSet.Count)
        {
            throw AppException.NotFound("group_not_found");
        }

        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var current = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == groupId && m.DeletedAt == null).ToListAsync(ct);
            var presentUsers = current.Where(m => m.MemberUserId is not null).Select(m => m.MemberUserId!.Value).ToHashSet();
            var presentGroups = current.Where(m => m.MemberGroupId is not null).Select(m => m.MemberGroupId!.Value).ToHashSet();
            var newUsers = userSet.Where(u => !presentUsers.Contains(u)).ToList();
            var newGroups = groupSet.Where(g => !presentGroups.Contains(g)).ToList();
            var removeSet = removeMembers.ToHashSet();
            var removed = current.Where(m => removeSet.Contains(m.MemberUserId ?? m.MemberGroupId!.Value)).ToList();
            await EnsureMayJoinAsync(group, newUsers, newGroups.Count > 0, ct);
            foreach (var child in newGroups)
            {
                if (child == groupId || (await graph.DescendantGroupsAsync(child, ct)).Contains(groupId))
                {
                    throw AppException.Unprocessable("group_nesting_cycle");
                }

                if (await graph.DepthAboveAsync(groupId, ct) + 1 + await graph.DepthBelowAsync(child, ct) > GroupGraph.MaxDepth)
                {
                    throw AppException.Unprocessable("group_nesting_too_deep");
                }
            }

            if (newUsers.Count + newGroups.Count + removed.Count == 0)
            {
                return true;
            }

            var affected = newUsers.Concat(removed.Where(m => m.MemberUserId is not null).Select(m => m.MemberUserId!.Value)).Distinct().ToList();
            var before = await licensing.EffectiveAsync(affected, ct);
            var now = clock.GetUtcNow();
            foreach (var m in removed)
            {
                m.DeletedAt = now;
            }

            db.GroupMembers.AddRange(newUsers.Select(u => new GroupMember { TenantId = tenantId, GroupId = groupId, MemberUserId = u }));
            db.GroupMembers.AddRange(newGroups.Select(g => new GroupMember { TenantId = tenantId, GroupId = groupId, MemberGroupId = g }));
            await SaveUniqueAsync(ct, ("ux_group_members_user", "member_exists"), ("ux_group_members_group", "member_exists"));
            var after = await licensing.EffectiveAsync(affected, ct);
            await EnsureSeatsAsync(tenantId, after.Values.SelectMany(x => x).ToHashSet(StringComparer.Ordinal), ct);
            await MembershipChangedAsync(tenantId, groupId,
                [.. newUsers.Select(u => ("user", u)), .. newGroups.Select(g => ("group", g))],
                [.. removed.Select(m => (m.MemberUserId is null ? "group" : "user", m.MemberUserId ?? m.MemberGroupId!.Value))], ct);
            await LicenseEventsAsync(tenantId, before, after, ct);
            await SyncGroupRolesAsync(group, actor, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.members_changed", "group", groupId, null,
                new { added = newUsers.Count + newGroups.Count, removed = removed.Count }), ct);
            return true;
        }, ct);
    }

    public async Task SetExternalIdAsync(Guid tenantId, string kind, Guid id, string? externalId, Actor actor, CancellationToken ct)
    {
        var value = string.IsNullOrWhiteSpace(externalId) ? null : externalId.Trim();
        if (value is { Length: > 256 })
        {
            throw new ValidationFailedException([new FieldError("externalId", "external_id_invalid")]);
        }

        Entity row = kind == "group" ? await FindGroupAsync(tenantId, id, ct) : await FindUserAsync(tenantId, id, ct);
        var current = row is User u ? u.ExternalId : ((Group)row).ExternalId;
        if (string.Equals(current, value, StringComparison.Ordinal))
        {
            return;
        }

        await InTransactionAsync(async () =>
        {
            if (row is User user)
            {
                user.ExternalId = value;
            }
            else
            {
                ((Group)row).ExternalId = value;
            }

            await SaveUniqueAsync(ct, ("ux_users_external_id", "external_id_taken"), ("ux_groups_external_id", "external_id_taken"));
            await ChangeAsync(tenantId, kind, id, "updated", new { changed = ChangedExternalId }, ct, kind + ".updated");
            await audit.WriteAsync(Audit(actor, tenantId, kind + ".updated", kind, id, new { externalId = current }, new { externalId = value }), ct);
            return true;
        }, ct);
    }

    public async Task<ProvisioningClient> CreateProvisioningClientAsync(Guid tenantId, string name, ProvisioningKind kind, byte[]? tokenHash, string? publicKeyJwk,
        bool passThrough, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = new ProvisioningClient
            {
                TenantId = tenantId, Name = name, Kind = kind, TokenHash = tokenHash, PublicKeyJwk = publicKeyJwk, PassThrough = kind == ProvisioningKind.Agent && passThrough,
            };
            db.ProvisioningClients.Add(row);
            await SaveUniqueAsync(ct, ("ux_provisioning_clients_name", "provisioning_client_name_taken"), ("ux_provisioning_clients_token", "provisioning_client_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "provisioning.client_created", "provisioning_client", row.Id, null,
                new { name, Kind = EnumConversions.ToUpperName(kind), row.PassThrough }), ct);
            return row;
        }, ct);

    public async Task<ProvisioningClient> UpdateProvisioningClientAsync(Guid tenantId, Guid id, bool? enabled, bool? passThrough, string? publicKeyJwk,
        byte[]? tokenHash, Actor actor, CancellationToken ct)
    {
        var row = await ClientAsync(tenantId, id, ct);
        var before = new { row.Enabled, row.PassThrough, newKey = false, newToken = false };
        return await InTransactionAsync(async () =>
        {
            row.Enabled = enabled ?? row.Enabled;
            row.PassThrough = row.Kind == ProvisioningKind.Agent && (passThrough ?? row.PassThrough);
            if (publicKeyJwk is not null && row.Kind == ProvisioningKind.Agent)
            {
                row.PublicKeyJwk = publicKeyJwk;
            }

            if (tokenHash is not null && row.Kind == ProvisioningKind.Token)
            {
                row.TokenHash = tokenHash;
            }

            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "provisioning.client_changed", "provisioning_client", id, before,
                new { row.Enabled, row.PassThrough, newKey = publicKeyJwk is not null, newToken = tokenHash is not null }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteProvisioningClientAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await ClientAsync(tenantId, id, ct);
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            row.TokenHash = null;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "provisioning.client_deleted", "provisioning_client", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task RecordSyncReportAsync(Guid tenantId, Guid id, string reportJson, CancellationToken ct)
    {
        var row = await ClientAsync(tenantId, id, ct);
        row.LastSyncReport = reportJson;
        await db.SaveChangesAsync(ct);
    }

    private async Task<ProvisioningClient> ClientAsync(Guid tenantId, Guid id, CancellationToken ct) =>
        await db.ProvisioningClients.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId && c.DeletedAt == null, ct)
        ?? throw AppException.NotFound("provisioning_client_not_found");
}
