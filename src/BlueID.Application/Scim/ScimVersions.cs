using System.Globalization;
using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Scim;

/// <summary>
/// SCIM versions and sorting (RFC 7644 3.4.2.3, 3.14; contract 1.21, docs/00 D52). A resource's <c>meta.version</c> is a weak ETag over
/// everything the resource shows: the row, its membership rows (added, removed — removed rows are soft-deleted and keep their time)
/// and the names it shows of other objects (a user's groups, a group's members). Equal versions mean an equal resource; a change of
/// any of these changes the version.
/// </summary>
public static class ScimVersions
{
    public static string Of(params object?[] parts)
    {
        var text = string.Join('|', parts.Select(p => p switch
        {
            null => "-",
            DateTimeOffset d => d.UtcTicks.ToString(CultureInfo.InvariantCulture),
            IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
            _ => p.ToString(),
        }));
        return "W/\"" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..20] + "\"";
    }

    /// <summary>If-Match / If-None-Match: "*" or a list of tags; weak and strong forms of one tag are the same here (SCIM uses weak ETags).</summary>
    public static bool Matches(string header, string version)
    {
        static string Bare(string t) => t.StartsWith("W/", StringComparison.Ordinal) ? t[2..] : t;
        return header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(t => t == "*" || string.Equals(Bare(t), Bare(version), StringComparison.Ordinal));
    }

    public static JsonObject Stamp(JsonObject resource, string version)
    {
        if (resource["meta"] is JsonObject meta)
        {
            meta["version"] = version;
        }

        return resource;
    }

    public static async Task<Dictionary<Guid, string>> UsersAsync(BlueIdDbContext db, IReadOnlyCollection<User> users, CancellationToken ct)
    {
        var ids = users.Select(u => u.Id).ToList();
        var rows = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId != null && ids.Contains(m.MemberUserId.Value))
            .GroupBy(m => m.MemberUserId!.Value)
            .Select(x => new { Id = x.Key, Changed = x.Max(m => m.UpdatedAt), Live = x.Count(m => m.DeletedAt == null) }).ToListAsync(ct);
        var names = await (from m in db.GroupMembers.IgnoreQueryFilters()
                           join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                           where m.MemberUserId != null && ids.Contains(m.MemberUserId.Value) && m.DeletedAt == null
                           group g by m.MemberUserId!.Value into x
                           select new { Id = x.Key, Changed = x.Max(g => g.UpdatedAt) }).ToListAsync(ct);
        return users.ToDictionary(u => u.Id, u =>
        {
            var m = rows.FirstOrDefault(r => r.Id == u.Id);
            return Of("user", u.UpdatedAt, m?.Changed, m?.Live ?? 0, names.FirstOrDefault(n => n.Id == u.Id)?.Changed);
        });
    }

    public static async Task<Dictionary<Guid, string>> GroupsAsync(BlueIdDbContext db, IReadOnlyCollection<Group> groups, CancellationToken ct)
    {
        var ids = groups.Select(g => g.Id).ToList();
        var rows = await db.GroupMembers.IgnoreQueryFilters().Where(m => ids.Contains(m.GroupId))
            .GroupBy(m => m.GroupId)
            .Select(x => new { Id = x.Key, Changed = x.Max(m => m.UpdatedAt), Live = x.Count(m => m.DeletedAt == null) }).ToListAsync(ct);
        var people = await (from m in db.GroupMembers.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on m.MemberUserId equals u.Id
                            where ids.Contains(m.GroupId) && m.DeletedAt == null
                            group u by m.GroupId into x
                            select new { Id = x.Key, Changed = x.Max(u => u.UpdatedAt) }).ToListAsync(ct);
        var nested = await (from m in db.GroupMembers.IgnoreQueryFilters()
                            join g in db.Groups.IgnoreQueryFilters() on m.MemberGroupId equals g.Id
                            where ids.Contains(m.GroupId) && m.DeletedAt == null
                            group g by m.GroupId into x
                            select new { Id = x.Key, Changed = x.Max(g => g.UpdatedAt) }).ToListAsync(ct);
        return groups.ToDictionary(g => g.Id, g =>
        {
            var m = rows.FirstOrDefault(r => r.Id == g.Id);
            return Of("group", g.UpdatedAt, m?.Changed, m?.Live ?? 0, people.FirstOrDefault(p => p.Id == g.Id)?.Changed,
                nested.FirstOrDefault(n => n.Id == g.Id)?.Changed);
        });
    }

    /// <summary>
    /// Runs a write under If-Match: one transaction holding the tenant's directory lock (membership changes) and the row lock, the
    /// current version compared inside it — two requests with the same tag cannot both pass (412 for the second).
    /// </summary>
    public static async Task<T> GuardedAsync<T>(BlueIdDbContext db, Guid tenantId, bool group, Guid id, string? ifMatch, Func<Task<string>> currentVersion,
        Func<Task<T>> work, CancellationToken ct)
    {
        if (ifMatch is null)
        {
            return await work();
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            await DirectoryWriter.LockTenantAsync(db, tenantId, ct);
            if (group)
            {
                await db.Database.SqlQuery<int>($"SELECT 1 AS value FROM directory.groups WHERE id = {id} FOR UPDATE").ToListAsync(ct);
            }
            else
            {
                await db.Database.SqlQuery<int>($"SELECT 1 AS value FROM directory.users WHERE id = {id} FOR UPDATE").ToListAsync(ct);
            }

            if (!Matches(ifMatch, await currentVersion()))
            {
                throw new ScimException(412, null, "The resource changed since that version (If-Match).");
            }

            var result = await work();
            await tx.CommitAsync(ct);
            return result;
        }
        catch
        {
            db.ChangeTracker.Clear();
            throw;
        }
    }

    // ---------------- sort ----------------

    private static bool Descending(string? sortOrder) => sortOrder?.Trim().ToLowerInvariant() switch
    {
        null or "" or "ascending" => false,
        "descending" => true,
        _ => throw ScimException.InvalidValue("sortOrder must be ascending or descending."),
    };

    private static IQueryable<T> By<T, TKey>(IQueryable<T> q, Expression<Func<T, TKey>> key, bool desc, Expression<Func<T, Guid>> id) =>
        desc ? q.OrderByDescending(key).ThenBy(id) : q.OrderBy(key).ThenBy(id);

    /// <summary>Users sorted by a SCIM attribute (id breaks ties, so pages do not overlap); no sortBy keeps the id order.</summary>
    public static IQueryable<User> Sort(IQueryable<User> q, string? sortBy, string? sortOrder)
    {
        var desc = Descending(sortOrder);
        return (string.IsNullOrWhiteSpace(sortBy) ? "id" : ScimFilter.NormalizePath(sortBy.Trim())) switch
        {
            "id" => desc ? q.OrderByDescending(u => u.Id) : q.OrderBy(u => u.Id),
            "username" or "emails" or "emails.value" => By(q, u => u.UserPrincipalName, desc, u => u.Id),
            "displayname" => By(q, u => u.DisplayName, desc, u => u.Id),
            "name.givenname" => By(q, u => u.GivenName, desc, u => u.Id),
            "name.familyname" => By(q, u => u.FamilyName, desc, u => u.Id),
            "externalid" => By(q, u => u.ExternalId, desc, u => u.Id),
            "title" => By(q, u => u.JobTitle, desc, u => u.Id),
            "enterprise.department" => By(q, u => u.Department, desc, u => u.Id),
            "enterprise.employeenumber" => By(q, u => u.EmployeeId, desc, u => u.Id),
            "meta.created" => By(q, u => u.CreatedAt, desc, u => u.Id),
            "meta.lastmodified" => By(q, u => u.UpdatedAt, desc, u => u.Id),
            var other => throw ScimException.InvalidValue($"sortBy {other} is not supported."),
        };
    }

    public static IQueryable<Group> Sort(IQueryable<Group> q, string? sortBy, string? sortOrder)
    {
        var desc = Descending(sortOrder);
        return (string.IsNullOrWhiteSpace(sortBy) ? "id" : ScimFilter.NormalizePath(sortBy.Trim())) switch
        {
            "id" => desc ? q.OrderByDescending(g => g.Id) : q.OrderBy(g => g.Id),
            "displayname" => By(q, g => g.DisplayName, desc, g => g.Id),
            "externalid" => By(q, g => g.ExternalId, desc, g => g.Id),
            "meta.created" => By(q, g => g.CreatedAt, desc, g => g.Id),
            "meta.lastmodified" => By(q, g => g.UpdatedAt, desc, g => g.Id),
            var other => throw ScimException.InvalidValue($"sortBy {other} is not supported."),
        };
    }
}
