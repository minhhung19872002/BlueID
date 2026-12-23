using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>docs/00 D107: the rules of extension attributes, shared by the writer (definitions, values) and the queries.</summary>
public static partial class ExtensionAttributes
{
    public const int MaxPerTenant = 50;
    public const int MaxStringLength = 1000;

    /// <summary>Contract 1.59: how a filter or a dynamic group rule names one.</summary>
    public const string FilterPrefix = "extensions.";
    public static readonly IReadOnlyList<string> Types = ["STRING", "INTEGER", "BOOLEAN", "DATE"];

    /// <summary>camelCase, 1–40 characters, starting with a letter (the same key in JSON, events and the portal).</summary>
    public static bool IsValidName(string? name) => name is not null && NamePattern().IsMatch(name);

    /// <summary>The value as stored (JSON), or null when it does not fit the type.</summary>
    public static JsonNode? Normalize(string type, JsonElement value) => type switch
    {
        "STRING" when value.ValueKind == JsonValueKind.String && Infrastructure.Text.Identifiers.CleanText(value.GetString()!) is { Length: > 0 and <= MaxStringLength } s
            => JsonValue.Create(s),
        "INTEGER" when value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) => JsonValue.Create(n),
        "BOOLEAN" when value.ValueKind is JsonValueKind.True or JsonValueKind.False => JsonValue.Create(value.GetBoolean()),
        "DATE" when value.ValueKind == JsonValueKind.String &&
                    DateOnly.TryParseExact(value.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            => JsonValue.Create(d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)),
        _ => null,
    };

    /// <summary>The stored object as name → value; null when there is none.</summary>
    public static IReadOnlyDictionary<string, JsonElement>? Read(string? stored)
    {
        if (string.IsNullOrEmpty(stored) || stored == "{}")
        {
            return null;
        }

        var values = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(stored);
        return values is { Count: > 0 } ? new SortedDictionary<string, JsonElement>(values, StringComparer.Ordinal) : null;
    }

    [GeneratedRegex("^[a-z][a-zA-Z0-9]{0,39}$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();
}

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.41 (docs/00 D107): creates an extension attribute (<paramref name="existing"/> null) or changes the display name and description
    /// of one (the name and type never change). 400 <c>extension_name_invalid</c>, <c>extension_type_invalid</c>, <c>extension_display_name_invalid</c>;
    /// 409 <c>extension_name_taken</c>; 422 <c>extension_attributes_too_many</c> (50).
    /// </summary>
    /// <remarks>
    /// <paramref name="security"/> (docs/00 D110): a custom security attribute instead — same rules and name space, its own 50, values only through
    /// <see cref="SetSecurityAttributesAsync"/>.
    /// </remarks>
    Task<ExtensionAttribute> SaveExtensionAttributeAsync(Guid tenantId, string? existing, string name, string displayName, string type, string? description,
        Actor actor, CancellationToken ct, bool security = false);

    /// <summary>
    /// Deletes an attribute and erases its value from everybody (products get <c>user.updated</c> per person; security attributes: no event).
    /// 404 <c>extension_not_found</c>; 409 <c>extension_in_use</c> while the rule of a dynamic group names it (contract 1.59).
    /// </summary>
    Task DeleteExtensionAttributeAsync(Guid tenantId, string name, Actor actor, CancellationToken ct, bool security = false);

    /// <summary>
    /// Contract 1.41 (docs/00 D110): sets a person's custom security attribute values (name → value, null removes), checked as a whole like
    /// <c>extensions</c>. No change log entry and no event: nothing outside the attribute roles may learn them. Audit names only, never values.
    /// </summary>
    Task<User> SetSecurityAttributesAsync(Guid tenantId, Guid userId, IReadOnlyDictionary<string, JsonElement> values, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<ExtensionAttribute> SaveExtensionAttributeAsync(Guid tenantId, string? existing, string name, string displayName, string type,
        string? description, Actor actor, CancellationToken ct, bool security = false)
    {
        var label = Infrastructure.Text.Identifiers.CleanText(displayName ?? "");
        var text = Infrastructure.Text.Identifiers.CleanText(description ?? "");
        var errors = new List<FieldError>();
        if (existing is null && !ExtensionAttributes.IsValidName(name))
        {
            errors.Add(new FieldError("name", "extension_name_invalid"));
        }

        if (existing is null && !ExtensionAttributes.Types.Contains(type))
        {
            errors.Add(new FieldError("type", "extension_type_invalid"));
        }

        if (label.Length is 0 or > 100 || text.Length > 500)
        {
            errors.Add(new FieldError("displayName", "extension_display_name_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            ExtensionAttribute row;
            object? before = null;
            if (existing is null)
            {
                if (await db.ExtensionAttributes.IgnoreQueryFilters().CountAsync(x => x.TenantId == tenantId && x.Security == security, ct) >= ExtensionAttributes.MaxPerTenant)
                {
                    throw AppException.Unprocessable("extension_attributes_too_many");
                }

                row = new ExtensionAttribute { TenantId = tenantId, Name = name, Type = type, Security = security, CreatedBy = actor.UserId };
                db.ExtensionAttributes.Add(row);
            }
            else
            {
                row = await db.ExtensionAttributes.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.TenantId == tenantId && x.Name == existing && x.Security == security, ct)
                      ?? throw AppException.NotFound("extension_not_found");
                before = new { row.DisplayName, row.Description };
            }

            row.DisplayName = label;
            row.Description = text.Length == 0 ? null : text;
            await SaveUniqueAsync(ct, ("ux_extension_attributes_name", "extension_name_taken"));
            var kind = security ? "security_attribute" : "extension_attribute";
            await audit.WriteAsync(Audit(actor, tenantId, kind + (existing is null ? ".created" : ".updated"), kind,
                row.Id, before, new { row.Name, row.Type, row.DisplayName, row.Description }), ct);
            return row;
        }, ct);
    }

    private static readonly string[] ExtensionsChanged = ["extensions"];

    public async Task DeleteExtensionAttributeAsync(Guid tenantId, string name, Actor actor, CancellationToken ct, bool security = false) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.ExtensionAttributes.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.TenantId == tenantId && x.Name == name && x.Security == security, ct)
                      ?? throw AppException.NotFound("extension_not_found");
            if (!security)
            {
                // Its members would silently leave, and the rule could not be read any more.
                var rules = await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && g.DynamicRule != null)
                    .OrderBy(g => g.DisplayName).Select(g => new { g.DisplayName, g.DynamicRule }).ToListAsync(ct);
                if (rules.Where(g => Filter.Mentions(g.DynamicRule!, ExtensionAttributes.FilterPrefix + name)).Select(g => g.DisplayName).ToList() is { Count: > 0 } used)
                {
                    throw new AppException(System.Net.HttpStatusCode.Conflict, "extension_in_use",
                        new Dictionary<string, object?> { ["groups"] = string.Join(", ", used.Take(5)) + (used.Count > 5 ? ", …" : "") });
                }
            }

            db.ExtensionAttributes.Remove(row);
            await db.SaveChangesAsync(ct);
            if (security)
            {
                var erased = await db.Database.ExecuteSqlInterpolatedAsync(
                    $"UPDATE directory.users SET security_attributes = security_attributes - {name} WHERE tenant_id = {tenantId} AND security_attributes ? {name}", ct);
                await audit.WriteAsync(Audit(actor, tenantId, "security_attribute.deleted", "security_attribute", row.Id,
                    new { row.Name, row.Type, row.DisplayName }, new { erased }), ct);
                return true;
            }

            // The profile card (contract 1.52) no longer names it.
            var policy = await db.ProfileFieldPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            if (policy?.CardFields?.Contains(ProfileCards.ExtensionPrefix + name) == true)
            {
                policy.CardFields = [.. policy.CardFields.Where(f => f != ProfileCards.ExtensionPrefix + name)];
                await db.SaveChangesAsync(ct);
            }

            // A value nobody can see or change any more is not kept (as D69): erased for everyone, products told per person.
            var holders = await db.Database.SqlQuery<Guid>(
                $"SELECT id AS \"Value\" FROM directory.users WHERE tenant_id = {tenantId} AND extensions ? {name}").ToListAsync(ct);
            if (holders.Count > 0)
            {
                await db.Database.ExecuteSqlInterpolatedAsync(
                    $"UPDATE directory.users SET extensions = extensions - {name}, updated_at = {clock.GetUtcNow()} WHERE tenant_id = {tenantId} AND extensions ? {name}", ct);
                foreach (var id in holders)
                {
                    await ChangeAsync(tenantId, "user", id, "updated", new { changed = ExtensionsChanged }, ct, "user.updated");
                }
            }

            await audit.WriteAsync(Audit(actor, tenantId, "extension_attribute.deleted", "extension_attribute", row.Id,
                new { row.Name, row.Type, row.DisplayName }, new { erased = holders.Count }), ct);
            return true;
        }, ct);

    /// <summary>Applies a PATCH's <c>extensions</c> (name → value, null removes) to the person; true when something changed.</summary>
    private async Task<bool> ApplyExtensionsAsync(User user, IReadOnlyDictionary<string, JsonElement> patch, CancellationToken ct)
    {
        var merged = await MergeAttributeValuesAsync(user.TenantId, user.Extensions, patch, false, "extensions.", ct);
        if (merged is null)
        {
            return false;
        }

        user.Extensions = merged;
        return true;
    }

    public async Task<User> SetSecurityAttributesAsync(Guid tenantId, Guid userId, IReadOnlyDictionary<string, JsonElement> values, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var user = await FindUserAsync(tenantId, userId, ct);
            var beforeNames = ExtensionAttributes.Read(user.SecurityAttributes)?.Keys.ToList() ?? [];
            var merged = await MergeAttributeValuesAsync(tenantId, user.SecurityAttributes, values, true, "securityAttributes.", ct);
            if (merged is not null)
            {
                user.SecurityAttributes = merged;
                await db.SaveChangesAsync(ct);
                // Names only: the audit log is readable by roles that may not see the values.
                await audit.WriteAsync(Audit(actor, tenantId, "user.security_attributes_changed", "user", user.Id, new { names = beforeNames },
                    new { names = ExtensionAttributes.Read(merged)?.Keys.ToList() ?? [], changed = values.Keys.Order(StringComparer.Ordinal).ToList() }), ct);
            }

            return user;
        }, ct);

    /// <summary>The stored object with the patch applied (sorted keys), or null when nothing changed; field errors for unknown names and bad values.</summary>
    private async Task<string?> MergeAttributeValuesAsync(Guid tenantId, string stored, IReadOnlyDictionary<string, JsonElement> patch, bool security, string field,
        CancellationToken ct)
    {
        var defined = await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == tenantId && x.Security == security)
            .ToDictionaryAsync(x => x.Name, x => x.Type, StringComparer.Ordinal, ct);
        var current = JsonNode.Parse(string.IsNullOrEmpty(stored) ? "{}" : stored)!.AsObject();
        var errors = new List<FieldError>();
        foreach (var (name, value) in patch)
        {
            if (!defined.TryGetValue(name, out var type))
            {
                errors.Add(new FieldError(field + name, "extension_not_found"));
                continue;
            }

            if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            {
                current.Remove(name);
                continue;
            }

            var normalized = ExtensionAttributes.Normalize(type, value);
            if (normalized is null)
            {
                errors.Add(new FieldError(field + name, "extension_value_invalid"));
                continue;
            }

            current[name] = normalized;
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var sorted = new JsonObject(current.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, p.Value?.DeepClone())));
        var text = sorted.ToJsonString();
        return text == (string.IsNullOrEmpty(stored) ? "{}" : NormalizedText(stored)) ? null : text;
    }

    private static string NormalizedText(string stored)
    {
        var o = JsonNode.Parse(stored)!.AsObject();
        return new JsonObject(o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, p.Value?.DeepClone()))).ToJsonString();
    }
}
