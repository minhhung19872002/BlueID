using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Scim;

/// <summary>Who is calling the SCIM endpoint: a provisioning client of one tenant (docs/00 D25).</summary>
public sealed record ScimCaller(Guid TenantId, Guid ClientId, string ClientName, ProvisioningKind Kind)
{
    /// <summary>Token clients (customer IdPs) own SCIM-sourced objects; Connect agents own LDAP_SYNC ones.</summary>
    public UserSource Source => Kind == ProvisioningKind.Agent ? UserSource.LdapSync : UserSource.Scim;

    public Actor Actor => new(null, "provisioning:" + ClientName, null, null, "system");
}

/// <summary>
/// SCIM 2.0 Users and Groups (RFC 7643/7644) on top of the directory. A provisioning client sees and changes only the
/// members and groups of its own source in its tenant; everything else does not exist for it (a userName taken by
/// another person is a 409 uniqueness). Passwords sent over SCIM are not accepted: provisioned people sign in through
/// their organisation's IdP, pass-through authentication or a password reset (docs/00 D25).
/// </summary>
public sealed class ScimService(BlueIdDbContext db, IDirectoryWriter writer)
{
    private IQueryable<User> Users(ScimCaller c) =>
        db.Users.IgnoreQueryFilters().Where(u => u.TenantId == c.TenantId && u.DeletedAt == null && u.Source == c.Source && u.AccountType == AccountType.Member);

    private IQueryable<Group> Groups(ScimCaller c) =>
        db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == c.TenantId && g.DeletedAt == null && g.Source == c.Source);

    private static Dictionary<string, ScimComparison> UserAttributes() => new(StringComparer.Ordinal)
    {
        ["id"] = ScimCompare.Id<User>(u => u.Id),
        ["externalid"] = ScimCompare.Text<User>(u => u.ExternalId, caseExact: true),
        ["username"] = ScimCompare.Text<User>(u => u.UserPrincipalName),
        ["displayname"] = ScimCompare.Text<User>(u => u.DisplayName),
        ["name.formatted"] = ScimCompare.Text<User>(u => u.DisplayName),
        ["name.givenname"] = ScimCompare.Text<User>(u => u.GivenName),
        ["name.familyname"] = ScimCompare.Text<User>(u => u.FamilyName),
        ["title"] = ScimCompare.Text<User>(u => u.JobTitle),
        ["locale"] = ScimCompare.Text<User>(u => u.Locale),
        ["preferredlanguage"] = ScimCompare.Text<User>(u => u.Locale),
        ["timezone"] = ScimCompare.Text<User>(u => u.TimeZone),
        ["active"] = ScimCompare.Flag<User>(u => u.Status == UserStatus.Active),
        ["emails"] = ScimCompare.Text<User>(u => u.UserPrincipalName),
        ["emails.value"] = ScimCompare.Text<User>(u => u.UserPrincipalName),
        ["emails.type"] = ScimCompare.Constant("work"),
        ["emails.primary"] = ScimCompare.Constant("true"),
        ["meta.created"] = ScimCompare.Date<User>(u => u.CreatedAt),
        ["meta.lastmodified"] = ScimCompare.Date<User>(u => u.UpdatedAt),
        ["enterprise.employeenumber"] = ScimCompare.Text<User>(u => u.EmployeeId),
        ["enterprise.department"] = ScimCompare.Text<User>(u => u.Department),
    };

    /// <summary>
    /// The organisation's extension attributes (contract 1.66, docs/00 D145), never its security attributes (D110). SCIM names ignore case: two that
    /// differ only in case cannot be told apart in a filter and are left out there.
    /// </summary>
    public Task<List<ExtensionAttribute>> OrganisationAttributesAsync(Guid tenantId, CancellationToken ct) =>
        db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == tenantId && !x.Security).OrderBy(x => x.Name).ToListAsync(ct);

    private async Task<Dictionary<string, ScimComparison>> UserAttributesAsync(ScimCaller c, string filter, CancellationToken ct)
    {
        var all = UserAttributes();
        if (filter.Contains(ScimFilter.Organisation, StringComparison.OrdinalIgnoreCase))
        {
            foreach (var same in (await OrganisationAttributesAsync(c.TenantId, ct)).GroupBy(x => x.Name.ToLowerInvariant()).Where(x => x.Count() == 1))
            {
                var (name, type) = (same.First().Name, same.First().Type);
                var text = ScimCompare.Text<User>(u => JsonText.Of(u.Extensions, name));
                all["organisation." + same.Key] = type is "INTEGER" or "BOOLEAN"
                    ? (p, op, value) => op is "eq" or "ne" or "pr" ? text(p, op, value) : throw ScimException.InvalidFilter($"Only eq / ne / pr for {name}.")
                    : text;
            }
        }

        return all;
    }

    private Dictionary<string, ScimComparison> GroupAttributes()
    {
        var members = db.GroupMembers.IgnoreQueryFilters();
        return new(StringComparer.Ordinal)
        {
            ["id"] = ScimCompare.Id<Group>(g => g.Id),
            ["externalid"] = ScimCompare.Text<Group>(g => g.ExternalId, caseExact: true),
            ["displayname"] = ScimCompare.Text<Group>(g => g.DisplayName),
            ["meta.created"] = ScimCompare.Date<Group>(g => g.CreatedAt),
            ["meta.lastmodified"] = ScimCompare.Date<Group>(g => g.UpdatedAt),
            ["members.value"] = ScimCompare.Custom<Group>((op, value) =>
            {
                if (op != "eq")
                {
                    throw ScimException.InvalidFilter("Only members.value eq is supported.");
                }

                var id = Guid.TryParse(value, out var g) ? g : Guid.Empty;
                return x => members.Any(m => m.GroupId == x.Id && m.DeletedAt == null && (m.MemberUserId == id || m.MemberGroupId == id));
            }),
            ["members"] = ScimCompare.Custom<Group>((op, value) =>
            {
                var id = Guid.TryParse(value, out var g) ? g : Guid.Empty;
                return op == "pr"
                    ? x => members.Any(m => m.GroupId == x.Id && m.DeletedAt == null)
                    : op == "eq"
                        ? x => members.Any(m => m.GroupId == x.Id && m.DeletedAt == null && (m.MemberUserId == id || m.MemberGroupId == id))
                        : throw ScimException.InvalidFilter("Only members eq / pr are supported.");
            }),
        };
    }

    private static (int Start, int Count) Page(int? startIndex, int? count) =>
        (Math.Max(1, startIndex ?? 1), Math.Clamp(count ?? 100, 0, ScimResources.MaxPage));

    // ---------------- Users ----------------

    public async Task<JsonObject> ListUsersAsync(ScimCaller c, string baseUrl, string? filter, int? startIndex, int? count, string? attributes, string? excluded,
        string? sortBy, string? sortOrder, CancellationToken ct)
    {
        var q = Users(c);
        if (!string.IsNullOrWhiteSpace(filter))
        {
            q = q.Where(ScimFilter.Parse<User>(filter, await UserAttributesAsync(c, filter, ct)));
        }

        var (start, take) = Page(startIndex, count);
        var total = await q.LongCountAsync(ct);
        var sorted = ScimVersions.Sort(q, sortBy, sortOrder);
        var rows = take == 0 ? [] : await sorted.Skip(start - 1).Take(take).AsNoTracking().ToListAsync(ct);
        var versions = await ScimVersions.UsersAsync(db, rows, ct);
        return ScimResources.List(rows.Select(u => ScimResources.Project(ScimVersions.Stamp(ScimResources.User(u, baseUrl, u.ManagerId, null), versions[u.Id]),
            attributes, excluded)), total, start);
    }

    /// <summary>The user and its version (ETag), whatever attributes the caller asked for.</summary>
    public async Task<(JsonObject Body, string Version)> GetUserAsync(ScimCaller c, string baseUrl, Guid id, string? attributes, string? excluded,
        CancellationToken ct)
    {
        var (body, version) = await UserResultAsync(c, baseUrl, id, ct);
        return (ScimResources.Project(body, attributes, excluded), version);
    }

    private async Task<(JsonObject Body, string Version)> UserResultAsync(ScimCaller c, string baseUrl, Guid id, CancellationToken ct)
    {
        var user = await UserAsync(c, id, ct);
        var version = (await ScimVersions.UsersAsync(db, [user], ct))[user.Id];
        return (ScimVersions.Stamp(await UserJsonAsync(c, baseUrl, user, ct), version), version);
    }

    private async Task<string> UserVersionAsync(ScimCaller c, Guid id, CancellationToken ct)
    {
        var user = await UserAsync(c, id, ct);
        return (await ScimVersions.UsersAsync(db, [user], ct))[user.Id];
    }

    private async Task<string> GroupVersionAsync(ScimCaller c, Guid id, CancellationToken ct)
    {
        var group = await GroupAsync(c, id, ct);
        return (await ScimVersions.GroupsAsync(db, [group], ct))[group.Id];
    }

    public async Task<(JsonObject Body, string Version)> CreateUserAsync(ScimCaller c, string baseUrl, JsonElement body, CancellationToken ct)
    {
        var doc = body.ValueKind == JsonValueKind.Object ? JsonNode.Parse(body.GetRawText())!.AsObject() : throw ScimException.InvalidValue("A JSON object is expected.");
        // Resolved before the account exists: a manager that cannot be found, or an organisation attribute that does not fit, refuses the whole create.
        var input = await ReadAsync(c, doc, false, ct);
        var manager = input.Hr?.ManagerEmployeeNumber is { Length: > 0 } number ? await ManagerByNumberAsync(c, number, Guid.Empty, ct)
            : input.Manager is { } m && await Users(c).AnyAsync(u => u.Id == m, ct) ? m : (Guid?)null;
        var user = await Translate(() => writer.CreateUserAsync(c.TenantId, new NewUser(input.UserName, input.DisplayName, input.GivenName, input.FamilyName,
            input.Title, input.Department, input.Locale, input.TimeZone, Source: c.Source, ExternalId: input.ExternalId), c.Actor, ct));
        await Translate(async () =>
        {
            await writer.UpdateUserAsync(c.TenantId, user.Id, new UserPatch(MobilePhone: input.Mobile ?? "", BusinessPhone: input.WorkPhone ?? "",
                EmployeeId: input.EmployeeNumber ?? "", EmployeeHireDate: input.Hr?.HireDate, EmployeeLeaveDate: input.Hr?.LeaveDate,
                Extensions: input.Organisation), c.Actor, ct);
            if (manager is { } mid)
            {
                await writer.SetManagerAsync(c.TenantId, user.Id, mid, c.Actor, ct);
            }

            if (input.Active == false)
            {
                await writer.SetUserEnabledAsync(c.TenantId, user.Id, false, "sync", c.Actor, ct);
            }

            return true;
        });
        return await UserResultAsync(c, baseUrl, user.Id, ct);
    }

    /// <param name="ifMatch">The If-Match header (null: none); a stale version is a 412 and nothing changes (docs/00 D52).</param>
    public async Task<(JsonObject Body, string Version)> ReplaceUserAsync(ScimCaller c, string baseUrl, Guid id, JsonElement body, string? ifMatch,
        CancellationToken ct)
    {
        await UserAsync(c, id, ct);
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw ScimException.InvalidValue("A JSON object is expected.");
        }

        await ScimVersions.GuardedAsync(db, c.TenantId, group: false, id, ifMatch, () => UserVersionAsync(c, id, ct), async () =>
        {
            await SaveUserAsync(c, await UserAsync(c, id, ct), await ReadAsync(c, JsonNode.Parse(body.GetRawText())!.AsObject(), false, ct), ct);
            return true;
        }, ct);
        return await UserResultAsync(c, baseUrl, id, ct);
    }

    public async Task<(JsonObject Body, string Version)> PatchUserAsync(ScimCaller c, string baseUrl, Guid id, JsonElement body, string? ifMatch,
        CancellationToken ct)
    {
        await UserAsync(c, id, ct);
        await ScimVersions.GuardedAsync(db, c.TenantId, group: false, id, ifMatch, () => UserVersionAsync(c, id, ct), async () =>
        {
            var user = await UserAsync(c, id, ct);
            var doc = await UserJsonAsync(c, baseUrl, user, ct);
            ScimPatch.Apply(doc, body);
            await SaveUserAsync(c, user, await ReadAsync(c, doc, true, ct), ct);
            return true;
        }, ct);
        return await UserResultAsync(c, baseUrl, id, ct);
    }

    public async Task DeleteUserAsync(ScimCaller c, Guid id, string? ifMatch, CancellationToken ct)
    {
        await UserAsync(c, id, ct);
        await ScimVersions.GuardedAsync(db, c.TenantId, group: false, id, ifMatch, () => UserVersionAsync(c, id, ct), () => Translate(async () =>
        {
            await writer.DeleteUserAsync(c.TenantId, id, c.Actor, ct);
            return true;
        }), ct);
    }

    /// <summary>
    /// Bulk POST /Users (contract 1.42, docs/00 D116): when one of the caller's own users already has this <c>externalId</c>, the POST replaces it
    /// (200) instead of failing with 409 — an HR source sends its whole worker record without knowing BlueID ids. Outside Bulk a POST stays a create.
    /// </summary>
    public async Task<(JsonObject Body, string Version, bool Created)> UpsertUserAsync(ScimCaller c, string baseUrl, JsonElement body, string? ifMatch,
        CancellationToken ct)
    {
        var externalId = body.ValueKind == JsonValueKind.Object && Prop(body, "externalId") is { ValueKind: JsonValueKind.String } e ? e.GetString() : null;
        if (!string.IsNullOrEmpty(externalId))
        {
            var ids = await Users(c).Where(u => u.ExternalId == externalId).Select(u => u.Id).Take(2).ToListAsync(ct);
            if (ids.Count == 1)
            {
                var (b, v) = await ReplaceUserAsync(c, baseUrl, ids[0], body, ifMatch, ct);
                return (b, v, false);
            }
        }

        var (cb, cv) = await CreateUserAsync(c, baseUrl, body, ct);
        return (cb, cv, true);
    }

    private static JsonElement? Prop(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
        {
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return p.Value;
            }
        }

        return null;
    }

    /// <summary>The caller's own person with this employee number (HR extension); exactly one, never the person themselves.</summary>
    private async Task<Guid?> ManagerByNumberAsync(ScimCaller c, string number, Guid self, CancellationToken ct)
    {
        if (number.Length == 0)
        {
            return null;
        }

        var ids = await Users(c).Where(u => u.EmployeeId == number && u.Id != self).Select(u => u.Id).Take(2).ToListAsync(ct);
        return ids.Count == 1 ? ids[0] : throw ScimException.InvalidValue($"managerEmployeeNumber {number} does not name exactly one person of this source.");
    }

    private async Task<User> UserAsync(ScimCaller c, Guid id, CancellationToken ct) =>
        await Users(c).AsNoTracking().FirstOrDefaultAsync(u => u.Id == id, ct) ?? throw ScimException.NotFound($"User {id} not found.");

    private async Task<JsonObject> UserJsonAsync(ScimCaller c, string baseUrl, User u, CancellationToken ct)
    {
        var groups = await (from m in db.GroupMembers.IgnoreQueryFilters()
                            join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                            where m.MemberUserId == u.Id && m.DeletedAt == null && g.DeletedAt == null && g.TenantId == c.TenantId
                            orderby g.DisplayName
                            select new { g.Id, g.DisplayName }).Take(1000).ToListAsync(ct);
        return ScimResources.User(u, baseUrl, u.ManagerId, groups.Select(g => (g.Id, g.DisplayName)).ToList());
    }

    private sealed record UserInput(string UserName, string DisplayName, string? GivenName, string? FamilyName, string? Title, string? Department, string? Locale,
        string? TimeZone, string? ExternalId, bool? Active, string? Mobile, string? WorkPhone, string? EmployeeNumber, Guid? Manager, HrInput? Hr = null,
        IReadOnlyDictionary<string, JsonElement>? Organisation = null);

    private async Task<UserInput> ReadAsync(ScimCaller c, JsonObject doc, bool patching, CancellationToken ct) =>
        ReadUser(doc, patching) with { Organisation = await ReadOrganisationAsync(c, doc, patching, ct) };

    /// <summary>
    /// The organisation's own attributes (contract 1.66, docs/00 D145) as a complete set: what the extension leaves out is cleared. A PUT or POST without
    /// the extension leaves them alone, so clients that do not know it keep working; after a PATCH its absence means it was removed.
    /// </summary>
    private async Task<IReadOnlyDictionary<string, JsonElement>?> ReadOrganisationAsync(ScimCaller c, JsonObject o, bool patching, CancellationToken ct)
    {
        var sent = Get(o, ScimResources.OrganisationSchema);
        if (sent is null && !patching)
        {
            return null;
        }

        if (sent is not (null or JsonObject))
        {
            throw ScimException.InvalidValue($"{ScimResources.OrganisationSchema} must be an object.");
        }

        var defined = await OrganisationAttributesAsync(c.TenantId, ct);
        var values = defined.ToDictionary(x => x.Name, _ => default(JsonElement), StringComparer.Ordinal);
        foreach (var (key, node) in sent as JsonObject ?? [])
        {
            var match = defined.FirstOrDefault(x => x.Name == key)
                        ?? (defined.Where(x => string.Equals(x.Name, key, StringComparison.OrdinalIgnoreCase)).ToList() is [var only] ? only : null)
                        ?? throw ScimException.InvalidValue($"{key} is not an attribute the organisation defined.");
            if (node is null || (node.GetValueKind() == JsonValueKind.String && node.GetValue<string>().Length == 0))
            {
                continue;
            }

            var value = ExtensionAttributes.Normalize(match.Type, JsonSerializer.SerializeToElement(Lenient(match.Type, node)))
                        ?? throw ScimException.InvalidValue($"{match.Name} does not fit its type ({match.Type}).");
            values[match.Name] = JsonSerializer.SerializeToElement(value);
        }

        return values;
    }

    /// <summary>Numbers and booleans arrive as strings from some identity providers, days as full dateTimes, numbers for text.</summary>
    private static JsonNode Lenient(string type, JsonNode node)
    {
        if (node.GetValueKind() == JsonValueKind.Number && type == "STRING")
        {
            return JsonValue.Create(node.ToJsonString());
        }

        if (node.GetValueKind() != JsonValueKind.String)
        {
            return node;
        }

        var s = node.GetValue<string>().Trim();
        return type switch
        {
            "INTEGER" when long.TryParse(s, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out var n) => JsonValue.Create(n),
            "BOOLEAN" when bool.TryParse(s, out var b) => JsonValue.Create(b),
            "DATE" when s.Length > 10 && s[10] == 'T' => JsonValue.Create(s[..10]),
            _ => JsonValue.Create(s),
        };
    }

    /// <summary>
    /// The HR extension when the resource carries it (docs/00 D116): dates as "yyyy-MM-dd" or "" (cleared); absent extension = dates untouched,
    /// so identity providers that never send it keep working as before.
    /// </summary>
    private sealed record HrInput(string HireDate, string LeaveDate, string? ManagerEmployeeNumber);

    private static HrInput? ReadHr(JsonObject o)
    {
        if (o.FirstOrDefault(kv => string.Equals(kv.Key, ScimResources.HrSchema, StringComparison.OrdinalIgnoreCase)).Value is not JsonObject hr)
        {
            return null;
        }

        string Date(string name)
        {
            var v = Str(hr, name);
            if (string.IsNullOrEmpty(v))
            {
                return "";
            }

            // A full dateTime is accepted too; only its calendar day is kept.
            var day = v.Length > 10 && v[10] == 'T' ? v[..10] : v;
            return DateOnly.TryParseExact(day, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _)
                ? day
                : throw ScimException.InvalidValue($"{name} must be a date such as 2027-01-31.");
        }

        return new HrInput(Date("hireDate"), Date("leaveDate"), Str(hr, "managerEmployeeNumber")?.Trim());
    }

    private static UserInput ReadUser(JsonObject o, bool patching = false)
    {
        var userName = Str(o, "userName");
        if (string.IsNullOrWhiteSpace(userName))
        {
            throw patching ? ScimException.Mutability("userName is required and cannot be removed.") : ScimException.InvalidValue("userName is required.");
        }

        var name = Get(o, "name") as JsonObject;
        var given = name is null ? null : Str(name, "givenName");
        var family = name is null ? null : Str(name, "familyName");
        var display = Str(o, "displayName") ?? (name is null ? null : Str(name, "formatted"));
        if (string.IsNullOrWhiteSpace(display))
        {
            display = string.Join(' ', new[] { given, family }.Where(n => !string.IsNullOrWhiteSpace(n)));
        }

        if (string.IsNullOrWhiteSpace(display))
        {
            display = userName;
        }

        string? mobile = null, work = null;
        if (Get(o, "phoneNumbers") is JsonArray phones)
        {
            foreach (var ph in phones.OfType<JsonObject>())
            {
                var type = Str(ph, "type")?.ToLowerInvariant();
                var value = Str(ph, "value");
                if (type == "mobile")
                {
                    mobile ??= value;
                }
                else
                {
                    work ??= value;
                }
            }
        }

        var ext = o.FirstOrDefault(kv => string.Equals(kv.Key, ScimResources.EnterpriseSchema, StringComparison.OrdinalIgnoreCase)).Value as JsonObject;
        Guid? manager = null;
        if (ext is not null && Get(ext, "manager") is { } m)
        {
            var raw = m is JsonObject mo ? Str(mo, "value") : m.GetValueKind() == JsonValueKind.String ? m.GetValue<string>() : null;
            if (raw is not null)
            {
                manager = Guid.TryParse(raw, out var g) ? g : throw ScimException.InvalidValue("manager.value is not a user id.");
            }
        }

        // A value BlueID cannot keep is refused, never silently dropped (BUG-035).
        var locale = Str(o, "preferredLanguage") ?? Str(o, "locale");
        if (locale is not null && !Locales.IsValid(locale))
        {
            throw ScimException.InvalidValue("locale / preferredLanguage must be a language tag such as en-US.");
        }

        var tz = Str(o, "timezone");
        if (tz is not null && !TimeZones.IsValid(tz))
        {
            throw ScimException.InvalidValue("timezone must be an IANA time zone such as Asia/Ho_Chi_Minh.");
        }
        return new UserInput(userName.Trim(), display.Trim(), given, family, Str(o, "title"), ext is null ? null : Str(ext, "department"),
            locale, tz, Str(o, "externalId"),
            // Absent "active" leaves the account as it is (BUG-079): a PUT of other attributes never re-enables a disabled person.
            Bool(Get(o, "active")), mobile, work, ext is null ? null : Str(ext, "employeeNumber"), manager, ReadHr(o));
    }

    private async Task SaveUserAsync(ScimCaller c, User user, UserInput input, CancellationToken ct)
    {
        await Translate(async () =>
        {
            if (!Identifiers.TryNormalizeAddress(input.UserName, out var upn))
            {
                throw ScimException.InvalidValue("userName is not a valid sign-in name.");
            }

            if (!string.Equals(upn, user.UserPrincipalName, StringComparison.Ordinal))
            {
                await writer.RenameUserAsync(c.TenantId, user.Id, upn, c.Actor, ct);
            }

            await writer.UpdateUserAsync(c.TenantId, user.Id, new UserPatch(input.DisplayName, input.GivenName ?? "", input.FamilyName ?? "", input.Title ?? "",
                input.Department ?? "", MobilePhone: input.Mobile ?? "", BusinessPhone: input.WorkPhone ?? "", Locale: input.Locale ?? "",
                TimeZone: input.TimeZone ?? "", EmployeeId: input.EmployeeNumber ?? "", EmployeeHireDate: input.Hr?.HireDate,
                EmployeeLeaveDate: input.Hr?.LeaveDate, Extensions: input.Organisation), c.Actor, ct);
            await writer.SetExternalIdAsync(c.TenantId, "user", user.Id, input.ExternalId, c.Actor, ct);
            Guid? manager = input.Hr?.ManagerEmployeeNumber is { Length: > 0 } number ? await ManagerByNumberAsync(c, number, user.Id, ct)
                : input.Manager is { } m && m != user.Id && await Users(c).AnyAsync(u => u.Id == m, ct) ? m : null;
            if (manager != user.ManagerId)
            {
                await writer.SetManagerAsync(c.TenantId, user.Id, manager, c.Actor, ct);
            }

            if (input.Active is { } active)
            {
                await writer.SetUserEnabledAsync(c.TenantId, user.Id, active, "sync", c.Actor, ct);
            }
            return true;
        });
    }

    // ---------------- Groups ----------------

    public async Task<JsonObject> ListGroupsAsync(ScimCaller c, string baseUrl, string? filter, int? startIndex, int? count, string? attributes, string? excluded,
        string? sortBy, string? sortOrder, CancellationToken ct)
    {
        var q = Groups(c);
        if (!string.IsNullOrWhiteSpace(filter))
        {
            q = q.Where(ScimFilter.Parse<Group>(filter, GroupAttributes()));
        }

        var (start, take) = Page(startIndex, count);
        var total = await q.LongCountAsync(ct);
        var rows = take == 0 ? [] : await ScimVersions.Sort(q, sortBy, sortOrder).Skip(start - 1).Take(take).AsNoTracking().ToListAsync(ct);
        var versions = await ScimVersions.GroupsAsync(db, rows, ct);
        var withMembers = WantsMembers(attributes, excluded);
        var list = new List<JsonObject>();
        foreach (var g in rows)
        {
            list.Add(ScimResources.Project(ScimVersions.Stamp(ScimResources.Group(g, baseUrl, withMembers ? await MembersAsync(c, g.Id, ct) : null), versions[g.Id]),
                attributes, excluded));
        }

        return ScimResources.List(list, total, start);
    }

    public async Task<(JsonObject Body, string Version)> GetGroupAsync(ScimCaller c, string baseUrl, Guid id, string? attributes, string? excluded,
        CancellationToken ct)
    {
        var g = await GroupAsync(c, id, ct);
        var version = (await ScimVersions.GroupsAsync(db, [g], ct))[g.Id];
        return (ScimResources.Project(ScimVersions.Stamp(ScimResources.Group(g, baseUrl, WantsMembers(attributes, excluded) ? await MembersAsync(c, id, ct) : null),
            version), attributes, excluded), version);
    }

    private async Task<(JsonObject Body, string Version)> GroupResultAsync(ScimCaller c, string baseUrl, Guid id, CancellationToken ct)
    {
        var g = await GroupAsync(c, id, ct);
        var version = (await ScimVersions.GroupsAsync(db, [g], ct))[g.Id];
        return (ScimVersions.Stamp(ScimResources.Group(g, baseUrl, await MembersAsync(c, id, ct)), version), version);
    }

    public async Task<(JsonObject Body, string Version)> CreateGroupAsync(ScimCaller c, string baseUrl, JsonElement body, CancellationToken ct)
    {
        var input = ReadGroup(body.ValueKind == JsonValueKind.Object ? JsonNode.Parse(body.GetRawText())!.AsObject() : throw ScimException.InvalidValue("A JSON object is expected."));
        var (users, groups) = await ResolveMembersAsync(c, input, ct);
        var g = await Translate(() => writer.CreateGroupAsync(c.TenantId, new NewGroup(input.DisplayName, ExternalId: input.ExternalId, Source: c.Source), c.Actor, ct));
        await Translate(async () =>
        {
            await writer.ChangeMembersAsync(c.TenantId, g.Id, users, groups, [], c.Actor, ct);
            return true;
        });
        return await GroupResultAsync(c, baseUrl, g.Id, ct);
    }

    public async Task<(JsonObject Body, string Version)> ReplaceGroupAsync(ScimCaller c, string baseUrl, Guid id, JsonElement body, string? ifMatch,
        CancellationToken ct)
    {
        await GroupAsync(c, id, ct);
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw ScimException.InvalidValue("A JSON object is expected.");
        }

        await ScimVersions.GuardedAsync(db, c.TenantId, group: true, id, ifMatch, () => GroupVersionAsync(c, id, ct), async () =>
        {
            await SaveGroupAsync(c, await GroupAsync(c, id, ct), ReadGroup(JsonNode.Parse(body.GetRawText())!.AsObject()), ct);
            return true;
        }, ct);
        return await GroupResultAsync(c, baseUrl, id, ct);
    }

    /// <summary>RFC 7644 3.5.2: 204 is allowed; big groups are not sent back after every membership change — only the new version (ETag).</summary>
    public async Task<string> PatchGroupAsync(ScimCaller c, string baseUrl, Guid id, JsonElement body, string? ifMatch, CancellationToken ct)
    {
        await GroupAsync(c, id, ct);
        await ScimVersions.GuardedAsync(db, c.TenantId, group: true, id, ifMatch, () => GroupVersionAsync(c, id, ct), async () =>
        {
            var g = await GroupAsync(c, id, ct);
            var doc = ScimResources.Group(g, baseUrl, await MembersAsync(c, id, ct));
            ScimPatch.Apply(doc, body);
            await SaveGroupAsync(c, g, ReadGroup(doc, patching: true), ct);
            return true;
        }, ct);
        return await GroupVersionAsync(c, id, ct);
    }

    public async Task DeleteGroupAsync(ScimCaller c, Guid id, string? ifMatch, CancellationToken ct)
    {
        await GroupAsync(c, id, ct);
        await ScimVersions.GuardedAsync(db, c.TenantId, group: true, id, ifMatch, () => GroupVersionAsync(c, id, ct), () => Translate(async () =>
        {
            await writer.DeleteGroupAsync(c.TenantId, id, c.Actor, ct);
            return true;
        }), ct);
    }

    private static bool WantsMembers(string? attributes, string? excluded) =>
        !(excluded ?? "").Split(',', StringSplitOptions.TrimEntries).Any(a => a.Equals("members", StringComparison.OrdinalIgnoreCase)) &&
        (string.IsNullOrWhiteSpace(attributes) || attributes.Split(',', StringSplitOptions.TrimEntries).Any(a => a.StartsWith("members", StringComparison.OrdinalIgnoreCase)));

    private async Task<Group> GroupAsync(ScimCaller c, Guid id, CancellationToken ct) =>
        await Groups(c).AsNoTracking().FirstOrDefaultAsync(g => g.Id == id, ct) ?? throw ScimException.NotFound($"Group {id} not found.");

    /// <summary>
    /// The members this client may see: its own users and groups only (BUG-082). People an administrator added by hand, guests and
    /// other sources' objects are neither shown (names) nor touched by a PUT/PATCH of the group.
    /// </summary>
    private async Task<IReadOnlyList<(Guid, string, bool)>> MembersAsync(ScimCaller c, Guid groupId, CancellationToken ct)
    {
        var users = await (from m in db.GroupMembers.IgnoreQueryFilters()
                           join u in Users(c) on m.MemberUserId equals u.Id
                           where m.GroupId == groupId && m.DeletedAt == null
                           orderby u.Id
                           select new { u.Id, u.DisplayName }).ToListAsync(ct);
        var groups = await (from m in db.GroupMembers.IgnoreQueryFilters()
                            join g in Groups(c) on m.MemberGroupId equals g.Id
                            where m.GroupId == groupId && m.DeletedAt == null
                            orderby g.Id
                            select new { g.Id, g.DisplayName }).ToListAsync(ct);
        return [.. users.Select(u => (u.Id, u.DisplayName, false)), .. groups.Select(g => (g.Id, g.DisplayName, true))];
    }

    /// <summary>Alternates: a member whose value is unknown may be named by its $ref (the id there is tried instead).</summary>
    private sealed record GroupInput(string DisplayName, string? ExternalId, IReadOnlyList<Guid> Members, IReadOnlyDictionary<Guid, Guid> Alternates);

    private static GroupInput ReadGroup(JsonObject o, bool patching = false)
    {
        var name = Str(o, "displayName");
        if (string.IsNullOrWhiteSpace(name))
        {
            throw patching ? ScimException.Mutability("displayName is required and cannot be removed.") : ScimException.InvalidValue("displayName is required.");
        }

        var members = new List<Guid>();
        var alternates = new Dictionary<Guid, Guid>();
        if (Get(o, "members") is JsonArray list)
        {
            foreach (var m in list.OfType<JsonObject>())
            {
                if (Guid.TryParse(Str(m, "value"), out var id))
                {
                    members.Add(id);
                    if (RefId(Str(m, "$ref")) is { } byRef && byRef != id)
                    {
                        alternates[id] = byRef;
                    }
                }
                else if (RefId(Str(m, "$ref")) is { } only)
                {
                    members.Add(only);
                }
                else
                {
                    throw ScimException.InvalidValue($"'{Str(m, "value")}' is not a member id.");
                }
            }
        }

        return new GroupInput(name.Trim(), Str(o, "externalId"), members.Distinct().ToList(), alternates);
    }

    /// <summary>The id at the end of a member's $ref (".../Users/{id}" or ".../Groups/{id}").</summary>
    private static Guid? RefId(string? reference) =>
        reference is not null && Uri.TryCreate(reference, UriKind.Absolute, out var u) && u.Segments.Length >= 2 &&
        u.Segments[^2].TrimEnd('/') is "Users" or "Groups" && Guid.TryParse(u.Segments[^1], out var id) ? id : null;

    /// <summary>Members must be users or groups this client provisioned (an unknown id is an error, not silently dropped).</summary>
    private async Task<(List<Guid> Users, List<Guid> Groups)> ResolveMembersAsync(ScimCaller c, GroupInput input, CancellationToken ct)
    {
        if (input.Members.Count == 0)
        {
            return ([], []);
        }

        var candidates = input.Members.Concat(input.Alternates.Values).Distinct().ToList();
        var users = await Users(c).Where(u => candidates.Contains(u.Id)).Select(u => u.Id).ToListAsync(ct);
        var groups = await Groups(c).Where(g => candidates.Contains(g.Id)).Select(g => g.Id).ToListAsync(ct);
        var known = users.Concat(groups).ToHashSet();
        var resolved = new List<Guid>();
        var unknown = new List<Guid>();
        foreach (var id in input.Members)
        {
            if (known.Contains(id))
            {
                resolved.Add(id);
            }
            else if (input.Alternates.TryGetValue(id, out var alt) && known.Contains(alt))
            {
                resolved.Add(alt);
            }
            else
            {
                unknown.Add(id);
            }
        }

        if (unknown.Count > 0)
        {
            throw ScimException.InvalidValue("Unknown members: " + string.Join(", ", unknown.Take(5)));
        }

        return (users.Where(resolved.Contains).ToList(), groups.Where(resolved.Contains).ToList());
    }

    private async Task SaveGroupAsync(ScimCaller c, Group g, GroupInput input, CancellationToken ct)
    {
        var (users, groups) = await ResolveMembersAsync(c, input, ct);
        // Only this client's own members can be removed by it; the others stay (BUG-082).
        var current = (await MembersAsync(c, g.Id, ct)).Select(m => m.Item1).ToList();
        var wanted = users.Concat(groups).ToHashSet();
        await Translate(async () =>
        {
            if (!string.Equals(input.DisplayName, g.DisplayName, StringComparison.Ordinal))
            {
                await writer.UpdateGroupAsync(c.TenantId, g.Id, new GroupPatch(DisplayName: input.DisplayName), c.Actor, ct);
            }

            await writer.SetExternalIdAsync(c.TenantId, "group", g.Id, input.ExternalId, c.Actor, ct);
            await writer.ChangeMembersAsync(c.TenantId, g.Id, users.Where(u => !current.Contains(u)).ToList(), groups.Where(x => !current.Contains(x)).ToList(),
                current.Where(m => !wanted.Contains(m)).ToList(), c.Actor, ct);
            return true;
        });
    }

    // ---------------- helpers ----------------

    private static JsonNode? Get(JsonObject o, string name) =>
        o.FirstOrDefault(kv => string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)).Value;

    private static string? Str(JsonObject o, string name) => Get(o, name) switch
    {
        null => null,
        JsonValue v when v.GetValueKind() == JsonValueKind.String => v.GetValue<string>() is { Length: > 0 } s ? s : null,
        JsonValue v when v.GetValueKind() is JsonValueKind.Number => v.ToJsonString(),
        JsonValue v when v.GetValueKind() is JsonValueKind.Null => null,
        _ => throw ScimException.InvalidValue($"'{name}' must be a string."),
    };

    /// <summary>true/false, also as the strings Entra sends ("False").</summary>
    private static bool? Bool(JsonNode? n) => n switch
    {
        null => null,
        JsonValue v when v.GetValueKind() is JsonValueKind.True or JsonValueKind.False => v.GetValue<bool>(),
        JsonValue v when v.GetValueKind() == JsonValueKind.String && bool.TryParse(v.GetValue<string>(), out var b) => b,
        _ => throw ScimException.InvalidValue("active must be true or false."),
    };

    /// <summary>Directory errors in SCIM terms (RFC 7644 3.12).</summary>
    private static async Task<T> Translate<T>(Func<Task<T>> work)
    {
        try
        {
            return await work();
        }
        catch (ValidationFailedException e)
        {
            throw ScimException.InvalidValue(string.Join("; ", e.Errors.Select(x => $"{x.Field}: {x.Code}")));
        }
        catch (AppException e) when (e.Status == HttpStatusCode.Conflict || e.Code is "upn_taken" or "address_taken" or "external_id_taken" or "confusable_name")
        {
            throw ScimException.Uniqueness(e.Code);
        }
        catch (AppException e) when (e.Status == HttpStatusCode.NotFound)
        {
            throw ScimException.NotFound(e.Code);
        }
        catch (AppException e)
        {
            throw ScimException.InvalidValue(e.Code);
        }
    }
}
