using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Seeding;

public sealed record SeedOptions(string PlatformDomain, string? AdminUpn, string? AdminPassword, string? SampleUserPassword);

/// <summary>
/// Platform tenant + administrator, and the sample tenants of PROMPT 9 (one English, one Vietnamese, names from many
/// countries, departments and managers, one disabled user). Idempotent: tenants that exist are left alone.
/// </summary>
public sealed class SampleDataSeeder(BlueIdDbContext db, IDirectoryWriter writer, ILogger<SampleDataSeeder> log)
{
    private static readonly string[] Given = ["Lan", "Minh", "Hà", "Tuấn", "Ngọc", "Khánh", "María", "José", "Søren", "Ingrid", "Kenji", "Yuki", "Wei",
        "Priya", "Aarav", "Amara", "Olusegun", "Fatima", "Omar", "Zoë", "Chloé", "Łukasz", "Agnieszka", "Dmitri", "Olga", "Emma", "Liam", "Mateo",
        "Valentina", "Elif", "Ahmet", "Sione", "Aroha", "Nguyệt", "Sơn", "Thảo", "Björn", "Mei", "Haruto", "Ana", "Lucas", "Noor", "Yara", "Ivan", "Sofia"];
    private static readonly string[] Family = ["Nguyễn", "Trần", "Lê", "Phạm", "García", "Martínez", "Jensen", "Lindqvist", "Sato", "Tanaka", "Wang",
        "Sharma", "Okafor", "Haddad", "Müller", "Dubois", "Kowalski", "Ivanova", "Smith", "Rossi", "Yılmaz", "O'Brien", "Silva", "Tupou", "Ngata", "Kim"];
    private static readonly string[] DepartmentsVi = ["Kế toán", "Kinh doanh", "Kỹ thuật", "Nhân sự", "Ban giám đốc"];
    private static readonly string[] DepartmentsEn = ["Finance", "Sales", "Engineering", "People", "Leadership"];

    public async Task SeedPlatformAsync(SeedOptions o, CancellationToken ct)
    {
        await AdminRoles.EnsureAsync(db, ct);
        if (await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Type == TenantType.Platform, ct))
        {
            return;
        }

        if (string.IsNullOrEmpty(o.AdminUpn) || string.IsNullOrEmpty(o.AdminPassword))
        {
            log.LogWarning("BID_PLATFORM_ADMIN_UPN / BID_PLATFORM_ADMIN_PASSWORD not set: platform tenant not created");
            return;
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var platform = await writer.CreateTenantAsync("BlueID Platform", "platform", TenantType.Platform, "en", "UTC", Actor.System, ct);
        await writer.AddDomainAsync(platform.Id, o.PlatformDomain, verified: true, isDefault: true, Actor.System, ct);
        var admin = await writer.CreateUserAsync(platform.Id, new NewUser(o.AdminUpn, "Platform Administrator", Password: o.AdminPassword, MustChangePassword: true), Actor.System, ct);
        await writer.AssignAdminRoleAsync(platform.Id, admin.Id, AdminRoles.PlatformAdmin, Actor.System, ct);
        await tx.CommitAsync(ct);
        log.LogInformation("Platform tenant created with administrator {Upn}", admin.UserPrincipalName);
    }

    /// <summary>
    /// Development only (BlueAdmin B-21, docs/00 D58): a second platform operator for automated checks, with the sample password and no
    /// forced change, so the shared <c>admin@…</c> account is never touched by a test. Created once; an existing account is left alone.
    /// The sign-in name must be in the platform tenant's verified domain.
    /// </summary>
    public async Task SeedDevOperatorAsync(string upn, string password, CancellationToken ct)
    {
        var platform = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Type == TenantType.Platform && t.DeletedAt == null, ct);
        if (platform is null)
        {
            log.LogWarning("No platform tenant: dev operator {Upn} not created", upn);
            return;
        }

        if (!BlueID.Infrastructure.Text.Identifiers.TryNormalizeAddress(upn, out var normalized))
        {
            throw new InvalidOperationException("BID_SEED_DEV_OPERATOR is not a valid sign-in name.");
        }

        if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == normalized, ct))
        {
            return;
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var op = await writer.CreateUserAsync(platform.Id, new NewUser(normalized, "E2E Platform Operator", Password: password), Actor.System, ct);
        await writer.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, ct);
        await tx.CommitAsync(ct);
        log.LogInformation("Development platform operator {Upn} created", normalized);
    }

    /// <summary>
    /// Development only (docs/00 D71, BlueMail): platform Token Exchange rules the shared dev needs, in the form
    /// <c>from&gt;to=scope scope;from&gt;to=scope</c>. A pair that has ever had a rule (live or removed) is left alone, so an operator's edit
    /// or removal on dev is never undone by a restart; scopes are checked like a PUT of the admin API.
    /// </summary>
    public async Task SeedDevExchangeRulesAsync(string spec, OAuth.ExchangeRules rules, CancellationToken ct)
    {
        foreach (var (source, target, scopes) in ParseDevExchangeRules(spec))
        {
            var known = await (from r in db.ExchangeRules.IgnoreQueryFilters()
                               join f in db.ApiResources.IgnoreQueryFilters() on r.FromResourceId equals f.Id
                               join t in db.ApiResources.IgnoreQueryFilters() on r.ToResourceId equals t.Id
                               where f.Identifier == source && t.Identifier == target
                               select r.Id).AnyAsync(ct);
            if (known)
            {
                continue;
            }

            await rules.SetAsync(source, target, scopes, Actor.System, ct);
            log.LogInformation("Development exchange rule {From} -> {To} ({Scopes}) created", source, target, string.Join(' ', scopes));
        }
    }

    public static IReadOnlyList<(string From, string To, IReadOnlyList<string> Scopes)> ParseDevExchangeRules(string spec)
    {
        var result = new List<(string, string, IReadOnlyList<string>)>();
        foreach (var part in spec.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var arrow = part.IndexOf('>');
            var eq = part.IndexOf('=', Math.Max(arrow, 0));
            var scopes = eq < 0 ? [] : part[(eq + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (arrow <= 0 || eq <= arrow + 1 || scopes.Length == 0)
            {
                throw new InvalidOperationException("BID_SEED_DEV_EXCHANGE_RULES: expected \"from>to=scope scope\" separated by \";\".");
            }

            result.Add((part[..arrow].Trim(), part[(arrow + 1)..eq].Trim(), scopes));
        }

        return result;
    }

    public async Task SeedSampleTenantsAsync(SeedOptions o, CancellationToken ct)
    {
        var password = o.SampleUserPassword ?? throw new InvalidOperationException("BID_SEED_USER_PASSWORD is required for sample data.");
        await SeedTenantAsync("Blue Mail Test", "bluemail", "bluemail.test", "en", "Europe/London", DepartmentsEn, 40, 1, password, ct);
        await SeedTenantAsync("Công ty Acme", "acme", "acme.test", "vi", "Asia/Ho_Chi_Minh", DepartmentsVi, 45, 7, password, ct);
    }

    /// <summary>
    /// Sample tenants seeded before organisation units existed (dev databases from Phase 1–3) have none; products read the tree
    /// (contract 1.20, R4 of BlueDrive). At every start: a sample tenant with <b>no</b> unit at all gets what a fresh seed gives — the
    /// organisation as root, one unit per department under it, and each of its own sample people (local, default domain, no unit yet) in
    /// their department's unit — through the writer (events <c>org_unit.created</c>, <c>user.updated</c>). A tenant that has any unit is
    /// left alone (the developer's own tree), so a second run changes nothing.
    /// </summary>
    public async Task SeedSampleOrgUnitsAsync(IReadOnlyList<string> slugs, CancellationToken ct)
    {
        foreach (var slug in slugs)
        {
            var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Slug == slug && t.DeletedAt == null, ct);
            if (tenant is null || await db.OrgUnits.IgnoreQueryFilters().AnyAsync(o => o.TenantId == tenant.Id && o.DeletedAt == null, ct))
            {
                continue;
            }

            // The departments the seed gave the tenant (by its language, as SeedSampleTenantsAsync does).
            var departments = tenant.DefaultLocale == "vi" ? DepartmentsVi : DepartmentsEn;

            var domain = "@" + await db.Domains.IgnoreQueryFilters().Where(d => d.TenantId == tenant.Id && d.IsDefault && d.DeletedAt == null)
                .Select(d => d.Domain).FirstOrDefaultAsync(ct);
            var people = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == tenant.Id && u.DeletedAt == null && u.AccountType == AccountType.Member && u.Source == UserSource.Local &&
                            u.OrgUnitId == null && u.Department != null && departments.Contains(u.Department) && u.UserPrincipalName.EndsWith(domain))
                .Select(u => new { u.Id, u.Department }).ToListAsync(ct);
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var root = await writer.CreateOrgUnitAsync(tenant.Id, tenant.Name, null, Actor.System, ct);
            var units = new Dictionary<string, Guid>(StringComparer.Ordinal);
            foreach (var dept in departments)
            {
                units[dept] = (await writer.CreateOrgUnitAsync(tenant.Id, dept, root.Id, Actor.System, ct)).Id;
            }

            foreach (var p in people)
            {
                await writer.SetOrgUnitAsync(tenant.Id, p.Id, units[p.Department!], Actor.System, ct);
            }

            await tx.CommitAsync(ct);
            log.LogInformation("Sample tenant {Slug}: {Units} organisation units added, {Count} people placed", slug, units.Count + 1, people.Count);
        }
    }

    /// <summary>People of each sample tenant who get the sample licences besides its administrator (docs/12 5).</summary>
    public const int SampleLicensedPeople = 10;

    /// <summary>
    /// Contract 1.19 (R9 of BlueDrive, R7 of BlueMail): sample tenants that have no subscription at all get a live one (1000 seats, no end)
    /// for every SKU of the registered products, and their administrator plus the first <see cref="SampleLicensedPeople"/> other people
    /// (by sign-in name) get every ".standard" SKU — mail, chat, drive, site — so products' seeders and e2e tests find licensed people.
    /// Runs after the products are registered, at every start, and only fills what is missing: a SKU without a subscription gets one
    /// (existing subscriptions are never changed), a sample person without a licence gets it; a second run changes nothing (existing dev
    /// databases get it too).
    /// </summary>
    public async Task SeedSampleLicensesAsync(IReadOnlyList<string> slugs, CancellationToken ct)
    {
        var platform = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => (Guid?)t.Id).FirstOrDefaultAsync(ct);
        var skus = (await db.ApiResources.IgnoreQueryFilters().Where(r => r.TenantId == platform && r.DeletedAt == null).Select(r => r.LicenseSkus).ToListAsync(ct))
            .SelectMany(j => System.Text.Json.JsonSerializer.Deserialize<string[]>(j) ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (skus.Count == 0)
        {
            return;
        }

        foreach (var slug in slugs)
        {
            var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Slug == slug && t.DeletedAt == null, ct);
            if (tenant is null)
            {
                continue;
            }

            var subscribed = await db.Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == tenant.Id && s.DeletedAt == null)
                .Select(s => s.ProductSku).ToListAsync(ct);

            // The tenant's own sample people (its default domain, created here), not people synchronised or invited into it later.
            var domain = "@" + await db.Domains.IgnoreQueryFilters().Where(d => d.TenantId == tenant.Id && d.IsDefault && d.DeletedAt == null)
                .Select(d => d.Domain).FirstOrDefaultAsync(ct);
            var people = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == tenant.Id && u.DeletedAt == null && u.AccountType == AccountType.Member && u.Status == UserStatus.Active &&
                            u.Source == UserSource.Local && u.UserPrincipalName.EndsWith(domain))
                .OrderBy(u => u.UserPrincipalName.StartsWith("admin@") ? 0 : 1).ThenBy(u => u.UserPrincipalName)
                .Select(u => u.Id).Take(SampleLicensedPeople + 1).ToListAsync(ct);
            var held = (await db.LicenseAssignments.IgnoreQueryFilters()
                    .Where(a => a.TenantId == tenant.Id && a.DeletedAt == null && a.UserId != null && people.Contains(a.UserId.Value))
                    .Select(a => new { a.UserId, a.ProductSku }).ToListAsync(ct))
                .Select(a => (a.UserId!.Value, a.ProductSku)).ToHashSet();
            var newSubscriptions = skus.Except(subscribed, StringComparer.Ordinal).ToList();
            foreach (var sku in newSubscriptions)
            {
                await writer.SetSubscriptionAsync(tenant.Id, sku, 1000, null, Actor.System, ct);
            }

            var assigned = 0;
            foreach (var sku in skus.Where(s => s.EndsWith(".standard", StringComparison.Ordinal)))
            {
                foreach (var person in people.Where(p => !held.Contains((p, sku))))
                {
                    try
                    {
                        await writer.AssignLicenseAsync(tenant.Id, person, null, sku, Actor.System, ct);
                        assigned++;
                    }
                    catch (Common.AppException e)
                    {
                        // An existing subscription with too few seats (or ended) is the developer's own setting: leave it, say so.
                        log.LogWarning("Sample licence {Sku} not given in {Slug}: {Reason}", sku, slug, e.Code);
                        break;
                    }
                }
            }

            if (newSubscriptions.Count > 0 || assigned > 0)
            {
                log.LogInformation("Sample tenant {Slug}: new subscriptions {Skus}; {Count} licences given", slug, string.Join(", ", newSubscriptions), assigned);
            }
        }
    }

    private async Task SeedTenantAsync(string name, string slug, string domain, string locale, string timeZone, string[] departments, int users, int seed,
        string password, CancellationToken ct)
    {
        if (await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Slug == slug && t.DeletedAt == null, ct))
        {
            return;
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var tenant = await writer.CreateTenantAsync(name, slug, TenantType.Customer, locale, timeZone, Actor.System, ct);
        await writer.AddDomainAsync(tenant.Id, domain, verified: true, isDefault: true, Actor.System, ct);
        var rnd = new Random(seed);
        var used = new HashSet<string>(StringComparer.Ordinal);
        var created = new List<User>();
        for (var i = 0; i < users; i++)
        {
            string given, family, local;
            do
            {
                given = Given[rnd.Next(Given.Length)];
                family = Family[rnd.Next(Family.Length)];
                local = Slug(given) + "." + Slug(family);
            }
            while (!used.Add(local));

            // The first user of each tenant is the administrator, with a well-known name for manual testing.
            if (i == 0)
            {
                local = "admin";
                given = locale == "vi" ? "Quản" : "Alex";
                family = locale == "vi" ? "Trị" : "Admin";
            }

            // Vietnamese family names come first ("Nguyễn Lan"); IndexOf is -1 for names not in the list (BUG-006).
            var display = locale == "vi" && Array.IndexOf(Family, family) is >= 0 and < 4 ? $"{family} {given}" : $"{given} {family}";
            var dept = departments[i % departments.Length];
            // No language of their own: sample people have not chosen one, so they read English like anyone new (docs/00 D80).
            var user = await writer.CreateUserAsync(tenant.Id, new NewUser($"{local}@{domain}", display, given, family,
                JobTitle: i == 0 ? "Administrator" : null, Department: dept, TimeZone: timeZone, Password: password), Actor.System, ct);
            created.Add(user);
        }

        await writer.AssignAdminRoleAsync(tenant.Id, created[0].Id, AdminRoles.GlobalAdmin, Actor.System, ct);
        // Everything below goes through the writer like any change (change log, events): sample data is product data (lesson 12).
        // Managers: the first person of each department manages the others in it.
        for (var i = departments.Length; i < created.Count; i++)
        {
            await writer.SetManagerAsync(tenant.Id, created[i].Id, created[i % departments.Length].Id, Actor.System, ct);
        }

        // Organisation units: one per department under the organisation; each person in their department's unit.
        var root = await writer.CreateOrgUnitAsync(tenant.Id, name, null, Actor.System, ct);
        var units = new List<Guid>();
        foreach (var dept in departments)
        {
            units.Add((await writer.CreateOrgUnitAsync(tenant.Id, dept, root.Id, Actor.System, ct)).Id);
        }

        // Groups: a security group per department (its people), one that nests them all, and a dynamic one by rule.
        var all = await writer.CreateGroupAsync(tenant.Id, new NewGroup(locale == "vi" ? "Toàn công ty" : "Everyone", Description: "Sample nested group",
            Visibility: GroupVisibility.Public), Actor.System, ct);
        for (var d = 0; d < departments.Length; d++)
        {
            var group = await writer.CreateGroupAsync(tenant.Id, new NewGroup(departments[d], Description: "Sample department group",
                Visibility: GroupVisibility.Public), Actor.System, ct);
            await writer.AddMemberAsync(tenant.Id, all.Id, null, group.Id, Actor.System, ct);
            for (var i = d; i < created.Count; i += departments.Length)
            {
                await writer.SetOrgUnitAsync(tenant.Id, created[i].Id, units[d], Actor.System, ct);
                await writer.AddMemberAsync(tenant.Id, group.Id, created[i].Id, null, Actor.System, ct);
            }
        }

        await writer.CreateGroupAsync(tenant.Id, new NewGroup((locale == "vi" ? "Động: " : "Dynamic: ") + departments[2], Description: "Sample dynamic group",
            Membership: GroupMembership.Dynamic, DynamicRule: $"department eq \"{departments[2]}\"", Visibility: GroupVisibility.Public), Actor.System, ct);
        // One disabled account (PROMPT 9).
        await writer.SetUserEnabledAsync(tenant.Id, created[^1].Id, false, "admin_action", Actor.System, ct);
        await tx.CommitAsync(ct);
        log.LogInformation("Sample tenant {Slug} seeded with {Count} users", slug, created.Count);
    }

    private static string Slug(string s)
    {
        var norm = s.Replace("Đ", "D", StringComparison.Ordinal).Replace("đ", "d", StringComparison.Ordinal).Replace("Ł", "L", StringComparison.Ordinal)
            .Replace("ł", "l", StringComparison.Ordinal).Replace("ø", "o", StringComparison.Ordinal).Replace("ı", "i", StringComparison.Ordinal)
            .Normalize(System.Text.NormalizationForm.FormD);
        return new string(norm.Where(c => c < 128 && char.IsLetterOrDigit(c)).ToArray()).ToLowerInvariant();
    }
}
