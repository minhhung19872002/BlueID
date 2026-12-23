using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <param name="Name">The field, as in the User object (<c>extensions.costCenter</c> for an extension attribute).</param>
/// <param name="Label">What the organisation calls it (extension attributes); null = the product's own word in the reader's language.</param>
/// <param name="Type">TEXT, EMAIL, PHONE, DATE (yyyy-MM-dd), TIME_ZONE (IANA), INTEGER, BOOLEAN or PERSON (<c>{ id, displayName }</c>).</param>
public sealed record ProfileCardField(string Name, string? Label, string Type, JsonElement Value);

/// <summary>Contract 1.52 (B-44): what a product's profile card shows of a person. Only fields with a value are listed.</summary>
public sealed record ProfileCard(Guid Id, string DisplayName, AccountType AccountType, PhotoDto? Photo, IReadOnlyList<ProfileCardField> Fields);

/// <summary>The profile card (docs/00 D130): which fields there are, which a tenant shows, and the card of a person.</summary>
public sealed class ProfileCards(BlueIdDbContext db, DirectoryQueries queries, Auth.PolicyReader policies)
{
    public const string ExtensionPrefix = "extensions.";

    /// <summary>The fields an organisation may show, besides its extension attributes, with their types.</summary>
    public static readonly IReadOnlyDictionary<string, string> BuiltIn = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["jobTitle"] = "TEXT", ["department"] = "TEXT", ["office"] = "TEXT", ["orgUnit"] = "TEXT", ["manager"] = "PERSON", ["mail"] = "EMAIL",
        ["businessPhone"] = "PHONE", ["mobilePhone"] = "PHONE", ["timeZone"] = "TIME_ZONE", ["pronouns"] = "TEXT", ["namePronunciation"] = "TEXT",
        ["employeeId"] = "TEXT", ["employeeHireDate"] = "DATE",
    };

    /// <summary>Until the organisation chooses.</summary>
    public static readonly IReadOnlyList<string> Default =
        ["pronouns", "namePronunciation", "jobTitle", "department", "office", "manager", "mail", "businessPhone", "mobilePhone"];

    public static IReadOnlyList<string> FieldsOf(ProfileFieldPolicy policy) => policy.CardFields ?? Default;

    public async Task<ProfileCard> ForUserAsync(User user, CancellationToken ct)
    {
        var fields = FieldsOf(await policies.ProfileFieldsAsync(user.TenantId, ct));
        // The User object already leaves out what the organisation does not use (pronouns, name pronunciation).
        var u = await queries.UserDtoAsync(user, ct);
        var labels = fields.Any(f => f.StartsWith(ExtensionPrefix, StringComparison.Ordinal))
            ? await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == user.TenantId && !x.Security).ToDictionaryAsync(x => x.Name, StringComparer.Ordinal, ct)
            : [];
        var card = new List<ProfileCardField>();
        foreach (var field in fields)
        {
            if (field.StartsWith(ExtensionPrefix, StringComparison.Ordinal))
            {
                var name = field[ExtensionPrefix.Length..];
                if (labels.TryGetValue(name, out var attribute) && u.Extensions?.TryGetValue(name, out var stored) == true)
                {
                    card.Add(new ProfileCardField(field, attribute.DisplayName, attribute.Type == "STRING" ? "TEXT" : attribute.Type, stored));
                }

                continue;
            }

            object? value = field switch
            {
                "jobTitle" => u.JobTitle,
                "department" => u.Department,
                "office" => u.Office,
                "orgUnit" => u.OrgUnitId is { } unit
                    ? await db.OrgUnits.IgnoreQueryFilters().Where(o => o.Id == unit && o.DeletedAt == null).Select(o => o.Name).FirstOrDefaultAsync(ct) : null,
                "manager" => u.ManagerId is { } manager
                    ? await db.Users.IgnoreQueryFilters().Where(m => m.Id == manager && m.TenantId == user.TenantId && m.DeletedAt == null)
                        .Select(m => new { id = m.Id, displayName = m.DisplayName }).FirstOrDefaultAsync(ct) : null,
                "mail" => u.Mail,
                "businessPhone" => u.BusinessPhone,
                "mobilePhone" => u.MobilePhone,
                "timeZone" => u.TimeZone,
                "pronouns" => u.Pronouns,
                "namePronunciation" => u.NamePronunciation,
                "employeeId" => u.EmployeeId,
                "employeeHireDate" => u.EmployeeHireDate?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                _ => null,
            };
            if (value is not null and not "")
            {
                card.Add(new ProfileCardField(field, null, BuiltIn[field], JsonSerializer.SerializeToElement(value)));
            }
        }

        return new ProfileCard(u.Id, u.DisplayName, u.AccountType, u.Photo, card);
    }
}
