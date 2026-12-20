using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.41 (docs/00 D108, docs/13 row 9i): optional claims an organisation's own application asks for in its id_token. Only for people of
/// the application's own tenant and only with the <c>profile</c> scope; never in access tokens (their audience is a resource, not the app).
/// </summary>
public sealed class OptionalClaims(BlueIdDbContext db)
{
    public const string Department = "department";
    public const string JobTitle = "job_title";
    public const string EmployeeId = "employee_id";
    public const string OfficeLocation = "office_location";
    /// <summary>One JSON object claim with the chosen extension attributes the person has (name → value, typed).</summary>
    public const string Extensions = "bid_ext";
    public const string ExtensionPrefix = "ext.";
    public const int MaxPerApplication = 20;
    public static readonly IReadOnlyList<string> Fixed = [Department, JobTitle, EmployeeId, OfficeLocation];

    public static IReadOnlyList<string> Of(ClientApplication app) =>
        string.IsNullOrEmpty(app.OptionalClaims) ? [] : JsonSerializer.Deserialize<string[]>(app.OptionalClaims) ?? [];

    /// <summary>Adds the claims to the principal built by <see cref="TokenClaims.ForUser"/>, destined to the id_token only.</summary>
    public async Task ApplyAsync(ClaimsPrincipal principal, ClientApplication app, User user, IEnumerable<string> scopes, CancellationToken ct)
    {
        var wanted = Of(app);
        if (wanted.Count == 0 || app.FirstParty || app.TenantId != user.TenantId || !scopes.Contains(OpenIddictConstants.Scopes.Profile, StringComparer.Ordinal))
        {
            return;
        }

        var id = (ClaimsIdentity)principal.Identity!;
        void Add(string type, string? value)
        {
            if (wanted.Contains(type, StringComparer.Ordinal) && !string.IsNullOrEmpty(value))
            {
                id.AddClaim(new Claim(type, value).SetDestinations(OpenIddictConstants.Destinations.IdentityToken));
            }
        }

        Add(Department, user.Department);
        Add(JobTitle, user.JobTitle);
        Add(EmployeeId, user.EmployeeId);
        Add(OfficeLocation, user.Office);
        var names = wanted.Where(w => w.StartsWith(ExtensionPrefix, StringComparison.Ordinal)).Select(w => w[ExtensionPrefix.Length..]).ToHashSet(StringComparer.Ordinal);
        if (names.Count > 0 && ExtensionAttributes.Read(user.Extensions) is { } values)
        {
            // Only attributes still defined (a deleted one has no values left anyway, D107).
            var defined = await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == user.TenantId && !x.Security && names.Contains(x.Name))
                .Select(x => x.Name).ToListAsync(ct);
            var picked = new JsonObject();
            foreach (var name in defined.Order(StringComparer.Ordinal))
            {
                if (values.TryGetValue(name, out var v))
                {
                    picked[name] = JsonNode.Parse(v.GetRawText());
                }
            }

            if (picked.Count > 0)
            {
                id.AddClaim(new Claim(Extensions, picked.ToJsonString(), Microsoft.IdentityModel.JsonWebTokens.JsonClaimValueTypes.Json)
                    .SetDestinations(OpenIddictConstants.Destinations.IdentityToken));
            }
        }
    }
}
