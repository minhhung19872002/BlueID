using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.30 (B-24, docs/00 D69): which optional profile fields the tenant uses. A field turned off is erased for everyone (user.updated for
    /// each person who had it). <paramref name="ifMatch"/> as for the group policy (412 etag_mismatch).
    /// </summary>
    Task<ProfileFieldPolicy> SetProfileFieldPolicyAsync(Guid tenantId, bool pronouns, bool namePronunciation, string? ifMatch, Actor actor, CancellationToken ct);

    /// <summary>
    /// Contract 1.52 (B-44, docs/00 D130): the fields of the profile card, in order; null = the usual ones, empty = none.
    /// 400 <c>profile_card_field_invalid</c>. Same row and ETag as the optional profile fields.
    /// </summary>
    Task<ProfileFieldPolicy> SetProfileCardAsync(Guid tenantId, IReadOnlyList<string>? fields, string? ifMatch, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    /// <summary>The ETag of a per-tenant policy row (none yet: a fixed value).</summary>
    public static string PolicyETag(Entity? row) => row is null ? "W/\"0\"" : DirectoryQueries.ETagOf(row.UpdatedAt);

    public async Task<ProfileFieldPolicy> SetProfileFieldPolicyAsync(Guid tenantId, bool pronouns, bool namePronunciation, string? ifMatch, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await ProfileFieldRowAsync(tenantId, ifMatch, ct);
            object? before = db.Entry(row).State == EntityState.Added ? null : new { row.Pronouns, row.NamePronunciation };

            row.Pronouns = pronouns;
            row.NamePronunciation = namePronunciation;
            await SaveUniqueAsync(ct, ("ux_profile_field_policies_tenant", "conflict"));

            // A field the tenant no longer uses is not kept (docs/00 D69): erased for everyone, products told per person.
            var holders = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == tenantId && ((!pronouns && u.Pronouns != null) || (!namePronunciation && u.NamePronunciation != null)))
                .Select(u => new { u.Id, HadPronouns = u.Pronouns != null, HadPronunciation = u.NamePronunciation != null }).ToListAsync(ct);
            if (holders.Count > 0)
            {
                var ids = holders.Select(h => h.Id).ToList();
                if (!pronouns)
                {
                    await db.Users.IgnoreQueryFilters().Where(u => ids.Contains(u.Id)).ExecuteUpdateAsync(u => u.SetProperty(x => x.Pronouns, (string?)null).SetProperty(x => x.UpdatedAt, clock.GetUtcNow()), ct);
                }

                if (!namePronunciation)
                {
                    await db.Users.IgnoreQueryFilters().Where(u => ids.Contains(u.Id))
                        .ExecuteUpdateAsync(u => u.SetProperty(x => x.NamePronunciation, (string?)null).SetProperty(x => x.UpdatedAt, clock.GetUtcNow()), ct);
                }

                foreach (var h in holders)
                {
                    var changed = new List<string>();
                    if (!pronouns && h.HadPronouns)
                    {
                        changed.Add("pronouns");
                    }

                    if (!namePronunciation && h.HadPronunciation)
                    {
                        changed.Add("namePronunciation");
                    }

                    await ChangeAsync(tenantId, "user", h.Id, "updated", new { changed }, ct, "user.updated");
                }
            }

            await audit.WriteAsync(Audit(actor, tenantId, "policy.profile_fields_changed", "profile_field_policy", row.Id, before,
                new { row.Pronouns, row.NamePronunciation, erased = holders.Count }), ct);
            return row;
        }, ct);

    public async Task<ProfileFieldPolicy> SetProfileCardAsync(Guid tenantId, IReadOnlyList<string>? fields, string? ifMatch, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            // The tenant's lock: deleting an extension attribute takes it too, so the card never names one that is gone.
            await LockTenantAsync(tenantId, ct);
            var row = await ProfileFieldRowAsync(tenantId, ifMatch, ct);
            if (fields is not null)
            {
                var extensions = (await db.ExtensionAttributes.IgnoreQueryFilters().Where(x => x.TenantId == tenantId && !x.Security).Select(x => x.Name).ToListAsync(ct))
                    .Select(n => ProfileCards.ExtensionPrefix + n).ToHashSet(StringComparer.Ordinal);
                if (fields.Any(f => f is null || (!ProfileCards.BuiltIn.ContainsKey(f) && !extensions.Contains(f))) || fields.Distinct(StringComparer.Ordinal).Count() != fields.Count)
                {
                    throw new ValidationFailedException([new FieldError("fields", "profile_card_field_invalid")]);
                }
            }

            var before = row.CardFields;
            row.CardFields = fields is null ? null : [.. fields];
            await SaveUniqueAsync(ct, ("ux_profile_field_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.profile_card_changed", "profile_field_policy", row.Id, new { fields = before }, new { fields = row.CardFields }), ct);
            return row;
        }, ct);

    /// <summary>The tenant's row (added when there is none), after the If-Match check.</summary>
    private async Task<ProfileFieldPolicy> ProfileFieldRowAsync(Guid tenantId, string? ifMatch, CancellationToken ct)
    {
        var row = await db.ProfileFieldPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
        if (!string.IsNullOrEmpty(ifMatch) && ifMatch != "*" && ifMatch != PolicyETag(row))
        {
            throw new AppException(System.Net.HttpStatusCode.PreconditionFailed, "etag_mismatch");
        }

        if (row is null)
        {
            row = new ProfileFieldPolicy { TenantId = tenantId };
            db.ProfileFieldPolicies.Add(row);
        }

        return row;
    }
}
