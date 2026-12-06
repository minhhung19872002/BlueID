using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

public sealed record ExchangeRuleDto(Guid Id, string From, string To, IReadOnlyList<string> Scopes, DateTimeOffset UpdatedAt);

/// <summary>
/// Token Exchange allow-list (docs/05 9): which product may call which product on a user's behalf, and with which of
/// the target's scopes. Platform configuration (rows belong to the platform tenant), audited.
/// </summary>
public sealed class ExchangeRules(BlueIdDbContext db, AuditWriter audit, TimeProvider clock)
{
    public async Task<IReadOnlyList<ExchangeRuleDto>> ListAsync(CancellationToken ct)
    {
        var rows = await (from r in db.ExchangeRules.IgnoreQueryFilters()
                          join f in db.ApiResources.IgnoreQueryFilters() on r.FromResourceId equals f.Id
                          join t in db.ApiResources.IgnoreQueryFilters() on r.ToResourceId equals t.Id
                          where r.DeletedAt == null
                          orderby f.Identifier, t.Identifier
                          select new { r.Id, From = f.Identifier, To = t.Identifier, r.Scopes, r.UpdatedAt }).ToListAsync(ct);
        return rows.Select(r => new ExchangeRuleDto(r.Id, r.From, r.To, JsonSerializer.Deserialize<string[]>(r.Scopes) ?? [], r.UpdatedAt)).ToList();
    }

    /// <summary>Creates or replaces the rule from → to. Every scope must belong to the target resource.</summary>
    public async Task<ExchangeRuleDto> SetAsync(string from, string to, IReadOnlyList<string> scopes, Actor actor, CancellationToken ct)
    {
        var source = await ResourceAsync(from, "from", ct);
        var target = await ResourceAsync(to, "to", ct);
        if (source.Id == target.Id)
        {
            throw new ValidationFailedException([new FieldError("to", "exchange_rule_same_resource")]);
        }

        var offered = ScopeValues(target);
        var wanted = scopes.Distinct(StringComparer.Ordinal).ToList();
        if (wanted.Count == 0 || wanted.Any(s => !offered.Contains(s)))
        {
            throw new ValidationFailedException([new FieldError("scopes", "scope_not_of_resource")]);
        }

        // Contract 1.23 (docs/00 D56): the admin center's scopes are its own; no product obtains them by exchanging a user's token.
        if (wanted.Any(AdminCenter.Reserved))
        {
            throw new ValidationFailedException([new FieldError("scopes", "scope_product_only")]);
        }

        var platform = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstAsync(ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // Two PUTs of one pair at once: the second waits and updates the first one's row (a PUT is idempotent, never a unique-index 500).
        var pairKey = "xrule:" + source.Id.ToString("N") + target.Id.ToString("N");
        await db.Database.SqlQuery<int>($"SELECT 1 AS value FROM (SELECT pg_advisory_xact_lock(hashtextextended({pairKey}, 0))) x").ToListAsync(ct);
        var row = await db.ExchangeRules.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.FromResourceId == source.Id && r.ToResourceId == target.Id && r.DeletedAt == null, ct);
        var before = row?.Scopes;
        if (row is null)
        {
            row = new ExchangeRule { TenantId = platform, FromResourceId = source.Id, ToResourceId = target.Id };
            db.ExchangeRules.Add(row);
        }

        row.Scopes = JsonSerializer.Serialize(wanted);
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(new AuditEntry("platform.exchange_rule_set", AuditResult.Success, platform, actor.UserId, actor.Name, actor.Ip, actor.UserAgent,
            "exchange_rule", row.Id.ToString("D"), before, new { from, to, scopes = wanted }), ct);
        await tx.CommitAsync(ct);
        return new ExchangeRuleDto(row.Id, source.Identifier, target.Identifier, wanted, row.UpdatedAt);
    }

    public async Task RemoveAsync(Guid id, Actor actor, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var row = await db.ExchangeRules.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Id == id && r.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("exchange_rule_not_found");
        row.DeletedAt = clock.GetUtcNow();
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(new AuditEntry("platform.exchange_rule_removed", AuditResult.Success, row.TenantId, actor.UserId, actor.Name, actor.Ip, actor.UserAgent,
            "exchange_rule", row.Id.ToString("D"), row.Scopes, null), ct);
        await tx.CommitAsync(ct);
    }

    /// <summary>The scopes the product of <paramref name="fromResourceId"/> may obtain for <paramref name="toResourceId"/> (empty = none).</summary>
    public async Task<IReadOnlySet<string>> AllowedAsync(Guid fromResourceId, Guid toResourceId, CancellationToken ct)
    {
        var json = await db.ExchangeRules.IgnoreQueryFilters()
            .Where(r => r.FromResourceId == fromResourceId && r.ToResourceId == toResourceId && r.DeletedAt == null).Select(r => r.Scopes).FirstOrDefaultAsync(ct);
        return json is null ? new HashSet<string>() : new HashSet<string>(JsonSerializer.Deserialize<string[]>(json) ?? [], StringComparer.Ordinal);
    }

    private async Task<ApiResource> ResourceAsync(string identifier, string field, CancellationToken ct) =>
        await db.ApiResources.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Identifier == identifier && r.DeletedAt == null, ct)
        ?? throw new ValidationFailedException([new FieldError(field, "resource_not_found")]);

    private static HashSet<string> ScopeValues(ApiResource r)
    {
        using var doc = JsonDocument.Parse(r.Scopes);
        return doc.RootElement.EnumerateArray().Select(e => e.ValueKind == JsonValueKind.String ? e.GetString()! : e.GetProperty("value").GetString()!)
            .ToHashSet(StringComparer.Ordinal);
    }
}
