using System.Security.Cryptography;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D40: suspends the tenant now and purges it after <paramref name="graceDays"/> (7–90) unless cancelled.</summary>
    Task<Tenant> ScheduleTenantDeletionAsync(Guid tenantId, int graceDays, string reason, Actor actor, CancellationToken ct);

    Task<Tenant> CancelTenantDeletionAsync(Guid tenantId, Actor actor, CancellationToken ct);

    /// <summary>Purges a tenant whose deletion time has come: tenant.deleted to the products, then every row of the tenant.</summary>
    Task<bool> PurgeTenantAsync(Guid tenantId, CancellationToken ct);

    /// <summary>An export of the tenant's data was taken (audit only, in the tenant's trail).</summary>
    Task RecordTenantExportAsync(Guid tenantId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D41: a support grant for one person of a tenant; returns the grant and its one-time ticket.</summary>
    Task<(SupportGrant Grant, string Ticket)> GrantSupportAsync(Guid tenantId, Guid userId, Guid operatorId, string operatorName, string reason, int minutes,
        Actor actor, CancellationToken ct, Guid? approvedRequest = null);

    /// <summary>Spends a ticket (once, by the operator who asked for it) and opens the support session.</summary>
    Task<(SupportGrant Grant, Session Session, User User)> OpenSupportSessionAsync(string ticket, Guid operatorId, string? ip, string? userAgent, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MinDeletionGraceDays = 7;
    public const int MaxDeletionGraceDays = 90;
    public const int MaxSupportMinutes = 120;
    public static readonly TimeSpan SupportTicketLifetime = TimeSpan.FromMinutes(2);

    /// <summary>Tables whose rows of a purged tenant stay: the tenant tombstone and its short names (never handed on), the event stream (it carries tenant.deleted), the audit chain.</summary>
    private static readonly HashSet<string> KeptOnPurge = new(StringComparer.Ordinal)
    {
        "tenant.tenants", "tenant.tenant_slugs", "events.outbox", "events.deliveries", "audit.audit_logs",
    };

    public async Task<Tenant> ScheduleTenantDeletionAsync(Guid tenantId, int graceDays, string reason, Actor actor, CancellationToken ct)
    {
        if (graceDays is < MinDeletionGraceDays or > MaxDeletionGraceDays)
        {
            throw new ValidationFailedException([new FieldError("graceDays", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = MinDeletionGraceDays, ["max"] = MaxDeletionGraceDays })]);
        }

        var cleanReason = Infrastructure.Text.Identifiers.CleanText(reason ?? "").Trim();
        if (cleanReason.Length is < 5 or > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "reason_required")]);
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("tenant_not_found");
        if (tenant.Type == TenantType.Platform)
        {
            throw AppException.Unprocessable("platform_tenant_protected");
        }

        // A legal hold outlives the tenant only if nothing is purged: refuse rather than break the hold (PROMPT 7, D27).
        var now = clock.GetUtcNow();
        if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.TenantId == tenantId && u.LegalHoldUntil != null && u.LegalHoldUntil > now, ct))
        {
            throw AppException.Conflict("tenant_has_legal_hold");
        }

        if (tenant.Status != TenantStatus.Suspended)
        {
            await SetTenantSuspendedAsync(tenantId, true, "deletion_scheduled", actor, ct);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Id == tenantId, ct);
            row.DeletionScheduledFor = now.AddDays(graceDays);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.deletion_scheduled", "tenant", tenantId, null,
                new { deleteAt = row.DeletionScheduledFor, graceDays, reason = cleanReason }), ct);
            return row;
        }, ct);
    }

    public async Task<Tenant> CancelTenantDeletionAsync(Guid tenantId, Actor actor, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("tenant_not_found");
        if (tenant.DeletionScheduledFor is null)
        {
            return tenant;
        }

        await InTransactionAsync(async () =>
        {
            tenant.DeletionScheduledFor = null;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.deletion_cancelled", "tenant", tenantId, null, null), ct);
            return true;
        }, ct);
        // The suspension that came with the schedule ends with it; a suspension for another reason (made before the schedule, which
        // then left it in place) is the operator's to lift: the latest tenant.suspended event says which.
        var lastPayload = await db.Outbox.IgnoreQueryFilters().AsNoTracking()
            .Where(o => o.TenantId == tenantId && o.EventType == "tenant.suspended").OrderByDescending(o => o.Id).Select(o => o.Payload)
            .FirstOrDefaultAsync(ct);
        string? lastReason = null;
        if (lastPayload is not null)
        {
            using var doc = System.Text.Json.JsonDocument.Parse(lastPayload);
            lastReason = doc.RootElement.TryGetProperty("reason", out var r) && r.ValueKind == System.Text.Json.JsonValueKind.String ? r.GetString() : null;
        }

        if (tenant.Status == TenantStatus.Suspended && lastReason == "deletion_scheduled")
        {
            await SetTenantSuspendedAsync(tenantId, false, null, actor, ct);
        }

        return await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
    }

    public async Task<bool> PurgeTenantAsync(Guid tenantId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct);
        if (tenant is null || tenant.Type == TenantType.Platform || tenant.DeletionScheduledFor is not { } due || due > now)
        {
            return false;
        }

        // Contract 1.87 (D170): before the purge takes this organisation's lock; ending takes the other side's too.
        await EndPartnerRelationshipsOfAsync(tenantId, ct);
        var tables = await db.Database.SqlQuery<string>($"""
            SELECT table_schema || '.' || table_name AS value FROM information_schema.columns
            WHERE column_name = 'tenant_id' AND table_schema NOT IN ('pg_catalog', 'information_schema')
              AND table_name IN (SELECT table_name FROM information_schema.tables t WHERE t.table_schema = columns.table_schema AND t.table_type = 'BASE TABLE')
            """).ToListAsync(ct);
        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            // The products learn first, in the same transaction as the purge (docs/05 7.2 tenant.deleted): they delete what they keep.
            await ChangeAsync(tenantId, "tenant", tenantId, "deleted", new { deletedAt = now }, ct, "tenant.deleted");

            // OAuth state: tokens and grants of the tenant's people (any application), then the tenant's own applications and scopes.
            await db.Database.ExecuteSqlAsync($"""
                DELETE FROM oauth.tokens WHERE subject IN (SELECT id::text FROM directory.users WHERE tenant_id = {tenantId})
                   OR application_id IN (SELECT a.id FROM oauth.applications a JOIN apps.applications c ON c.client_id = a.client_id WHERE c.tenant_id = {tenantId})
                """, ct);
            await db.Database.ExecuteSqlAsync($"""
                DELETE FROM oauth.authorizations WHERE subject IN (SELECT id::text FROM directory.users WHERE tenant_id = {tenantId})
                   OR application_id IN (SELECT a.id FROM oauth.applications a JOIN apps.applications c ON c.client_id = a.client_id WHERE c.tenant_id = {tenantId})
                """, ct);
            await db.Database.ExecuteSqlAsync($"""
                DELETE FROM oauth.applications WHERE client_id IN (SELECT client_id FROM apps.applications WHERE tenant_id = {tenantId})
                """, ct);
            await db.Database.ExecuteSqlAsync($"""
                DELETE FROM oauth.scopes s WHERE EXISTS (
                    SELECT 1 FROM apps.resources r WHERE r.tenant_id = {tenantId} AND s.resources::jsonb ? r.identifier)
                """, ct);
            // Other tenants' settings that name this one.
            await db.Database.ExecuteSqlRawAsync(
                "DELETE FROM policy.cross_tenant WHERE partner_tenant_id = {0}", [tenantId], ct);

            // Every table with a tenant_id, in an order foreign keys accept: a refused DELETE is retried after the others.
            var pending = tables.Where(t => !KeptOnPurge.Contains(t)).ToList();
            while (pending.Count > 0)
            {
                var left = new List<string>();
                foreach (var table in pending)
                {
                    await db.Database.ExecuteSqlRawAsync("SAVEPOINT purge_table", ct);
                    try
                    {
                        // The table name comes from the catalog and is quoted; the tenant is a parameter.
                        var delete = string.Concat("DELETE FROM ", Quote(table), " WHERE tenant_id = {0}");
                        await db.Database.ExecuteSqlRawAsync(delete, [tenantId], ct);
                        await db.Database.ExecuteSqlRawAsync("RELEASE SAVEPOINT purge_table", ct);
                    }
                    catch (Npgsql.PostgresException e) when (e.SqlState == Npgsql.PostgresErrorCodes.ForeignKeyViolation)
                    {
                        await db.Database.ExecuteSqlRawAsync("ROLLBACK TO SAVEPOINT purge_table", ct);
                        left.Add(table);
                    }
                }

                if (left.Count == pending.Count)
                {
                    throw new InvalidOperationException("Tenant purge cannot order these tables: " + string.Join(", ", left));
                }

                pending = left;
            }

            // Earlier events keep their place in the stream but lose personal fields (as for one person, D27).
            await db.Database.ExecuteSqlAsync($"""
                UPDATE events.outbox SET payload = payload - 'upn' - 'mail' - 'displayName' WHERE tenant_id = {tenantId}
                """, ct);
            await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == tenantId).ExecuteUpdateAsync(t => t
                .SetProperty(x => x.Status, TenantStatus.Deleted).SetProperty(x => x.DeletedAt, now).SetProperty(x => x.DeletionScheduledFor, (DateTimeOffset?)null)
                .SetProperty(x => x.Branding, "{}"), ct);
            await audit.WriteAsync(Audit(Actor.System, tenantId, "tenant.purged", "tenant", tenantId, null, new { tenant.Slug }), ct);
            return true;
        }, ct);
    }

    public async Task RecordTenantExportAsync(Guid tenantId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.exported", "tenant", tenantId, null, null), ct);
            return true;
        }, ct);

    private static string Quote(string schemaTable) =>
        string.Join('.', schemaTable.Split('.').Select(p => "\"" + p.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""));

    private async Task<(Tenant Tenant, User User, string Reason)> CheckSupportAsync(Guid tenantId, Guid userId, string reason, int minutes, CancellationToken ct)
    {
        if (minutes is < 5 or > MaxSupportMinutes)
        {
            throw new ValidationFailedException([new FieldError("minutes", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = 5, ["max"] = MaxSupportMinutes })]);
        }

        var cleanReason = Infrastructure.Text.Identifiers.CleanText(reason ?? "").Trim();
        if (cleanReason.Length is < 10 or > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "reason_required")]);
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("tenant_not_found");
        if (tenant.Type == TenantType.Platform)
        {
            throw AppException.Unprocessable("platform_tenant_protected");
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking()
                       .FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == tenantId && u.DeletedAt == null && u.Status == UserStatus.Active &&
                                                 u.AccountType != AccountType.Partner, ct)
                   ?? throw AppException.NotFound("user_not_found");
        return (tenant, user, cleanReason);
    }

    public async Task<(SupportGrant Grant, string Ticket)> GrantSupportAsync(Guid tenantId, Guid userId, Guid operatorId, string operatorName, string reason,
        int minutes, Actor actor, CancellationToken ct, Guid? approvedRequest = null)
    {
        var (tenant, user, cleanReason) = await CheckSupportAsync(tenantId, userId, reason, minutes, ct);
        // Contract 1.47 (D125): the organisation decides; no way around it here, whoever calls.
        if (tenant.SupportApprovalRequired && approvedRequest is null)
        {
            throw AppException.Conflict("support_approval_required");
        }

        var ticket = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var now = clock.GetUtcNow();
        var grant = new SupportGrant
        {
            TenantId = tenantId,
            UserId = user.Id,
            OperatorId = operatorId,
            OperatorName = operatorName,
            Reason = cleanReason,
            EndsAt = now.AddMinutes(minutes),
            TicketHash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(ticket)),
            TicketExpiresAt = now + SupportTicketLifetime,
        };
        await InTransactionAsync(async () =>
        {
            db.SupportGrants.Add(grant);
            await db.SaveChangesAsync(ct);
            // In both audit trails: the tenant's (its administrators see who entered and why) and the platform's.
            var detail = new { user = user.UserPrincipalName, operatorName, reason = cleanReason, minutes, endsAt = grant.EndsAt, requestId = approvedRequest };
            await audit.WriteAsync(Audit(actor, tenantId, "support.granted", "support_grant", grant.Id, null, detail), ct);
            await audit.WriteAsync(Audit(actor, (await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform, ct)).Id,
                "support.granted", "support_grant", grant.Id, null, new { tenant = tenant.Slug, detail.user, detail.reason, minutes }), ct);
            return true;
        }, ct);
        return (grant, ticket);
    }

    public async Task<(SupportGrant Grant, Session Session, User User)> OpenSupportSessionAsync(string ticket, Guid operatorId, string? ip, string? userAgent,
        CancellationToken ct)
    {
        var hash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(ticket ?? ""));
        var now = clock.GetUtcNow();
        return await InTransactionAsync(async () =>
        {
            // Spent in the same statement that checks it: two tabs with the same ticket open one session.
            var spent = await db.SupportGrants.IgnoreQueryFilters()
                .Where(g => g.TicketHash == hash && g.UsedAt == null && g.TicketExpiresAt > now && g.EndsAt > now && g.OperatorId == operatorId && g.DeletedAt == null)
                .ExecuteUpdateAsync(g => g.SetProperty(x => x.UsedAt, now), ct);
            if (spent != 1)
            {
                throw AppException.NotFound("support_ticket_invalid");
            }

            var grant = await db.SupportGrants.IgnoreQueryFilters().FirstAsync(g => g.TicketHash == hash, ct);
            var user = await db.Users.IgnoreQueryFilters().AsNoTracking()
                           .FirstOrDefaultAsync(u => u.Id == grant.UserId && u.DeletedAt == null && u.Status == UserStatus.Active, ct)
                       ?? throw AppException.NotFound("user_not_found");
            var session = new Session
            {
                TenantId = user.TenantId,
                UserId = user.Id,
                LastSeenAt = now,
                Ip = ip,
                UserAgent = userAgent is { Length: > 512 } ua ? ua[..512] : userAgent,
                Amr = "[\"support\"]",
                ExpiresAt = grant.EndsAt,
                SupportGrantId = grant.Id,
            };
            db.Sessions.Add(session);
            grant.SessionId = session.Id;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(new Actor(operatorId, grant.OperatorName, ip, userAgent), user.TenantId, "support.session_opened", "session",
                session.Id, null, new { user = user.UserPrincipalName, grant.Reason, grant.EndsAt }), ct);
            return (grant, session, user);
        }, ct);
    }
}
