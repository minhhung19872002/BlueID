using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Tenants;

/// <summary>docs/00 D40: the operator types the tenant's slug to confirm; the tenant is suspended now and purged after the grace period.</summary>
public sealed record ScheduleTenantDeletion(Guid TenantId, int GraceDays, string Reason, string ConfirmSlug) : IRequest<TenantDetailDto>;

public sealed record CancelTenantDeletion(Guid TenantId) : IRequest<TenantDetailDto>;

/// <summary>A session to open (<c>url</c>), or, where the organisation approves support itself (contract 1.47), only the waiting <c>request</c>.</summary>
public sealed record SupportSessionDto(string? Url, DateTimeOffset? EndsAt, DateTimeOffset? TicketExpiresAt, SupportRequestDto? Request);

/// <summary>docs/00 D41: a time-limited sign-in as one person of the tenant, with a reason, told to its administrators.</summary>
public sealed record StartSupportSession(Guid TenantId, Guid UserId, string Reason, int Minutes = 30) : IRequest<SupportSessionDto>;

public sealed class TenantLifecycleHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, ISender mediator, Mail.SecurityNotices notices)
    : IRequestHandler<ScheduleTenantDeletion, TenantDetailDto>, IRequestHandler<CancelTenantDeletion, TenantDetailDto>,
      IRequestHandler<StartSupportSession, SupportSessionDto>
{
    public async Task<TenantDetailDto> Handle(ScheduleTenantDeletion r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var slug = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == r.TenantId && t.DeletedAt == null).Select(t => t.Slug).FirstOrDefaultAsync(ct)
                   ?? throw AppException.NotFound("tenant_not_found");
        if (!string.Equals(slug, r.ConfirmSlug?.Trim(), StringComparison.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("confirmSlug", "confirm_slug_mismatch")]);
        }

        await writer.ScheduleTenantDeletionAsync(r.TenantId, r.GraceDays, r.Reason, me.Actor, ct);
        return await mediator.Send(new GetTenantDetail(r.TenantId), ct);
    }

    public async Task<TenantDetailDto> Handle(CancelTenantDeletion r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        await writer.CancelTenantDeletionAsync(r.TenantId, me.Actor, ct);
        return await mediator.Send(new GetTenantDetail(r.TenantId), ct);
    }

    public async Task<SupportSessionDto> Handle(StartSupportSession r, CancellationToken ct)
    {
        await PlatformGuard.EnsureAsync(db, me, ct);
        var operatorName = await db.Users.IgnoreQueryFilters().Where(u => u.Id == me.UserId).Select(u => u.UserPrincipalName).FirstAsync(ct);
        if (await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == r.TenantId && t.SupportApprovalRequired, ct))
        {
            var request = await writer.RequestSupportAsync(r.TenantId, r.UserId, me.UserId, operatorName, r.Reason, r.Minutes, me.Actor, ct);
            await notices.SupportRequestedAsync(request, ct);
            var upn = await db.Users.IgnoreQueryFilters().Where(u => u.Id == r.UserId).Select(u => u.UserPrincipalName).FirstAsync(ct);
            return new SupportSessionDto(null, null, null, SupportApprovalHandlers.Dto(request, upn, request.RequestedAt));
        }

        var (grant, ticket) = await writer.GrantSupportAsync(r.TenantId, r.UserId, me.UserId, operatorName, r.Reason, r.Minutes, me.Actor, ct);
        await notices.SupportGrantedAsync(grant, ct);
        return new SupportSessionDto("/support/start?ticket=" + ticket, grant.EndsAt, grant.TicketExpiresAt, null);
    }
}

/// <summary>
/// Everything BlueID keeps about a tenant, as JSON (docs/00 D40): every table with a tenant_id, every row of the tenant, without
/// secrets — columns whose names say hash, secret, key, token, password, private, ciphertext or encrypted are left out (they are
/// unusable outside this deployment and dangerous inside an export). Streamed: a large tenant is never held in memory.
/// </summary>
public sealed class TenantExport(BlueIdDbContext db, TimeProvider clock)
{
    private static readonly string[] SecretWords =
        ["hash", "secret", "key", "token", "password", "private", "ciphertext", "encrypted", "nonce", "salt", "pfx", "stamp", "credential",
         // docs/00 D110: custom security attribute values are for the attribute roles only, never in an export.
         "security_attributes"];

    /// <summary>Tables left out whole: the outgoing mail queue (encrypted bodies with links and codes), nothing of the tenant's to keep.</summary>
    private static readonly HashSet<string> SkippedTables = new(StringComparer.Ordinal) { "auth.mail_messages" };

    public static bool IsSecret(string column) => SecretWords.Any(w => column.Contains(w, StringComparison.OrdinalIgnoreCase));

    public async Task WriteAsync(Guid tenantId, Stream output, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("tenant_not_found");
        var columns = await db.Database.SqlQuery<ExportColumn>($"""
            SELECT c.table_schema AS schema_name, c.table_name AS table_name, c.column_name AS column_name
            FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
            WHERE t.table_type = 'BASE TABLE' AND c.table_schema NOT IN ('pg_catalog', 'information_schema')
              AND EXISTS (SELECT 1 FROM information_schema.columns k WHERE k.table_schema = c.table_schema AND k.table_name = c.table_name AND k.column_name = 'tenant_id')
            ORDER BY c.table_schema, c.table_name, c.ordinal_position
            """).ToListAsync(ct);
        await using var json = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = false });
        json.WriteStartObject();
        json.WriteString("format", "blueid-tenant-export/1");
        json.WriteString("exportedAt", clock.GetUtcNow());
        json.WriteString("tenantId", tenant.Id);
        json.WriteString("slug", tenant.Slug);
        json.WriteString("dataRegion", tenant.DataRegion);
        json.WriteStartObject("tables");
        var connection = db.Database.GetDbConnection();
        if (connection.State != System.Data.ConnectionState.Open)
        {
            await connection.OpenAsync(ct);
        }

        foreach (var table in columns.GroupBy(c => (c.SchemaName, c.TableName)).Where(t => !SkippedTables.Contains(t.Key.SchemaName + "." + t.Key.TableName)))
        {
            var kept = table.Select(c => c.ColumnName).Where(c => !IsSecret(c)).ToList();
            json.WriteStartArray(table.Key.SchemaName + "." + table.Key.TableName);
            await using var cmd = connection.CreateCommand();
            // Names come from the catalog, quoted; the tenant is a parameter.
            cmd.CommandText = $"SELECT {string.Join(", ", kept.Select(Q))} FROM {Q(table.Key.SchemaName)}.{Q(table.Key.TableName)} WHERE tenant_id = @t";
            var p = cmd.CreateParameter();
            p.ParameterName = "t";
            p.Value = tenantId;
            cmd.Parameters.Add(p);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                json.WriteStartObject();
                for (var i = 0; i < reader.FieldCount; i++)
                {
                    json.WritePropertyName(reader.GetName(i));
                    WriteValue(json, reader.IsDBNull(i) ? null : reader.GetValue(i));
                }

                json.WriteEndObject();
                if (json.BytesPending > 64 * 1024)
                {
                    await json.FlushAsync(ct);
                }
            }

            json.WriteEndArray();
        }

        json.WriteEndObject();
        json.WriteEndObject();
        await json.FlushAsync(ct);
    }

    private static string Q(string name) => "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    private static void WriteValue(Utf8JsonWriter json, object? value)
    {
        switch (value)
        {
            case null: json.WriteNullValue(); break;
            case bool b: json.WriteBooleanValue(b); break;
            case int or long or short or decimal or double or float: json.WriteRawValue(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)!); break;
            case DateTime d: json.WriteStringValue(new DateTimeOffset(DateTime.SpecifyKind(d, DateTimeKind.Utc))); break;
            case DateTimeOffset o: json.WriteStringValue(o); break;
            case Guid g: json.WriteStringValue(g); break;
            case byte[] bytes: json.WriteBase64StringValue(bytes); break;
            case Guid[] ids: json.WriteStartArray(); foreach (var id in ids) { json.WriteStringValue(id); } json.WriteEndArray(); break;
            case string[] texts: json.WriteStartArray(); foreach (var t in texts) { json.WriteStringValue(t); } json.WriteEndArray(); break;
            case string s when s.Length > 0 && (s[0] == '{' || s[0] == '['):
                // jsonb columns come back as text: keep them as JSON when they are.
                try
                {
                    using var doc = JsonDocument.Parse(s);
                    WriteWithoutSecrets(json, doc.RootElement);
                }
                catch (JsonException)
                {
                    json.WriteStringValue(s);
                }

                break;
            default: json.WriteStringValue(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)); break;
        }
    }

    /// <summary>A jsonb value without the properties whose names look secret, at any depth (an IdP's encrypted client secret).</summary>
    private static void WriteWithoutSecrets(Utf8JsonWriter json, JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                json.WriteStartObject();
                foreach (var p in e.EnumerateObject().Where(p => !IsSecret(p.Name)))
                {
                    json.WritePropertyName(p.Name);
                    WriteWithoutSecrets(json, p.Value);
                }

                json.WriteEndObject();
                break;
            case JsonValueKind.Array:
                json.WriteStartArray();
                foreach (var item in e.EnumerateArray())
                {
                    WriteWithoutSecrets(json, item);
                }

                json.WriteEndArray();
                break;
            default:
                e.WriteTo(json);
                break;
        }
    }

    private sealed record ExportColumn(string SchemaName, string TableName, string ColumnName);
}
