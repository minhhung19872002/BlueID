using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>A log stream as the administrator sets it (docs/00 D101); the header value arrives encrypted (null = keep the stored one).</summary>
public sealed record LogStreamInput(string Name, string TargetUrl, string Format, bool AuditLogs, bool SignInLogs, bool Enabled, string? HeaderName,
    byte[]? HeaderValueCiphertext, bool ClearHeader);

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D101: creates (id null) or replaces a log stream. A new stream starts at the current end of the logs.</summary>
    Task<LogStream> SaveLogStreamAsync(Guid tenantId, Guid? id, LogStreamInput input, Actor actor, CancellationToken ct);

    Task DeleteLogStreamAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    /// <summary>At most this many streams per organisation.</summary>
    public const int MaxLogStreams = 5;

    public async Task<LogStream> SaveLogStreamAsync(Guid tenantId, Guid? id, LogStreamInput input, Actor actor, CancellationToken ct)
    {
        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            LogStream? row = null;
            if (id is { } existing)
            {
                row = await db.LogStreams.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.Id == existing && s.TenantId == tenantId && s.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("log_stream_not_found");
            }
            else if (await db.LogStreams.IgnoreQueryFilters().CountAsync(s => s.TenantId == tenantId && s.DeletedAt == null, ct) >= MaxLogStreams)
            {
                throw AppException.Conflict("log_stream_limit");
            }

            // BUG-077 (as outbound SCIM): the stored credential never goes to an address it was not given for.
            if (row is { HeaderValueCiphertext: { Length: > 0 } } && input.HeaderValueCiphertext is null && !input.ClearHeader &&
                !string.Equals(row.TargetUrl, input.TargetUrl, StringComparison.Ordinal))
            {
                throw new ValidationFailedException([new FieldError("headerValue", "log_stream_header_required_for_new_url")]);
            }

            var before = row is null ? null : new { row.Name, row.TargetUrl, row.Format, row.AuditLogs, row.SignInLogs, row.Enabled, row.HeaderName };
            if (row is null)
            {
                row = new LogStream
                {
                    TenantId = tenantId,
                    // From now on: the organisation's history is in the export (D88), not pushed in one burst.
                    AuditCursor = await db.AuditLogs.IgnoreQueryFilters().MaxAsync(a => (long?)a.Id, ct) ?? 0,
                    SignInCursor = await db.SignInLogs.IgnoreQueryFilters().MaxAsync(l => (long?)l.Id, ct) ?? 0,
                };
                db.LogStreams.Add(row);
            }

            row.Name = input.Name;
            row.TargetUrl = input.TargetUrl;
            row.Format = input.Format;
            row.AuditLogs = input.AuditLogs;
            row.SignInLogs = input.SignInLogs;
            if (row.Enabled != input.Enabled || input.HeaderValueCiphertext is not null || !string.Equals(before?.TargetUrl, input.TargetUrl, StringComparison.Ordinal))
            {
                // A changed address, credential or a re-enabled stream is tried at once.
                row.NextAttemptAt = null;
                row.FailureCount = 0;
            }

            row.Enabled = input.Enabled;
            row.HeaderName = input.ClearHeader ? null : input.HeaderName ?? row.HeaderName;
            if (input.ClearHeader)
            {
                row.HeaderValueCiphertext = null;
            }
            else if (input.HeaderValueCiphertext is not null)
            {
                row.HeaderValueCiphertext = input.HeaderValueCiphertext;
            }

            await SaveUniqueAsync(ct, ("ux_log_streams_name", "log_stream_name_taken"));
            // The credential itself never goes into the audit log.
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "policy.log_stream_created" : "policy.log_stream_changed", "log_stream", row.Id, before,
                new { row.Name, row.TargetUrl, row.Format, row.AuditLogs, row.SignInLogs, row.Enabled, row.HeaderName, newHeaderValue = input.HeaderValueCiphertext is not null }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteLogStreamAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.LogStreams.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId && s.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("log_stream_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            row.HeaderValueCiphertext = null;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.log_stream_deleted", "log_stream", id, new { row.Name, row.TargetUrl }, null), ct);
            return true;
        }, ct);
    }
}
