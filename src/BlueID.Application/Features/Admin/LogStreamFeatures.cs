using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Monitoring;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D101 (docs/13 row 13g): a log stream as the admin API shows it — never the header value, only whether one is set.</summary>
public sealed record LogStreamDto(Guid Id, string Name, string TargetUrl, string Format, bool AuditLogs, bool SignInLogs, bool Enabled, string? HeaderName,
    bool HeaderValueSet, DateTimeOffset? LastSentAt, string? LastError, DateTimeOffset? NextAttemptAt);

public sealed record ListLogStreams : IRequest<IReadOnlyList<LogStreamDto>>;

/// <summary><paramref name="HeaderValue"/>: null keeps the stored value; <paramref name="ClearHeader"/> removes header name and value.</summary>
public sealed record SaveLogStream(Guid? Id, string? Name, string? TargetUrl, string? Format, bool AuditLogs, bool SignInLogs, bool Enabled = true,
    string? HeaderName = null, string? HeaderValue = null, bool ClearHeader = false) : IRequest<LogStreamDto>;

public sealed record DeleteLogStream(Guid Id) : IRequest<Unit>;

public sealed class LogStreamHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, MasterKey master, IHostEnvironment env)
    : IRequestHandler<ListLogStreams, IReadOnlyList<LogStreamDto>>, IRequestHandler<SaveLogStream, LogStreamDto>, IRequestHandler<DeleteLogStream, Unit>
{
    public async Task<IReadOnlyList<LogStreamDto>> Handle(ListLogStreams r, CancellationToken ct) =>
        (await db.LogStreams.AsNoTracking().Where(s => s.TenantId == me.TenantId).OrderBy(s => s.Name).ThenBy(s => s.Id).ToListAsync(ct)).Select(Dto).ToList();

    public async Task<LogStreamDto> Handle(SaveLogStream r, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        var url = (r.TargetUrl ?? "").Trim();
        var headerName = string.IsNullOrWhiteSpace(r.HeaderName) ? null : r.HeaderName.Trim();
        var errors = new List<FieldError>();
        if (name.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "log_stream_name_invalid"));
        }

        // https only (plain http outside Production for test collectors); the outbound guard still refuses private addresses.
        if (url.Length > 2048 || !Uri.TryCreate(url, UriKind.Absolute, out var u) ||
            !(u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && !env.IsProduction())) || u.UserInfo.Length > 0 || u.Fragment.Length > 0)
        {
            errors.Add(new FieldError("targetUrl", "log_stream_url_invalid"));
        }

        if (!LogStreamPusher.Formats.Contains(r.Format ?? ""))
        {
            errors.Add(new FieldError("format", "log_stream_format_invalid"));
        }

        if (!r.AuditLogs && !r.SignInLogs)
        {
            errors.Add(new FieldError("auditLogs", "log_stream_categories_invalid"));
        }

        // A header token (RFC 7230), not one the HTTP stack owns; its value one line.
        if ((headerName is not null && (headerName.Length > 100 || !headerName.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
                                        headerName.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                                        headerName.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                                        headerName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))) ||
            (r.HeaderValue is not null && (r.HeaderValue.Length is 0 or > 4096 || r.HeaderValue.Any(char.IsControl))) ||
            (r.HeaderValue is not null && headerName is null))
        {
            errors.Add(new FieldError("headerName", "log_stream_header_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var cipher = r.HeaderValue is null ? null : master.Encrypt(LogStreamPusher.Purpose, System.Text.Encoding.UTF8.GetBytes(r.HeaderValue));
        var row = await writer.SaveLogStreamAsync(me.TenantId, r.Id,
            new LogStreamInput(name, url, r.Format!, r.AuditLogs, r.SignInLogs, r.Enabled, headerName, cipher, r.ClearHeader), me.Actor, ct);
        return Dto(row);
    }

    public async Task<Unit> Handle(DeleteLogStream r, CancellationToken ct)
    {
        await writer.DeleteLogStreamAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    private static LogStreamDto Dto(LogStream s) => new(s.Id, s.Name, s.TargetUrl, s.Format, s.AuditLogs, s.SignInLogs, s.Enabled, s.HeaderName,
        s.HeaderValueCiphertext is { Length: > 0 }, s.LastSentAt, s.LastError, s.NextAttemptAt);
}
