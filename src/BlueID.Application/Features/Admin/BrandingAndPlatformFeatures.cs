using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// PROMPT 6.8: branding of the tenant; platform administration (resources, health of event delivery, signing keys).

public sealed record GetBranding : IRequest<TenantBranding>;

/// <summary>Localized (contract 1.40, docs/00 D89): texts per page language; left out = unchanged, {} = none.</summary>
public sealed record SetBranding(string? DisplayName, string? AccentColor, string? SignInMessage, string? TermsUrl = null, string? PrivacyUrl = null,
    IReadOnlyDictionary<string, BrandingText>? Localized = null)
    : IRequest<TenantBranding>;

/// <summary>ImageBase64 (PNG or JPEG) null removes the background.</summary>
public sealed record SetBackground(string? ImageBase64) : IRequest<TenantBranding>;

/// <summary>PngBase64 null removes the logo; Dark (contract 1.51) = the one for dark backgrounds.</summary>
public sealed record SetLogo(string? PngBase64, bool Dark = false) : IRequest<TenantBranding>;

/// <summary>Contract 1.51 (B-43): a theme for the people of some groups. Deleted groups are left out of <c>groups</c>.</summary>
public sealed record ThemeDto(Guid Id, string Name, string AccentColor, IReadOnlyList<ThemeGroupDto> Groups, bool HasLogo, bool HasDarkLogo, int LogoVersion);

public sealed record ThemeGroupDto(Guid Id, string DisplayName);

public sealed record ListThemes : IRequest<IReadOnlyList<ThemeDto>>;

/// <summary>Id null = a new theme.</summary>
public sealed record SaveTheme(Guid? Id, string? Name, string? AccentColor, IReadOnlyList<Guid>? GroupIds) : IRequest<ThemeDto>;

public sealed record DeleteTheme(Guid Id) : IRequest<Unit>;

public sealed record OrderThemes(IReadOnlyList<Guid>? Ids) : IRequest<IReadOnlyList<ThemeDto>>;

public sealed record SetThemeLogo(Guid Id, string? PngBase64, bool Dark) : IRequest<ThemeDto>;

public sealed record GetMyTheme : IRequest<PersonTheme>;

public sealed class ThemeHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, Themes themes)
    : IRequestHandler<ListThemes, IReadOnlyList<ThemeDto>>, IRequestHandler<SaveTheme, ThemeDto>, IRequestHandler<DeleteTheme, Unit>,
      IRequestHandler<OrderThemes, IReadOnlyList<ThemeDto>>, IRequestHandler<SetThemeLogo, ThemeDto>, IRequestHandler<GetMyTheme, PersonTheme>
{
    public async Task<IReadOnlyList<ThemeDto>> Handle(ListThemes r, CancellationToken ct)
    {
        var rows = await db.TenantThemes.AsNoTracking().OrderBy(x => x.Position).ThenBy(x => x.Id).ToListAsync(ct);
        var ids = rows.SelectMany(x => x.GroupIds).Distinct().ToList();
        var names = await db.Groups.AsNoTracking().Where(g => ids.Contains(g.Id)).ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        return [.. rows.Select(x => new ThemeDto(x.Id, x.Name, x.AccentColor,
            [.. x.GroupIds.Where(names.ContainsKey).Select(g => new ThemeGroupDto(g, names[g]))], x.HasLogo, x.HasDarkLogo, x.LogoVersion))];
    }

    public async Task<ThemeDto> Handle(SaveTheme r, CancellationToken ct) =>
        await OneAsync((await writer.SaveThemeAsync(me.TenantId, r.Id, r.Name, r.AccentColor, r.GroupIds, me.Actor, ct)).Id, ct);

    public async Task<Unit> Handle(DeleteTheme r, CancellationToken ct)
    {
        await writer.DeleteThemeAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<ThemeDto>> Handle(OrderThemes r, CancellationToken ct)
    {
        await writer.OrderThemesAsync(me.TenantId, r.Ids ?? [], me.Actor, ct);
        return await Handle(new ListThemes(), ct);
    }

    public async Task<ThemeDto> Handle(SetThemeLogo r, CancellationToken ct) =>
        await OneAsync((await writer.SetThemeLogoAsync(me.TenantId, r.Id, BrandingHandlers.Png(r.PngBase64), r.Dark, me.Actor, ct)).Id, ct);

    public Task<PersonTheme> Handle(GetMyTheme r, CancellationToken ct) => themes.ForUserAsync(me.TenantId, me.UserId, ct);

    private async Task<ThemeDto> OneAsync(Guid id, CancellationToken ct) => (await Handle(new ListThemes(), ct)).First(x => x.Id == id);
}

public sealed record PlatformResourceDto(Guid Id, string Identifier, string Name, string Owner, string? EventEndpoint, bool EventsEnabled, int Clients);

public sealed record ListPlatformResources : IRequest<IReadOnlyList<PlatformResourceDto>>;

/// <summary>
/// Whether a product gets its security events. Contract 1.70 (docs/00 D151, BUG-182): State is IDLE (none yet), OK, or FAILING (an event made after the
/// last delivery was refused or could not be delivered, or waits longer than <see cref="PlatformHandlers.EventsLate"/>).
/// </summary>
public sealed record EventHealthDto(Guid ResourceId, string Identifier, string Name, int Pending, int Failed, int DeliveredLastHour,
    DateTimeOffset? OldestPendingAt, string? LastError, string State, DateTimeOffset? LastDeliveredAt);

public sealed record GetEventHealth : IRequest<IReadOnlyList<EventHealthDto>>;

/// <summary>
/// Contract 1.65 (docs/00 D144, BUG-164): whether BlueID's own mail leaves the server. State: IDLE (nothing was ever queued), OK, or FAILING. The
/// numbers cover seven days; addresses are taken out of LastError. Contract 1.82: Returned counts mails their receivers sent back, no longer in Sent.
/// </summary>
public sealed record MailHealthDto(string State, int Pending, int Failed, int Sent, DateTimeOffset? LastSentAt, DateTimeOffset? OldestPendingAt, string? LastError, int Returned);

public sealed record GetMailHealth : IRequest<MailHealthDto>;

/// <summary>
/// Contract 1.71 (docs/00 D153, BUG-185): when the database was last backed up, as noted by scripts/ops/backup.sh. State: NONE (never), OK, LATE (longer
/// ago than LateAfterHours) or OFF (BID_BACKUP_LATE_HOURS=0: backups are watched elsewhere).
/// </summary>
/// <param name="OffsiteState">The same for copies on another machine (backup-offsite.sh, contract 1.81): NONE = none is known.</param>
/// <param name="LastOffsiteAt">When the newest backup that arrived there was taken.</param>
public sealed record BackupHealthDto(string State, DateTimeOffset? LastBackupAt, int LateAfterHours, string OffsiteState, DateTimeOffset? LastOffsiteAt);

public sealed record GetBackupHealth : IRequest<BackupHealthDto>;

/// <summary>Late: no good pass for three hours. LastError: the kind of the last error, kept after the loop works again.</summary>
public sealed record BackgroundJobDto(string Name, bool Late, DateTimeOffset? LastOkAt, DateTimeOffset? LastErrorAt, string? LastError);

/// <summary>
/// Contract 1.74 (docs/00 D156, BUG-189): is the background work (mail, events, clean-up, reminders …) being done. State: OK, FAILING (a loop is late)
/// or STOPPED (no process has run it for five minutes).
/// </summary>
public sealed record BackgroundHealthDto(string State, DateTimeOffset? LastSeenAt, IReadOnlyList<BackgroundJobDto> Jobs);

public sealed record GetBackgroundHealth : IRequest<BackgroundHealthDto>;

/// <summary>
/// Contract 1.76 (docs/00 D158, BUG-195): the space left on the disk of the server that answers. State: OK, LOW (free some before PostgreSQL stops) or
/// UNKNOWN (it could not be read).
/// </summary>
public sealed record DiskHealthDto(string State, long? FreeBytes, long? TotalBytes);

public sealed record GetDiskHealth : IRequest<DiskHealthDto>;

/// <summary>
/// Contract 1.77 (docs/00 D159, BUG-196): the daily walk over the hash chain of the audit log. State: NONE (not walked yet), OK, or BROKEN (Broken: ids
/// of audit rows that were changed, or that follow a removed one, and that no operator has acknowledged).
/// </summary>
public sealed record AuditHealthDto(string State, DateTimeOffset? CheckedAt, long Rows, IReadOnlyList<long> Broken);

public sealed record GetAuditHealth : IRequest<AuditHealthDto>;

/// <summary>The operator has looked into these rows; the audit log itself says who.</summary>
public sealed record AcknowledgeAuditBreaks(IReadOnlyList<long>? Rows) : IRequest<AuditHealthDto>;

public sealed record SigningKeyDto(string Kid, string Algorithm, string Status, DateTimeOffset CreatedAt, DateTimeOffset? ActivatedAt, DateTimeOffset? RetireAt,
    bool CanBecomeActive);

public sealed record ListSigningKeys : IRequest<IReadOnlyList<SigningKeyDto>>;

/// <summary>Promotes the NEXT key of an algorithm now (it must have been published for 48 hours).</summary>
public sealed record RotateSigningKey(string Algorithm) : IRequest<IReadOnlyList<SigningKeyDto>>;

public sealed class BrandingHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetBranding, TenantBranding>, IRequestHandler<SetBranding, TenantBranding>, IRequestHandler<SetLogo, TenantBranding>,
      IRequestHandler<SetBackground, TenantBranding>
{
    public async Task<TenantBranding> Handle(GetBranding r, CancellationToken ct) =>
        TenantBranding.Parse(await db.Tenants.AsNoTracking().Where(t => t.Id == me.TenantId).Select(t => t.Branding).FirstAsync(ct));

    public Task<TenantBranding> Handle(SetBranding r, CancellationToken ct) =>
        writer.SetBrandingAsync(me.TenantId, r.DisplayName, r.AccentColor, r.SignInMessage, me.Actor, ct, r.TermsUrl, r.PrivacyUrl, r.Localized);

    public Task<TenantBranding> Handle(SetBackground r, CancellationToken ct)
    {
        byte[]? image = null;
        if (r.ImageBase64 is { } b64)
        {
            if (b64.Length > (DirectoryWriter.BackgroundMaxBytes * 4 / 3) + 8)
            {
                throw new ValidationFailedException([new FieldError("background", "branding_background_invalid")]);
            }

            try
            {
                image = Convert.FromBase64String(b64);
            }
            catch (FormatException)
            {
                throw new ValidationFailedException([new FieldError("background", "branding_background_invalid")]);
            }
        }

        return writer.SetBackgroundAsync(me.TenantId, image, me.Actor, ct);
    }

    public Task<TenantBranding> Handle(SetLogo r, CancellationToken ct) => writer.SetLogoAsync(me.TenantId, Png(r.PngBase64), me.Actor, ct, r.Dark);

    internal static byte[]? Png(string? base64)
    {
        byte[]? png = null;
        if (base64 is { } b64)
        {
            if (b64.Length > (DirectoryWriter.LogoMaxBytes * 4 / 3) + 8)
            {
                throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
            }

            try
            {
                png = Convert.FromBase64String(b64);
            }
            catch (FormatException)
            {
                throw new ValidationFailedException([new FieldError("logo", "branding_logo_invalid")]);
            }
        }

        return png;
    }
}

public sealed partial class PlatformHandlers(BlueIdDbContext db, ICurrentUser me, KeyRing ring, AuditWriter audit, TimeProvider clock,
    Microsoft.Extensions.Configuration.IConfiguration config, Monitoring.DiskSpace disk)
    : IRequestHandler<ListPlatformResources, IReadOnlyList<PlatformResourceDto>>, IRequestHandler<GetEventHealth, IReadOnlyList<EventHealthDto>>,
      IRequestHandler<GetMailHealth, MailHealthDto>, IRequestHandler<GetBackupHealth, BackupHealthDto>,
      IRequestHandler<GetBackgroundHealth, BackgroundHealthDto>, IRequestHandler<GetDiskHealth, DiskHealthDto>,
      IRequestHandler<GetAuditHealth, AuditHealthDto>, IRequestHandler<AcknowledgeAuditBreaks, AuditHealthDto>,
      IRequestHandler<ListSigningKeys, IReadOnlyList<SigningKeyDto>>, IRequestHandler<RotateSigningKey, IReadOnlyList<SigningKeyDto>>
{
    /// <summary>So many messages in a row that did not leave: the server is at fault, not one recipient.</summary>
    private const int FailuresInARow = 3;

    /// <summary>A message nobody even tried to send for this long: no process with the mail role is running.</summary>
    private static readonly TimeSpan Untouched = TimeSpan.FromMinutes(10);

    public async Task<IReadOnlyList<PlatformResourceDto>> Handle(ListPlatformResources r, CancellationToken ct) =>
        await (from res in db.ApiResources.IgnoreQueryFilters()
               join t in db.Tenants.IgnoreQueryFilters() on res.TenantId equals t.Id
               where res.DeletedAt == null
               orderby res.Identifier
               select new PlatformResourceDto(res.Id, res.Identifier, res.Name, t.Name, res.EventEndpoint, res.EventsEnabled,
                   db.ClientApplications.IgnoreQueryFilters().Count(a => a.ResourceId == res.Id && a.DeletedAt == null))).AsNoTracking().ToListAsync(ct);

    /// <summary>An event is delivered in seconds; one still waiting after this is not getting through.</summary>
    public static readonly TimeSpan EventsLate = TimeSpan.FromMinutes(15);

    public async Task<IReadOnlyList<EventHealthDto>> Handle(GetEventHealth r, CancellationToken ct)
    {
        var hourAgo = clock.GetUtcNow().AddHours(-1);
        var resources = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => x.DeletedAt == null && x.EventsEnabled).OrderBy(x => x.Identifier).ToListAsync(ct);
        var list = new List<EventHealthDto>();
        foreach (var res in resources)
        {
            var d = db.EventDeliveries.AsNoTracking().Where(x => x.ResourceId == res.Id);
            var last = await d.Where(x => x.Status == DeliveryStatus.Delivered).MaxAsync(x => x.DeliveredAt, ct);
            var oldest = await d.Where(x => x.Status == DeliveryStatus.Pending).MinAsync(x => (DateTimeOffset?)x.CreatedAt, ct);
            var refused = await d.AnyAsync(x => x.Status == DeliveryStatus.Failed && (last == null || x.CreatedAt > last), ct);
            var state = refused || oldest < clock.GetUtcNow() - EventsLate ? "FAILING" : last is null && oldest is null ? "IDLE" : "OK";
            list.Add(new EventHealthDto(res.Id, res.Identifier, res.Name,
                await d.CountAsync(x => x.Status == DeliveryStatus.Pending, ct),
                await d.CountAsync(x => x.Status == DeliveryStatus.Failed, ct),
                await d.CountAsync(x => x.Status == DeliveryStatus.Delivered && x.DeliveredAt >= hourAgo, ct),
                oldest,
                await d.Where(x => x.LastError != null).OrderByDescending(x => x.Id).Select(x => x.LastError).FirstOrDefaultAsync(ct), state, last));
        }

        return list;
    }

    public async Task<MailHealthDto> Handle(GetMailHealth r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var weekAgo = now.AddDays(-7);
        var mail = db.MailMessages.AsNoTracking();
        // A returned mail did leave: the mail server works, its receiver did not want it.
        var left = mail.Where(m => m.Status == MailStatus.Sent || m.Status == MailStatus.Returned);
        var last = await left.OrderByDescending(m => m.Id).Select(m => new { m.Id, m.SentAt }).FirstOrDefaultAsync(ct);
        var lastId = last?.Id ?? 0;
        var failuresSince = await mail.CountAsync(m => m.Id > lastId && m.LastError != null, ct);
        var oldest = await mail.Where(m => m.Status == MailStatus.Pending).OrderBy(m => m.CreatedAt).Select(m => (DateTimeOffset?)m.CreatedAt).FirstOrDefaultAsync(ct);
        var before = now - Untouched;
        var untouched = await mail.AnyAsync(m => m.Status == MailStatus.Pending && m.Attempts == 0 && m.NextAttemptAt < before, ct);
        var error = await mail.Where(m => m.LastError != null && m.CreatedAt >= weekAgo).OrderByDescending(m => m.Id).Select(m => m.LastError).FirstOrDefaultAsync(ct);
        // Several people's mail coming back in a row is not about one wrong address: receivers refuse this sender.
        var latest = await left.OrderByDescending(m => m.Id).Take(FailuresInARow).Select(m => new { m.Status, m.ToAddress }).ToListAsync(ct);
        var refused = latest.Where(m => m.Status == MailStatus.Returned).Select(m => m.ToAddress).Distinct(StringComparer.OrdinalIgnoreCase).Count() == FailuresInARow;
        var failing = untouched || refused || failuresSince >= (last is null ? 1 : FailuresInARow);
        return new MailHealthDto(failing ? "FAILING" : last is null && oldest is null ? "IDLE" : "OK",
            await mail.CountAsync(m => m.Status == MailStatus.Pending, ct),
            await mail.CountAsync(m => m.Status == MailStatus.Failed && m.CreatedAt >= weekAgo, ct),
            await mail.CountAsync(m => m.Status == MailStatus.Sent && m.CreatedAt >= weekAgo, ct),
            last?.SentAt, oldest, error is null ? null : Address().Replace(error, "…"),
            await mail.CountAsync(m => m.Status == MailStatus.Returned && m.CreatedAt >= weekAgo, ct));
    }

    public async Task<BackgroundHealthDto> Handle(GetBackgroundHealth r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.BackgroundJobs.AsNoTracking().ToDictionaryAsync(j => j.Name, ct);
        var seen = rows.GetValueOrDefault(Monitoring.JobHealth.Process)?.LastOkAt;
        var late = now - Monitoring.JobHealth.LateAfter;
        var jobs = Monitoring.JobHealth.Names.Select(n => rows.GetValueOrDefault(n)).OfType<BackgroundJob>()
            .Select(j => new BackgroundJobDto(j.Name, j.StartedAt < late && (j.LastOkAt is null || j.LastOkAt < late), j.LastOkAt, j.LastErrorAt, j.LastError)).ToList();
        var state = seen is null || seen < now - Monitoring.JobHealth.StoppedAfter ? "STOPPED" : jobs.Any(j => j.Late) ? "FAILING" : "OK";
        return new BackgroundHealthDto(state, seen, jobs);
    }

    /// <summary>A daily backup may take its time; one that is missed shows within hours.</summary>
    private const int BackupLateHours = 26;

    public Task<DiskHealthDto> Handle(GetDiskHealth r, CancellationToken ct) =>
        Task.FromResult(disk.Now() is { } s ? new DiskHealthDto(Monitoring.DiskSpace.IsLow(s) ? "LOW" : "OK", s.FreeBytes, s.TotalBytes) : new DiskHealthDto("UNKNOWN", null, null));

    public async Task<AuditHealthDto> Handle(GetAuditHealth r, CancellationToken ct)
    {
        var c = await db.AuditChainChecks.AsNoTracking().FirstOrDefaultAsync(ct);
        return c?.CheckedAt is null ? new AuditHealthDto("NONE", null, 0, []) : new AuditHealthDto(c.Broken.Length > 0 ? "BROKEN" : "OK", c.CheckedAt, c.Rows, c.Broken);
    }

    public async Task<AuditHealthDto> Handle(AcknowledgeAuditBreaks r, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var c = await db.AuditChainChecks.FromSql($"SELECT * FROM audit.chain_checks FOR UPDATE").FirstOrDefaultAsync(ct);
        var rows = (r.Rows ?? []).Distinct().Order().ToArray();
        if (c is null || rows.Length == 0 || rows.Except(c.Broken).Any())
        {
            throw new ValidationFailedException([new FieldError("rows", "audit_rows_not_broken")]);
        }

        c.Broken = [.. c.Broken.Except(rows)];
        c.Acknowledged = [.. c.Acknowledged.Union(rows).Order()];
        await db.SaveChangesAsync(ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("platform.audit_breaks_acknowledged", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "audit_chain",
            null, null, new { rows }), ct);
        await tx.CommitAsync(ct);
        return await Handle(new GetAuditHealth(), ct);
    }

    /// <summary>What backup.sh writes as the comment of the database. pg_dump leaves it out, so a restored copy starts as "never backed up".</summary>
    private const string BackupMark = "blueid-backup ";

    /// <summary>What backup-offsite.sh sets on the database (docs/00 D163). Not in a dump either, and older versions of BlueID do not look at it.</summary>
    private const string OffsiteMark = "blueid.offsite_backup=";

    public async Task<BackupHealthDto> Handle(GetBackupHealth r, CancellationToken ct)
    {
        var late = int.TryParse(config["BID_BACKUP_LATE_HOURS"], out var h) && h is >= 0 and <= 24 * 366 ? h : BackupLateHours;
        var note = await db.Database.SqlQuery<string?>(
            $"SELECT shobj_description(oid, 'pg_database') AS \"Value\" FROM pg_database WHERE datname = current_database()").SingleAsync(ct);
        // Read from the catalogue, not with current_setting: a pooled connection keeps the value it started with.
        var offsite = await db.Database.SqlQuery<string?>($"""
            SELECT (SELECT substr(c, length({OffsiteMark}) + 1) FROM pg_db_role_setting s CROSS JOIN unnest(s.setconfig) c
                    WHERE s.setrole = 0 AND s.setdatabase = d.oid AND starts_with(c, {OffsiteMark})) AS "Value"
            FROM pg_database d WHERE d.datname = current_database()
            """).SingleAsync(ct);
        var last = Time(note is not null && note.StartsWith(BackupMark, StringComparison.Ordinal) ? note[BackupMark.Length..] : null);
        var lastOffsite = Time(offsite);
        return new BackupHealthDto(State(last), last, late, State(lastOffsite), lastOffsite);

        string State(DateTimeOffset? at) => late == 0 ? "OFF" : at is null ? "NONE" : at < clock.GetUtcNow().AddHours(-late) ? "LATE" : "OK";
        static DateTimeOffset? Time(string? text) => DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var at) ? at : null;
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"[^\s<>""'(),;:]+@[^\s<>""'(),;:]+")]
    private static partial System.Text.RegularExpressions.Regex Address();

    public async Task<IReadOnlyList<SigningKeyDto>> Handle(ListSigningKeys r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.SigningKeys.AsNoTracking().Where(k => k.Status != SigningKeyStatus.Retired).OrderBy(k => k.Algorithm).ThenBy(k => k.CreatedAt).ToListAsync(ct);
        return rows.Select(k => new SigningKeyDto(k.Kid, k.Algorithm, EnumConversions.ToUpperName(k.Status), k.CreatedAt, k.ActivatedAt, k.RetireAt,
            k.Status == SigningKeyStatus.Next && k.CreatedAt + KeyRing.PublishBeforeUse <= now)).ToList();
    }

    public async Task<IReadOnlyList<SigningKeyDto>> Handle(RotateSigningKey r, CancellationToken ct)
    {
        if (!KeyRing.Algorithms.Contains(r.Algorithm, StringComparer.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("algorithm", "signing_algorithm_unsupported")]);
        }

        var before = ring.ActiveOf(r.Algorithm).Kid;
        await ring.RotateNowAsync(r.Algorithm, ct);
        var after = ring.ActiveOf(r.Algorithm).Kid;
        if (after == before)
        {
            throw AppException.Conflict("key_not_published_long_enough");
        }

        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("platform.signing_key_rotated", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "signing_key",
            after, new { kid = before }, new { kid = after, r.Algorithm }), ct);
        return await Handle(new ListSigningKeys(), ct);
    }
}
