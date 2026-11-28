using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    Task AddAppPasswordAsync(Guid tenantId, AppPassword row, Actor actor, CancellationToken ct);

    /// <summary>Revokes one app password and tells its product (user.credentials_changed, kind = app_password_revoked).</summary>
    Task RevokeAppPasswordAsync(Guid tenantId, Guid userId, Guid appPasswordId, Actor actor, CancellationToken ct);

    /// <summary>A product holds the person's data for legal reasons until <paramref name="until"/> (null lifts it).</summary>
    Task SetLegalHoldAsync(Guid tenantId, Guid userId, DateTimeOffset? until, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task AddAppPasswordAsync(Guid tenantId, AppPassword row, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, row.UserId, ct);
        await InTransactionAsync(async () =>
        {
            db.AppPasswords.Add(row);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.app_password_created", "user", row.UserId, null, new { appPasswordId = row.Id, row.Name, row.ResourceId }), ct);
            return true;
        }, ct);
    }

    public async Task RevokeAppPasswordAsync(Guid tenantId, Guid userId, Guid appPasswordId, Actor actor, CancellationToken ct)
    {
        var row = await db.AppPasswords.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(a => a.Id == appPasswordId && a.UserId == userId && a.TenantId == tenantId && a.RevokedAt == null && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("app_password_not_found");
        await InTransactionAsync(async () =>
        {
            row.RevokedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "app_password_revoked", appPasswordId }, ct, "user.credentials_changed",
                row.ResourceId);
            await audit.WriteAsync(Audit(actor, tenantId, "user.app_password_revoked", "user", userId, null, new { appPasswordId }), ct);
            return true;
        }, ct);
    }

    /// <summary>Within a password change: app passwords are cut too (a stolen password must not leave a working app password).</summary>
    private async Task RevokeAllAppPasswordsAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var rows = await db.AppPasswords.IgnoreQueryFilters().Where(a => a.UserId == userId && a.RevokedAt == null && a.DeletedAt == null).ToListAsync(ct);
        foreach (var row in rows)
        {
            row.RevokedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "app_password_revoked", appPasswordId = row.Id }, ct,
                "user.credentials_changed", row.ResourceId);
        }
    }

    public async Task SetLegalHoldAsync(Guid tenantId, Guid userId, DateTimeOffset? until, Actor actor, CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == tenantId, ct)
                   ?? throw AppException.NotFound("user_not_found");
        await InTransactionAsync(async () =>
        {
            var before = user.LegalHoldUntil;
            user.LegalHoldUntil = until;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.legal_hold", "user", userId, new { until = before }, new { until }), ct);
            return true;
        }, ct);
    }
}
