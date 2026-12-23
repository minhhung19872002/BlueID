using System.Globalization;
using System.Security.Cryptography;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Guests;

/// <summary>A live invitation found by its link token.</summary>
public sealed record OpenInvitation(User Guest, Tenant Tenant, Guid? HomeUserId);

/// <summary>
/// Invitations and e-mail codes of guests (PROMPT 6.4): the invitation mail with a single-use link (256-bit token,
/// only its SHA-256 stored, 30 days), and the 6-digit codes guests without a BlueID account sign in with (10 minutes,
/// 5 attempts, compared in fixed time).
/// </summary>
public sealed class Invitations(BlueIdDbContext db, IDirectoryWriter writer, MailQueue mail, BidSettings settings, TimeProvider clock, GuestInvitationRules rules,
    SelfServiceGroups ownGroups)
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(10);
    public const int CodeAttempts = 5;

    /// <summary>The administrator API (permission checked by the endpoint); contract 1.26: "nobody" and the domain rule of the tenant apply.</summary>
    public async Task<User> InviteAsync(Guid tenantId, string email, string? displayName, int days, Actor actor, CancellationToken ct)
    {
        if (days is < 1 or > 730)
        {
            throw new ValidationFailedException([new FieldError("expiresInDays", "guest_expiry_invalid")]);
        }

        if (Identifiers.TryNormalizeAddress(email ?? "", out var address))
        {
            await rules.EnsureAdminMayInviteAsync(tenantId, address, ct);
        }

        return await SendAsync(tenantId, email ?? "", displayName, days, actor, ct);
    }

    /// <summary>
    /// Contract 1.26 (BlueChat R1, docs/00 D61): a person invites through a product (delegated token <c>directory.guests.invite</c>). The
    /// tenant's guest invitation policy and both organisations' cross-tenant settings decide. A live guest of this address already in the
    /// tenant is answered as it is (<c>Existing</c>, no second mail): the product needs its id, not a new invitation.
    /// Contract 1.49 (B-42): with <paramref name="groupId"/>, a group the person owns, the guest also becomes a member of it; the invitation
    /// and the membership succeed or fail together.
    /// </summary>
    public async Task<(User Guest, bool Existing)> InviteForPersonAsync(Guid tenantId, Guid inviterId, string email, string? displayName, int days, Actor actor,
        CancellationToken ct, Guid? groupId = null)
    {
        if (!Identifiers.TryNormalizeAddress(email ?? "", out var address))
        {
            throw new ValidationFailedException([new FieldError("email", "email_invalid")]);
        }

        if (days is < 1 or > 730)
        {
            throw new ValidationFailedException([new FieldError("expiresInDays", "guest_expiry_invalid")]);
        }

        if (groupId is { } own)
        {
            await ownGroups.EnsureOwnerAsync(tenantId, own, inviterId, ct);
            await ownGroups.ManageableAsync(tenantId, own, ct);
        }

        await rules.EnsurePersonMayInviteAsync(tenantId, inviterId, address, groupId is not null, ct);
        if (await db.Users.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Mail == address && u.AccountType == AccountType.Guest && u.DeletedAt == null, ct) is { } known)
        {
            await JoinAsync(tenantId, groupId, known.Id, actor, ct);
            return (known, true);
        }

        var since = clock.GetUtcNow().AddHours(-1);
        if (await db.EmailTokens.IgnoreQueryFilters().CountAsync(t => t.TenantId == tenantId && t.Purpose == EmailTokenPurpose.Invite && t.CreatedAt > since, ct) >=
            GuestInvitationRules.ProductInvitationsPerHour)
        {
            throw new AppException(System.Net.HttpStatusCode.TooManyRequests, "rate_limited");
        }

        try
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var guest = await SendAsync(tenantId, address, displayName, days, actor, ct);
            await JoinAsync(tenantId, groupId, guest.Id, actor, ct);
            await tx.CommitAsync(ct);
            return (guest, false);
        }
        catch (AppException e) when (e.Code == "guest_already_invited")
        {
            // Two products (or two clicks) invited the same address at once: the other one's guest is the answer.
            db.ChangeTracker.Clear();
            var guest = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.TenantId == tenantId && u.Mail == address &&
                u.AccountType == AccountType.Guest && u.DeletedAt == null, ct) ?? throw AppException.Conflict(e.Code);
            await JoinAsync(tenantId, groupId, guest.Id, actor, ct);
            return (guest, true);
        }
    }

    /// <summary>Into the group, when one is named; already in it is fine.</summary>
    private async Task JoinAsync(Guid tenantId, Guid? groupId, Guid guestId, Actor actor, CancellationToken ct)
    {
        if (groupId is not { } g ||
            await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == g && m.MemberUserId == guestId && m.DeletedAt == null, ct))
        {
            return;
        }

        try
        {
            await writer.AddMemberAsync(tenantId, g, guestId, null, actor, ct);
        }
        catch (AppException e) when (e.Code == "member_exists")
        {
            // Added by someone else at the same moment (only an existing guest: a new one is not visible to others yet).
        }
    }

    private async Task<User> SendAsync(Guid tenantId, string email, string? displayName, int days, Actor actor, CancellationToken ct)
    {
        var invitation = await writer.InviteGuestAsync(tenantId, email, displayName, clock.GetUtcNow().AddDays(days), actor, ct);
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
        // BUG-129: a product inviting for its person (/directory/v1, delegated token) has no actor name; the mail names the person, never the
        // organisation twice. The tenant's name is left only for invitations nobody in particular sent.
        var inviter = actor.Name;
        if (string.IsNullOrEmpty(inviter) && actor is { Type: "user", UserId: { } inviterId })
        {
            inviter = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == inviterId).Select(u => u.DisplayName).FirstOrDefaultAsync(ct);
        }

        await mail.EnqueueAsync(tenantId, invitation.Guest.Id, "guest_invitation", invitation.Guest.Mail!, invitation.Guest.Locale ?? JsonStringLocalizerFactory.Fallback,
            new Dictionary<string, object?>
            {
                ["organisation"] = tenant.Name,
                ["inviter"] = string.IsNullOrEmpty(inviter) ? tenant.Name : inviter,
                ["link"] = settings.Issuer + "/invite?token=" + invitation.Token,
                ["days"] = (int)DirectoryWriter.InvitationValidFor.TotalDays,
            }, ct);
        return invitation.Guest;
    }

    /// <summary>The pending invitation of a link, or null (unknown, used, expired, guest removed).</summary>
    public async Task<OpenInvitation?> OpenAsync(string? token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100)
        {
            return null;
        }

        var hash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token));
        var now = clock.GetUtcNow();
        var row = await db.EmailTokens.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == EmailTokenPurpose.Invite && t.UsedAt == null && t.ExpiresAt > now && t.DeletedAt == null, ct);
        var guest = row is null ? null
            : await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == row.UserId && u.DeletedAt == null && u.InvitationState == GuestStates.Pending, ct);
        if (guest is null)
        {
            return null;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == guest.TenantId, ct);
        // The invited address belongs to a BlueID account elsewhere: the invitation is redeemed with that account.
        var home = await db.UserAddresses.IgnoreQueryFilters().Where(a => a.Address == guest.Mail && a.DeletedAt == null && a.UserId != null)
            .Join(db.Users.IgnoreQueryFilters().Where(u => u.DeletedAt == null && u.AccountType == AccountType.Member), a => a.UserId, u => u.Id, (a, u) => (Guid?)u.Id)
            .FirstOrDefaultAsync(ct);
        return new OpenInvitation(guest, tenant, home);
    }

    /// <summary>Sends a sign-in code to the guest's invited address (at most 5 an hour).</summary>
    public async Task SendCodeAsync(User guest, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var recent = await db.EmailTokens.IgnoreQueryFilters().CountAsync(t => t.UserId == guest.Id && t.Purpose == EmailTokenPurpose.Otp && t.CreatedAt > now.AddHours(-1), ct);
        if (recent >= 5)
        {
            throw new AppException(System.Net.HttpStatusCode.TooManyRequests, "rate_limited");
        }

        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.EmailTokens.IgnoreQueryFilters().Where(t => t.UserId == guest.Id && t.Purpose == EmailTokenPurpose.Otp && t.UsedAt == null && t.ExpiresAt > now)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.ExpiresAt, now), ct);
        db.EmailTokens.Add(new EmailToken
        {
            TenantId = guest.TenantId,
            UserId = guest.Id,
            Purpose = EmailTokenPurpose.Otp,
            TokenHash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(guest.Id.ToString("N") + ":" + code)),
            SentTo = guest.Mail,
            CreatedAt = now,
            ExpiresAt = now + CodeLifetime,
        });
        await db.SaveChangesAsync(ct);
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == guest.TenantId, ct);
        await mail.EnqueueAsync(guest.TenantId, guest.Id, "guest_code", guest.Mail!, guest.Locale ?? JsonStringLocalizerFactory.Fallback,
            new Dictionary<string, object?> { ["code"] = code, ["organisation"] = tenant.Name, ["minutes"] = (int)CodeLifetime.TotalMinutes }, ct);
        await tx.CommitAsync(ct);
    }

    /// <summary>Spends the guest's live code when it matches; every wrong try counts, five end the code.</summary>
    public async Task<bool> VerifyCodeAsync(User guest, string? code, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var row = await db.EmailTokens.IgnoreQueryFilters()
            .Where(t => t.UserId == guest.Id && t.Purpose == EmailTokenPurpose.Otp && t.UsedAt == null && t.ExpiresAt > now && t.Attempts < CodeAttempts)
            .OrderByDescending(t => t.CreatedAt).FirstOrDefaultAsync(ct);
        if (row is null)
        {
            return false;
        }

        // Every try is counted before the comparison, and only while fewer than five were made (BUG-086): truly parallel guesses each
        // take one of the five slots; the sixth finds none, whatever it typed.
        if (await db.EmailTokens.IgnoreQueryFilters().Where(t => t.Id == row.Id && t.Attempts < CodeAttempts && t.UsedAt == null)
                .ExecuteUpdateAsync(t => t.SetProperty(x => x.Attempts, x => x.Attempts + 1), ct) != 1)
        {
            return false;
        }

        var typed = new string((code ?? "").Where(char.IsAsciiDigit).Take(6).ToArray());
        var hash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(guest.Id.ToString("N") + ":" + typed));
        if (!CryptographicOperations.FixedTimeEquals(hash, row.TokenHash))
        {
            return false;
        }

        // Exactly one use even when two tries race: the update that marks it used decides.
        return await db.EmailTokens.IgnoreQueryFilters().Where(t => t.Id == row.Id && t.UsedAt == null)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.UsedAt, now), ct) == 1;
    }

    /// <summary>Guests without a BlueID account invited with this address (accepted, in tenants that are active).</summary>
    public async Task<IReadOnlyList<User>> CodeGuestsAsync(string email, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(email ?? "", out var address))
        {
            return [];
        }

        return await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => u.Mail == address && u.AccountType == AccountType.Guest && u.HomeUserId == null && u.DeletedAt == null && u.InvitationState == GuestStates.Accepted)
            .ToListAsync(ct);
    }
}
