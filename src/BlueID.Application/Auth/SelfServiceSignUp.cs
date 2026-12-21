using System.Security.Cryptography;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

/// <summary>
/// Self-service sign-up (contract 1.42, docs/00 D113, docs/13 row 15f). A person types an address; when it is in a domain whose tenant lets
/// people of that domain sign up, and no account or address has it yet, a single-use link (256-bit token, only its SHA-256 stored, one hour)
/// goes to that very address. The page answers the same in the same time whatever happened. Opening the link, the person chooses a name and
/// a password (the tenant's password policy); the account is a local member — no licence, no role — and joins the policy's groups. No
/// session is created: the person then signs in like anyone else (second factor enrolment, conditional access).
/// </summary>
public sealed class SelfServiceSignUp(
    BlueIdDbContext db, BidSettings settings, MailQueue mail, IDirectoryWriter writer, PolicyReader policies, PrivilegedGroups privileged, TimeProvider clock)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);
    private const int PerHour = 3;

    /// <summary>Whether any tenant takes sign-ups (the sign-in page shows its link only then).</summary>
    public Task<bool> AnyOpenAsync(CancellationToken ct) =>
        db.SelfServiceSignUpPolicies.IgnoreQueryFilters().AnyAsync(p => p.Enabled && p.DeletedAt == null, ct);

    public async Task RequestAsync(string address, string language, CancellationToken ct)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            await RequestCoreAsync(address, language, ct);
        }
        finally
        {
            var left = SignInService.MinimumDuration - System.Diagnostics.Stopwatch.GetElapsedTime(started);
            if (left > TimeSpan.Zero)
            {
                await Task.Delay(left, CancellationToken.None);
            }
        }
    }

    private async Task RequestCoreAsync(string address, string language, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(address, out var email))
        {
            return;
        }

        var tenant = await OpenTenantAsync(email, ct);
        if (tenant is null || await AddressTakenAsync(email, ct))
        {
            return;
        }

        var now = clock.GetUtcNow();
        if (await db.SignUpRequests.IgnoreQueryFilters().CountAsync(r => r.Email == email && r.CreatedAt > now.AddHours(-1), ct) >= PerHour)
        {
            return;
        }

        var token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // One live link per address: the newest one counts.
        await db.SignUpRequests.IgnoreQueryFilters().Where(r => r.Email == email && r.UsedAt == null && r.ExpiresAt > now)
            .ExecuteUpdateAsync(r => r.SetProperty(x => x.ExpiresAt, now), ct);
        db.SignUpRequests.Add(new SignUpRequest
        {
            TenantId = tenant.Id,
            Email = email,
            TokenHash = Hash(token),
            CreatedAt = now,
            ExpiresAt = now + Lifetime,
        });
        await db.SaveChangesAsync(ct);
        await mail.EnqueueAsync(tenant.Id, null, "signup_link", email, language, new Dictionary<string, object?>
        {
            ["link"] = settings.Issuer + "/signup/complete?token=" + token,
            ["minutes"] = (int)Lifetime.TotalMinutes,
            ["tenant"] = tenant.Name,
            ["account"] = email,
        }, ct);
        await tx.CommitAsync(ct);
    }

    /// <summary>A live sign-up behind the token and its tenant, or null (unknown, used, expired, policy changed since, address taken since).</summary>
    public async Task<(SignUpRequest Request, Tenant Tenant)?> InspectAsync(string? token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100)
        {
            return null;
        }

        var hash = Hash(token);
        var now = clock.GetUtcNow();
        var row = await db.SignUpRequests.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(r => r.TokenHash == hash && r.UsedAt == null && r.ExpiresAt > now && r.DeletedAt == null, ct);
        if (row is null)
        {
            return null;
        }

        // A link already mailed is checked again: the organisation may have closed sign-up or federated the domain since.
        var tenant = await OpenTenantAsync(row.Email, ct);
        return tenant is null || tenant.Id != row.TenantId || await AddressTakenAsync(row.Email, ct) ? null : (row, tenant);
    }

    /// <summary>Creates the account; field errors (name, password) and <c>signup_link_invalid</c> come back as exceptions.</summary>
    public async Task<User> CompleteAsync(string token, string displayName, string password, string? ip, string? userAgent, CancellationToken ct)
    {
        var found = await InspectAsync(token, ct) ?? throw AppException.Unprocessable("signup_link_invalid");
        var (request, tenant) = found;
        var policy = await policies.SelfServiceSignUpAsync(tenant.Id, ct);
        // Groups that became dynamic, synchronised, deleted or privileged since the policy was saved are left out, never forced.
        var candidates = await db.Groups.IgnoreQueryFilters()
            .Where(g => g.TenantId == tenant.Id && policy.GroupIds.Contains(g.Id) && g.DeletedAt == null && g.Membership == GroupMembership.Assigned &&
                        g.Source == UserSource.Local)
            .Select(g => g.Id).ToListAsync(ct);
        var groups = new List<Guid>();
        foreach (var id in candidates)
        {
            if (!await privileged.IsPrivilegedAsync(tenant.Id, id, ct))
            {
                groups.Add(id);
            }
        }

        var userId = Guid.CreateVersion7();
        var actor = new Actor(userId, request.Email, ip, userAgent, "self_signup");
        return await writer.SignUpUserAsync(tenant.Id, request.Id, new NewUser(request.Email, displayName, Password: password, Id: userId), groups, actor, ct);
    }

    /// <summary>The tenant that takes sign-ups for the address's domain, or null.</summary>
    private async Task<Tenant?> OpenTenantAsync(string email, CancellationToken ct)
    {
        var domain = Identifiers.DomainOf(email);
        var owner = await db.Domains.IgnoreQueryFilters().AsNoTracking()
            .Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null && d.FederationId == null)
            .Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct);
        if (owner is not { } tenantId)
        {
            return null;
        }

        var policy = await policies.SelfServiceSignUpAsync(tenantId, ct);
        if (!policy.Enabled || !policy.Domains.Contains(domain))
        {
            return null;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct);
        return tenant is { Status: TenantStatus.Active or TenantStatus.Trial } && tenant.Type != TenantType.Platform ? tenant : null;
    }

    private async Task<bool> AddressTakenAsync(string email, CancellationToken ct) =>
        await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == email, ct) ||
        await db.UserAddresses.IgnoreQueryFilters().AnyAsync(a => a.Address == email && a.DeletedAt == null, ct);

    private static byte[] Hash(string token) => SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token));
}
