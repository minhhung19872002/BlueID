using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace BlueID.Application.Access;

public enum SessionAccess
{
    Allowed,
    Refused,
    /// <summary>docs/00 D119: a password change is owed; allowed for this request only, so the next one is evaluated again.</summary>
    AllowedForPasswordChange,
}

/// <summary>
/// Conditional access for BlueID's own pages after the sign-in (PROMPT 6.6 "thời lượng phiên", docs/05 5.4 "phiên trình duyệt theo
/// chính sách truy cập"): the browser session is evaluated again for the application "blueid" — at most every
/// <see cref="Interval"/> per cookie — so a sign-in frequency, a new block or a new MFA requirement reaches the portal as it reaches
/// applications at refresh (lesson 8: same rule, every way in). A refusal ends the cookie; the person signs in again.
/// </summary>
public sealed class SessionAccessCheck(BlueIdDbContext db, ConditionalAccess access, Auth.SignInService signIn, IConfiguration config)
{
    /// <summary>BID_ACCESS_RECHECK_SECONDS (default 300; tests use 0 = every request).</summary>
    public TimeSpan Interval => TimeSpan.FromSeconds(int.TryParse(config["BID_ACCESS_RECHECK_SECONDS"], out var s) && s >= 0 ? s : 300);

    /// <summary>
    /// Where a person who owes a password change (docs/00 D119) may go with their session: the password page itself, signing out, and the
    /// protocol endpoints, which evaluate the policies for their application and send the person to the password page.
    /// </summary>
    private static readonly PathString[] PasswordChangePaths = ["/password/change", "/logout", "/connect", "/saml", "/device"];

    public async Task<SessionAccess> CheckAsync(Guid userId, Guid sessionId, PathString path, string? ip, string? userAgent, CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        var session = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(s => s.Id == sessionId && s.UserId == userId, ct);
        if (user is null || session is null)
        {
            return SessionAccess.Refused;
        }

        // A support session (docs/00 D41) has a fixed end set by the platform operator's grant; the tenant's policies still apply to
        // every application it opens (authorize and refresh evaluate them), not to BlueID's own pages.
        if (session.SupportGrantId is not null)
        {
            return SessionAccess.Allowed;
        }

        var decision = await access.EvaluateAsync(new AccessContext(user, AccessApps.BlueId, ip, ClientTypes.Browser, OAuth.TokenClaims.AmrOf(session),
            session.CreatedAt), ct, riskWithoutPolicies: false);
        // docs/00 D96: terms of use are asked by the applications a policy covers (authorize, SAML, device), not by BlueID's own pages,
        // where the person reads and accepts them.
        if (decision.SatisfiedExceptTerms && !decision.PasswordChangeRequired)
        {
            return SessionAccess.Allowed;
        }

        if (decision.SatisfiedExceptTerms && PasswordChangePaths.Any(p => path.StartsWithSegments(p)))
        {
            return SessionAccess.AllowedForPasswordChange;
        }

        await signIn.LogPolicyBlockAsync(user, AccessApps.BlueId, null, ip, userAgent, decision, ct);
        return SessionAccess.Refused;
    }
}
