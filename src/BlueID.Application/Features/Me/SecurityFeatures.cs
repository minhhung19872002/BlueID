using System.Net;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.WebAuthn;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Me;

public sealed record MfaMethodDto(Guid Id, string Type, string Name, string? Email, bool IsPasskey, bool IsDefault, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt)
{
    public static MfaMethodDto From(MfaMethod m) =>
        new(m.Id, EnumConversions.ToUpperName(m.Type).ToLowerInvariant(), m.Name, m.Email, m.IsPasskey, m.IsDefault, m.CreatedAt, m.LastUsedAt);
}

/// <param name="RecentSignIn">The session is fresh enough for changes to sign-in methods (<see cref="RecentSignIn"/>).</param>
public sealed record SecurityInfoDto(
    IReadOnlyList<MfaMethodDto> Methods, int RecoveryCodesLeft, bool MfaRequired, bool EmailOtpAllowed, DateTimeOffset SignedInAt, bool RecentSignIn,
    bool AppPasswordsAllowed);

/// <summary>Recovery codes are present only when this enrolment created the person's first set (shown once).</summary>
public sealed record EnrolResult(IReadOnlyList<string>? RecoveryCodes);

/// <summary>
/// Changes to how a person signs in need a recent sign-in (30 minutes): a stolen session cookie must not be enough
/// to add the thief's authenticator or remove the owner's. Older sessions get recent_sign_in_required and the portal
/// sends the person through /login?fresh=true.
/// </summary>
public sealed class RecentSignIn(BlueIdDbContext db, ICurrentUser me, TimeProvider clock)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(30);

    public async Task<DateTimeOffset> SignedInAtAsync(CancellationToken ct) =>
        await db.Sessions.AsNoTracking().Where(s => s.Id == me.SessionId).Select(s => s.CreatedAt).FirstAsync(ct);

    public async Task RequireAsync(CancellationToken ct)
    {
        if (clock.GetUtcNow() - await SignedInAtAsync(ct) > Window)
        {
            throw new AppException(HttpStatusCode.Forbidden, "recent_sign_in_required");
        }
    }
}

public sealed record GetMySecurity : IRequest<SecurityInfoDto>;

public sealed class GetMySecurityHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, PolicyReader policies, RecentSignIn recent, TimeProvider clock)
    : IRequestHandler<GetMySecurity, SecurityInfoDto>
{
    public async Task<SecurityInfoDto> Handle(GetMySecurity r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
        var policy = await policies.MfaAsync(me.TenantId, ct);
        var at = await recent.SignedInAtAsync(ct);
        return new SecurityInfoDto((await mfa.FactorsAsync(user, ct)).Select(MfaMethodDto.From).ToList(), await mfa.RecoveryCodesLeftAsync(user.Id, ct),
            policy.Required, policy.EmailOtpAllowed, at, clock.GetUtcNow() - at <= RecentSignIn.Window, policy.AppPasswordsAllowed);
    }
}

public sealed record BeginTotp(string? Name) : IRequest<TotpEnrolment>;

public sealed class BeginTotpHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent) : IRequestHandler<BeginTotp, TotpEnrolment>
{
    public async Task<TotpEnrolment> Handle(BeginTotp r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        return await mfa.BeginTotpAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), r.Name, ct);
    }
}

public sealed record ConfirmTotp(Guid MethodId, string Code) : IRequest<EnrolResult>;

public sealed class ConfirmTotpHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent) : IRequestHandler<ConfirmTotp, EnrolResult>
{
    public async Task<EnrolResult> Handle(ConfirmTotp r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        var user = await db.Users.FirstAsync(u => u.Id == me.UserId, ct);
        return new EnrolResult(await mfa.ConfirmTotpAsync(user, r.MethodId, r.Code ?? "", me.Actor, ct));
    }
}

public sealed record BeginEmailOtp(string Email) : IRequest<Guid>;

public sealed class BeginEmailOtpHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent) : IRequestHandler<BeginEmailOtp, Guid>
{
    public async Task<Guid> Handle(BeginEmailOtp r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        return await mfa.BeginEmailAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), r.Email ?? "", ct);
    }
}

public sealed record ConfirmEmailOtp(Guid MethodId, string Code) : IRequest<EnrolResult>;

public sealed class ConfirmEmailOtpHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent) : IRequestHandler<ConfirmEmailOtp, EnrolResult>
{
    public async Task<EnrolResult> Handle(ConfirmEmailOtp r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        var user = await db.Users.FirstAsync(u => u.Id == me.UserId, ct);
        return new EnrolResult(await mfa.ConfirmEmailAsync(user, r.MethodId, r.Code ?? "", me.Actor, ct));
    }
}

public sealed record PasskeyOptions : IRequest<WebAuthnChallenge>;

public sealed class PasskeyOptionsHandler(BlueIdDbContext db, ICurrentUser me, WebAuthnService webauthn, RecentSignIn recent) : IRequestHandler<PasskeyOptions, WebAuthnChallenge>
{
    public async Task<WebAuthnChallenge> Handle(PasskeyOptions r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        return await webauthn.CreationOptionsAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), ct);
    }
}

public sealed record RegisterPasskey(string State, JsonElement Credential, string? Name) : IRequest<EnrolResult>;

public sealed class RegisterPasskeyHandler(BlueIdDbContext db, ICurrentUser me, WebAuthnService webauthn, RecentSignIn recent) : IRequestHandler<RegisterPasskey, EnrolResult>
{
    public async Task<EnrolResult> Handle(RegisterPasskey r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        var user = await db.Users.FirstAsync(u => u.Id == me.UserId, ct);
        try
        {
            return new EnrolResult(await webauthn.RegisterAsync(user, r.State ?? "", r.Credential.GetRawText(), r.Name, me.Actor, ct));
        }
        catch (WebAuthnException)
        {
            // The precise reason goes to no one: a probing client learns only that the response was refused.
            throw AppException.Unprocessable("passkey_invalid");
        }
    }
}

public sealed record RegenerateRecoveryCodes : IRequest<IReadOnlyList<string>>;

public sealed class RegenerateRecoveryCodesHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent)
    : IRequestHandler<RegenerateRecoveryCodes, IReadOnlyList<string>>
{
    public async Task<IReadOnlyList<string>> Handle(RegenerateRecoveryCodes r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        return await mfa.RegenerateRecoveryCodesAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), me.Actor, ct);
    }
}

public sealed record RemoveMyMfaMethod(Guid Id) : IRequest<Unit>;

public sealed class RemoveMyMfaMethodHandler(BlueIdDbContext db, ICurrentUser me, MfaService mfa, RecentSignIn recent) : IRequestHandler<RemoveMyMfaMethod, Unit>
{
    public async Task<Unit> Handle(RemoveMyMfaMethod r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        await mfa.RemoveAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), r.Id, me.Actor, ct);
        return Unit.Value;
    }
}

public sealed record SetMyDefaultMfaMethod(Guid Id) : IRequest<Unit>;

public sealed class SetMyDefaultMfaMethodHandler(BlueID.Application.Directory.IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<SetMyDefaultMfaMethod, Unit>
{
    public async Task<Unit> Handle(SetMyDefaultMfaMethod r, CancellationToken ct)
    {
        await writer.SetDefaultMfaMethodAsync(me.TenantId, me.UserId, r.Id, me.Actor, ct);
        return Unit.Value;
    }
}

public sealed record ListMyAppPasswords : IRequest<IReadOnlyList<AppPasswordDto>>;

public sealed record CreateMyAppPassword(Guid ResourceId, string? Name) : IRequest<NewAppPassword>;

public sealed record RevokeMyAppPassword(Guid Id) : IRequest<Unit>;

/// <summary>Products a person can create app passwords for: resources of their tenant or the platform's products.</summary>
public sealed record ListAppPasswordResources : IRequest<IReadOnlyList<AppPasswordResource>>;

public sealed record AppPasswordResource(Guid Id, string Name);

public sealed class AppPasswordHandlers(BlueIdDbContext db, ICurrentUser me, AppPasswords appPasswords, RecentSignIn recent, BlueID.Application.Directory.IDirectoryWriter writer)
    : IRequestHandler<ListMyAppPasswords, IReadOnlyList<AppPasswordDto>>, IRequestHandler<CreateMyAppPassword, NewAppPassword>,
      IRequestHandler<RevokeMyAppPassword, Unit>, IRequestHandler<ListAppPasswordResources, IReadOnlyList<AppPasswordResource>>
{
    public Task<IReadOnlyList<AppPasswordDto>> Handle(ListMyAppPasswords r, CancellationToken ct) => appPasswords.ListAsync(me.UserId, ct);

    public async Task<NewAppPassword> Handle(CreateMyAppPassword r, CancellationToken ct)
    {
        await recent.RequireAsync(ct);
        if (!(await Handle(new ListAppPasswordResources(), ct)).Any(x => x.Id == r.ResourceId))
        {
            throw AppException.NotFound("resource_not_found");
        }

        return await appPasswords.CreateAsync(await db.Users.FirstAsync(u => u.Id == me.UserId, ct), r.ResourceId, r.Name, me.Actor, ct);
    }

    public async Task<Unit> Handle(RevokeMyAppPassword r, CancellationToken ct)
    {
        await writer.RevokeAppPasswordAsync(me.TenantId, me.UserId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<AppPasswordResource>> Handle(ListAppPasswordResources r, CancellationToken ct) =>
        await (from res in db.ApiResources.IgnoreQueryFilters()
               join t in db.Tenants.IgnoreQueryFilters() on res.TenantId equals t.Id
               where res.DeletedAt == null && (res.TenantId == me.TenantId || t.Type == TenantType.Platform) && !res.Identifier.EndsWith("/directory")
               orderby res.Name
               select new AppPasswordResource(res.Id, res.Name)).ToListAsync(ct);
}
