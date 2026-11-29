using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;

namespace BlueID.Application.Features.Policies;

public sealed record PasswordPolicyDto(int MinLength, int RequireClasses, bool BlocklistEnabled, int? MaxAgeDays, int History)
{
    public static PasswordPolicyDto From(PasswordPolicy p) => new(p.MinLength, p.RequireClasses, p.BlocklistEnabled, p.MaxAgeDays, p.History);
}

/// <param name="PasskeyAttestation">none | packed.</param>
/// <param name="AllowedAaguids">Authenticator models that may be registered (packed attestation only); empty = any.</param>
public sealed record MfaPolicyDto(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string PasskeyAttestation, bool AppPasswordsAllowed,
    IReadOnlyList<Guid> AllowedAaguids)
{
    public static MfaPolicyDto From(MfaPolicy p) =>
        new(p.Required, p.EmailOtpAllowed, p.RememberDeviceDays, EnumConversions.ToUpperName(p.PasskeyAttestation).ToLowerInvariant(), p.AppPasswordsAllowed,
            p.AllowedAaguids);
}

public sealed record GetPasswordPolicy : IRequest<PasswordPolicyDto>;

public sealed class GetPasswordPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetPasswordPolicy, PasswordPolicyDto>
{
    public async Task<PasswordPolicyDto> Handle(GetPasswordPolicy r, CancellationToken ct) => PasswordPolicyDto.From(await policies.PasswordAsync(me.TenantId, ct));
}

public sealed record SetPasswordPolicy(int MinLength, int RequireClasses, bool BlocklistEnabled, int? MaxAgeDays, int History) : IRequest<PasswordPolicyDto>;

public sealed class SetPasswordPolicyHandler(IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<SetPasswordPolicy, PasswordPolicyDto>
{
    public async Task<PasswordPolicyDto> Handle(SetPasswordPolicy r, CancellationToken ct) =>
        PasswordPolicyDto.From(await writer.SetPasswordPolicyAsync(me.TenantId, new PasswordPolicy
        {
            MinLength = r.MinLength, RequireClasses = r.RequireClasses, BlocklistEnabled = r.BlocklistEnabled, MaxAgeDays = r.MaxAgeDays, History = r.History,
        }, me.Actor, ct));
}

public sealed record GetMfaPolicy : IRequest<MfaPolicyDto>;

public sealed class GetMfaPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetMfaPolicy, MfaPolicyDto>
{
    public async Task<MfaPolicyDto> Handle(GetMfaPolicy r, CancellationToken ct) => MfaPolicyDto.From(await policies.MfaAsync(me.TenantId, ct));
}

/// <summary>AppPasswordsAllowed (contract 1.4) and AllowedAaguids (1.13) are optional: left out = unchanged.</summary>
public sealed record SetMfaPolicy(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string? PasskeyAttestation, bool? AppPasswordsAllowed = null,
    IReadOnlyList<Guid>? AllowedAaguids = null) : IRequest<MfaPolicyDto>;

public sealed class SetMfaPolicyHandler(IDirectoryWriter writer, ICurrentUser me, PolicyReader policies) : IRequestHandler<SetMfaPolicy, MfaPolicyDto>
{
    public async Task<MfaPolicyDto> Handle(SetMfaPolicy r, CancellationToken ct)
    {
        var attestation = (r.PasskeyAttestation ?? "none") switch
        {
            "none" => PasskeyAttestation.None,
            "packed" => PasskeyAttestation.Packed,
            _ => throw new Common.ValidationFailedException([new Common.FieldError("passkeyAttestation", "policy_value_invalid")]),
        };
        var current = await policies.MfaAsync(me.TenantId, ct);
        return MfaPolicyDto.From(await writer.SetMfaPolicyAsync(me.TenantId, new MfaPolicy
        {
            Required = r.Required, EmailOtpAllowed = r.EmailOtpAllowed, RememberDeviceDays = r.RememberDeviceDays, PasskeyAttestation = attestation,
            AppPasswordsAllowed = r.AppPasswordsAllowed ?? current.AppPasswordsAllowed,
            AllowedAaguids = [.. r.AllowedAaguids ?? current.AllowedAaguids],
        }, me.Actor, ct));
    }
}

/// <summary>Token lifetimes of the tenant (docs/05 5.4): null = the default (15 minutes, 14 days).</summary>
public sealed record TokenPolicyDto(int? AccessTokenMinutes, int? RefreshTokenDays, int DefaultAccessTokenMinutes, int DefaultRefreshTokenDays)
{
    public static TokenPolicyDto From(TokenPolicy p) => new(p.AccessTokenMinutes, p.RefreshTokenDays,
        (int)BlueID.Application.OAuth.TokenLifetimes.DefaultAccess.TotalMinutes, (int)BlueID.Application.OAuth.TokenLifetimes.DefaultRefresh.TotalDays);
}

public sealed record GetTokenPolicy : IRequest<TokenPolicyDto>;

public sealed class GetTokenPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetTokenPolicy, TokenPolicyDto>
{
    public async Task<TokenPolicyDto> Handle(GetTokenPolicy r, CancellationToken ct) => TokenPolicyDto.From(await policies.TokenAsync(me.TenantId, ct));
}

public sealed record SetTokenPolicy(int? AccessTokenMinutes, int? RefreshTokenDays) : IRequest<TokenPolicyDto>;

public sealed class SetTokenPolicyHandler(IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<SetTokenPolicy, TokenPolicyDto>
{
    public async Task<TokenPolicyDto> Handle(SetTokenPolicy r, CancellationToken ct) =>
        TokenPolicyDto.From(await writer.SetTokenPolicyAsync(me.TenantId, r.AccessTokenMinutes, r.RefreshTokenDays, me.Actor, ct));
}
