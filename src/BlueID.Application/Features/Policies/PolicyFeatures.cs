using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;

namespace BlueID.Application.Features.Policies;

public sealed record PasswordPolicyDto(int MinLength, int RequireClasses, bool BlocklistEnabled, int? MaxAgeDays, int History, IReadOnlyList<string>? BannedWords = null)
{
    public static PasswordPolicyDto From(PasswordPolicy p) => new(p.MinLength, p.RequireClasses, p.BlocklistEnabled, p.MaxAgeDays, p.History, p.BannedWords);
}

/// <param name="PasskeyAttestation">none | packed.</param>
/// <param name="AllowedAaguids">Authenticator models that may be registered (packed attestation only); empty = any.</param>
/// <param name="RegistrationNudgeDays">(1.40, docs/00 D92) 0 = no registration campaign; 1–14 = days a person may put it off.</param>
public sealed record MfaPolicyDto(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string PasskeyAttestation, bool AppPasswordsAllowed,
    IReadOnlyList<Guid> AllowedAaguids, int RegistrationNudgeDays = 0)
{
    public static MfaPolicyDto From(MfaPolicy p) =>
        new(p.Required, p.EmailOtpAllowed, p.RememberDeviceDays, EnumConversions.ToUpperName(p.PasskeyAttestation).ToLowerInvariant(), p.AppPasswordsAllowed,
            p.AllowedAaguids, p.RegistrationNudgeDays);
}

public sealed record GetPasswordPolicy : IRequest<PasswordPolicyDto>;

public sealed class GetPasswordPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetPasswordPolicy, PasswordPolicyDto>
{
    public async Task<PasswordPolicyDto> Handle(GetPasswordPolicy r, CancellationToken ct) => PasswordPolicyDto.From(await policies.PasswordAsync(me.TenantId, ct));
}

/// <summary>BannedWords (contract 1.40, D87): left out = unchanged (older clients), [] = none.</summary>
public sealed record SetPasswordPolicy(int MinLength, int RequireClasses, bool BlocklistEnabled, int? MaxAgeDays, int History, IReadOnlyList<string>? BannedWords = null)
    : IRequest<PasswordPolicyDto>;

public sealed class SetPasswordPolicyHandler(IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<SetPasswordPolicy, PasswordPolicyDto>
{
    public async Task<PasswordPolicyDto> Handle(SetPasswordPolicy r, CancellationToken ct) =>
        PasswordPolicyDto.From(await writer.SetPasswordPolicyAsync(me.TenantId, new PasswordPolicy
        {
            MinLength = r.MinLength, RequireClasses = r.RequireClasses, BlocklistEnabled = r.BlocklistEnabled, MaxAgeDays = r.MaxAgeDays, History = r.History,
        }, me.Actor, ct, r.BannedWords is null ? null : Auth.BannedWords.Clean(r.BannedWords)));
}

public sealed record GetMfaPolicy : IRequest<MfaPolicyDto>;

public sealed class GetMfaPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetMfaPolicy, MfaPolicyDto>
{
    public async Task<MfaPolicyDto> Handle(GetMfaPolicy r, CancellationToken ct) => MfaPolicyDto.From(await policies.MfaAsync(me.TenantId, ct));
}

/// <summary>AppPasswordsAllowed (contract 1.4), AllowedAaguids (1.13) and RegistrationNudgeDays (1.40) are optional: left out = unchanged.</summary>
public sealed record SetMfaPolicy(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string? PasskeyAttestation, bool? AppPasswordsAllowed = null,
    IReadOnlyList<Guid>? AllowedAaguids = null, int? RegistrationNudgeDays = null) : IRequest<MfaPolicyDto>;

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
            RegistrationNudgeDays = r.RegistrationNudgeDays ?? current.RegistrationNudgeDays,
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

/// <summary>
/// Contract 1.25 (B-20): self-service password reset of the tenant. <paramref name="AppliesTo"/> ALL | GROUPS (<paramref name="GroupIds"/>,
/// members at any depth); <paramref name="EmailMethods"/> where the link may go: ALTERNATE_EMAIL (the e-mail sign-in method the person
/// registered), PRIMARY_EMAIL (their own address), tried in that order; <paramref name="SecondFactor"/> IF_REGISTERED | REQUIRED.
/// </summary>
public sealed record SelfServiceResetPolicyDto(bool Enabled, string AppliesTo, IReadOnlyList<Guid> GroupIds, IReadOnlyList<string> EmailMethods, string SecondFactor)
{
    public static SelfServiceResetPolicyDto From(SelfServiceResetPolicy p) => new(p.Enabled, p.Audience == ResetAudience.Groups ? "GROUPS" : "ALL", p.GroupIds,
        [.. p.AlternateEmail ? ["ALTERNATE_EMAIL"] : Array.Empty<string>(), .. p.PrimaryEmail ? ["PRIMARY_EMAIL"] : Array.Empty<string>()],
        p.SecondFactor == ResetSecondFactor.Required ? "REQUIRED" : "IF_REGISTERED");
}

public sealed record GetSelfServiceResetPolicy : IRequest<SelfServiceResetPolicyDto>;

public sealed class GetSelfServiceResetPolicyHandler(PolicyReader policies, ICurrentUser me) : IRequestHandler<GetSelfServiceResetPolicy, SelfServiceResetPolicyDto>
{
    public async Task<SelfServiceResetPolicyDto> Handle(GetSelfServiceResetPolicy r, CancellationToken ct) =>
        SelfServiceResetPolicyDto.From(await policies.SelfServiceResetAsync(me.TenantId, ct));
}

/// <summary>The whole policy is sent; left-out fields take the defaults (ALL, both e-mail methods, IF_REGISTERED).</summary>
public sealed record SetSelfServiceResetPolicy(bool Enabled, string? AppliesTo, IReadOnlyList<Guid>? GroupIds, IReadOnlyList<string>? EmailMethods, string? SecondFactor)
    : IRequest<SelfServiceResetPolicyDto>;

public sealed class SetSelfServiceResetPolicyHandler(IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<SetSelfServiceResetPolicy, SelfServiceResetPolicyDto>
{
    public async Task<SelfServiceResetPolicyDto> Handle(SetSelfServiceResetPolicy r, CancellationToken ct)
    {
        var errors = new List<Common.FieldError>();
        var audience = (r.AppliesTo ?? "ALL") switch
        {
            "ALL" => ResetAudience.All,
            "GROUPS" => ResetAudience.Groups,
            _ => (ResetAudience?)null,
        };
        var secondFactor = (r.SecondFactor ?? "IF_REGISTERED") switch
        {
            "IF_REGISTERED" => ResetSecondFactor.IfRegistered,
            "REQUIRED" => ResetSecondFactor.Required,
            _ => (ResetSecondFactor?)null,
        };
        var methods = r.EmailMethods ?? ["ALTERNATE_EMAIL", "PRIMARY_EMAIL"];
        if (audience is null)
        {
            errors.Add(new Common.FieldError("appliesTo", "policy_value_invalid"));
        }

        if (secondFactor is null)
        {
            errors.Add(new Common.FieldError("secondFactor", "policy_value_invalid"));
        }

        if (methods.Any(m => m is not ("ALTERNATE_EMAIL" or "PRIMARY_EMAIL")))
        {
            errors.Add(new Common.FieldError("emailMethods", "policy_value_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new Common.ValidationFailedException(errors);
        }

        return SelfServiceResetPolicyDto.From(await writer.SetSelfServiceResetPolicyAsync(me.TenantId, new SelfServiceResetPolicy
        {
            Enabled = r.Enabled, Audience = audience!.Value, GroupIds = [.. r.GroupIds ?? []], AlternateEmail = methods.Contains("ALTERNATE_EMAIL"),
            PrimaryEmail = methods.Contains("PRIMARY_EMAIL"), SecondFactor = secondFactor!.Value,
        }, me.Actor, ct));
    }
}
