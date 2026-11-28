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
public sealed record MfaPolicyDto(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string PasskeyAttestation, bool AppPasswordsAllowed)
{
    public static MfaPolicyDto From(MfaPolicy p) =>
        new(p.Required, p.EmailOtpAllowed, p.RememberDeviceDays, EnumConversions.ToUpperName(p.PasskeyAttestation).ToLowerInvariant(), p.AppPasswordsAllowed);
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

/// <summary>AppPasswordsAllowed is optional (contract 1.4): left out = unchanged.</summary>
public sealed record SetMfaPolicy(bool Required, bool EmailOtpAllowed, int RememberDeviceDays, string? PasskeyAttestation, bool? AppPasswordsAllowed = null) : IRequest<MfaPolicyDto>;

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
        return MfaPolicyDto.From(await writer.SetMfaPolicyAsync(me.TenantId, new MfaPolicy
        {
            Required = r.Required, EmailOtpAllowed = r.EmailOtpAllowed, RememberDeviceDays = r.RememberDeviceDays, PasskeyAttestation = attestation,
            AppPasswordsAllowed = r.AppPasswordsAllowed ?? (await policies.MfaAsync(me.TenantId, ct)).AppPasswordsAllowed,
        }, me.Actor, ct));
    }
}
