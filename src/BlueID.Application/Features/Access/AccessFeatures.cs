using System.Text.Json;
using BlueID.Application.Access;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Access;

public sealed record AccessPolicyDto(Guid Id, string Name, string State, PolicyConditions Conditions, PolicyGrant Grant, PolicySession Session, DateTimeOffset UpdatedAt);

public sealed record NamedLocationDto(Guid Id, string Name, IReadOnlyList<string> IpRanges, bool Trusted);

public sealed record AccessSetupDto(IReadOnlyList<AccessPolicyDto> Policies, IReadOnlyList<NamedLocationDto> Locations, IReadOnlyList<Guid> EmergencyAccounts);

public sealed record GetAccessSetup : IRequest<AccessSetupDto>;

/// <summary>State: "ON", "OFF" or "REPORT_ONLY". Id null creates.</summary>
public sealed record SaveAccessPolicy(Guid? Id, string Name, string State, PolicyConditions Conditions, PolicyGrant Grant, PolicySession? Session)
    : IRequest<AccessPolicyDto>;

public sealed record DeleteAccessPolicy(Guid Id) : IRequest<Unit>;

public sealed record SaveNamedLocation(Guid? Id, string Name, IReadOnlyList<string> IpRanges, bool Trusted) : IRequest<NamedLocationDto>;

public sealed record DeleteNamedLocation(Guid Id) : IRequest<Unit>;

public sealed record SetEmergencyAccounts(IReadOnlyList<Guid> UserIds) : IRequest<Unit>;

/// <summary>docs/00 D99 (docs/13 row 14b): risky users report and the administrator's actions.</summary>
public sealed record RiskyUserDto(Guid UserId, string UserPrincipalName, string DisplayName, string Level, string State, string Reason, DateTimeOffset DetectedAt,
    DateTimeOffset ChangedAt);

/// <summary><paramref name="All"/>: also dismissed and remediated people (history).</summary>
public sealed record ListRiskyUsers(bool All) : IRequest<IReadOnlyList<RiskyUserDto>>;

public sealed record ConfirmUserCompromised(Guid UserId) : IRequest<Unit>;

public sealed record DismissUserRisk(Guid UserId) : IRequest<Unit>;

public sealed class RiskyUserHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<ListRiskyUsers, IReadOnlyList<RiskyUserDto>>, IRequestHandler<ConfirmUserCompromised, Unit>, IRequestHandler<DismissUserRisk, Unit>
{
    public async Task<IReadOnlyList<RiskyUserDto>> Handle(ListRiskyUsers r, CancellationToken ct) =>
        await (from risk in db.UserRisks.AsNoTracking()
               join u in db.Users.AsNoTracking() on risk.UserId equals u.Id
               where risk.TenantId == me.TenantId && (r.All || UserRiskLevels.LiveStates.Contains(risk.State))
               orderby risk.ChangedAt descending, risk.Id
               select new RiskyUserDto(u.Id, u.UserPrincipalName, u.DisplayName, risk.Level, risk.State, risk.Reason, risk.DetectedAt, risk.ChangedAt))
            .Take(1000).ToListAsync(ct);

    public async Task<Unit> Handle(ConfirmUserCompromised r, CancellationToken ct)
    {
        await writer.ConfirmUserCompromisedAsync(me.TenantId, r.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(DismissUserRisk r, CancellationToken ct)
    {
        await writer.DismissUserRiskAsync(me.TenantId, r.UserId, me.Actor, ct);
        return Unit.Value;
    }
}

/// <summary>docs/00 D98 (docs/13 row 12n): custom authentication strengths.</summary>
public sealed record AuthenticationStrengthDto(Guid Id, string Name, IReadOnlyList<string> Combinations);

public sealed record ListAuthenticationStrengths : IRequest<AuthenticationStrengthsDto>;

public sealed record AuthenticationStrengthsDto(IReadOnlyList<AuthenticationStrengthDto> Strengths, IReadOnlyList<string> Combinations);

public sealed record SaveAuthenticationStrength(Guid? Id, string? Name, IReadOnlyList<string>? Combinations) : IRequest<AuthenticationStrengthDto>;

public sealed record DeleteAuthenticationStrength(Guid Id) : IRequest<Unit>;

public sealed class AuthenticationStrengthHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<ListAuthenticationStrengths, AuthenticationStrengthsDto>, IRequestHandler<SaveAuthenticationStrength, AuthenticationStrengthDto>,
      IRequestHandler<DeleteAuthenticationStrength, Unit>
{
    public async Task<AuthenticationStrengthsDto> Handle(ListAuthenticationStrengths r, CancellationToken ct)
    {
        var rows = await db.AuthenticationStrengths.AsNoTracking().Where(s => s.TenantId == me.TenantId).OrderBy(s => s.Name).ThenBy(s => s.Id).ToListAsync(ct);
        return new AuthenticationStrengthsDto(rows.Select(Dto).ToList(), [.. AuthStrengths.Combinations.Keys]);
    }

    public async Task<AuthenticationStrengthDto> Handle(SaveAuthenticationStrength r, CancellationToken ct) =>
        Dto(await writer.SaveAuthenticationStrengthAsync(me.TenantId, r.Id, r.Name, r.Combinations, me.Actor, ct));

    public async Task<Unit> Handle(DeleteAuthenticationStrength r, CancellationToken ct)
    {
        await writer.DeleteAuthenticationStrengthAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    private static AuthenticationStrengthDto Dto(AuthenticationStrength s) => new(s.Id, s.Name, JsonSerializer.Deserialize<List<string>>(s.Combinations) ?? []);
}

/// <summary>docs/00 D96 (docs/13 rows 1g, 12h): terms of use a conditional access grant can require.</summary>
public sealed record TermsOfUseDto(Guid Id, string Name, string Text, int Version, int AcceptedCurrentVersion, DateTimeOffset UpdatedAt);

public sealed record TermsAcceptanceDto(Guid UserId, string UserPrincipalName, string DisplayName, int Version, DateTimeOffset AcceptedAt);

public sealed record ListTermsOfUse : IRequest<IReadOnlyList<TermsOfUseDto>>;

public sealed record SaveTermsOfUse(Guid? Id, string? Name, string? Text) : IRequest<TermsOfUseDto>;

public sealed record DeleteTermsOfUse(Guid Id) : IRequest<Unit>;

public sealed record ListTermsAcceptances(Guid Id) : IRequest<IReadOnlyList<TermsAcceptanceDto>>;

/// <summary>The person's own acceptances (Entra My Account "terms of use").</summary>
public sealed record MyTermsAcceptanceDto(Guid TermsId, string Name, int Version, int CurrentVersion, DateTimeOffset AcceptedAt);

public sealed record ListMyTermsAcceptances : IRequest<IReadOnlyList<MyTermsAcceptanceDto>>;

public sealed class TermsOfUseHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<ListTermsOfUse, IReadOnlyList<TermsOfUseDto>>, IRequestHandler<SaveTermsOfUse, TermsOfUseDto>, IRequestHandler<DeleteTermsOfUse, Unit>,
      IRequestHandler<ListTermsAcceptances, IReadOnlyList<TermsAcceptanceDto>>, IRequestHandler<ListMyTermsAcceptances, IReadOnlyList<MyTermsAcceptanceDto>>
{
    public async Task<IReadOnlyList<TermsOfUseDto>> Handle(ListTermsOfUse r, CancellationToken ct) =>
        await db.TermsOfUse.AsNoTracking().Where(t => t.TenantId == me.TenantId).OrderBy(t => t.Name).ThenBy(t => t.Id)
            .Select(t => new TermsOfUseDto(t.Id, t.Name, t.Text, t.Version,
                db.TermsAcceptances.Count(a => a.TermsId == t.Id && a.Version == t.Version), t.UpdatedAt))
            .ToListAsync(ct);

    public async Task<TermsOfUseDto> Handle(SaveTermsOfUse r, CancellationToken ct)
    {
        var row = await writer.SaveTermsOfUseAsync(me.TenantId, r.Id, r.Name, r.Text, me.Actor, ct);
        var accepted = await db.TermsAcceptances.AsNoTracking().CountAsync(a => a.TermsId == row.Id && a.Version == row.Version, ct);
        return new TermsOfUseDto(row.Id, row.Name, row.Text, row.Version, accepted, row.UpdatedAt);
    }

    public async Task<Unit> Handle(DeleteTermsOfUse r, CancellationToken ct)
    {
        await writer.DeleteTermsOfUseAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<TermsAcceptanceDto>> Handle(ListTermsAcceptances r, CancellationToken ct)
    {
        if (!await db.TermsOfUse.AsNoTracking().AnyAsync(t => t.Id == r.Id && t.TenantId == me.TenantId, ct))
        {
            throw AppException.NotFound("terms_not_found");
        }

        return await (from a in db.TermsAcceptances.AsNoTracking()
                      join u in db.Users.AsNoTracking() on a.UserId equals u.Id
                      where a.TermsId == r.Id && a.TenantId == me.TenantId
                      orderby a.AcceptedAt descending, a.Id
                      select new TermsAcceptanceDto(u.Id, u.UserPrincipalName, u.DisplayName, a.Version, a.AcceptedAt))
            .Take(5000).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<MyTermsAcceptanceDto>> Handle(ListMyTermsAcceptances r, CancellationToken ct) =>
        await (from a in db.TermsAcceptances.AsNoTracking()
               join t in db.TermsOfUse.AsNoTracking() on a.TermsId equals t.Id
               where a.UserId == me.UserId
               orderby a.AcceptedAt descending, a.Id
               select new MyTermsAcceptanceDto(t.Id, t.Name, a.Version, t.Version, a.AcceptedAt))
            .Take(500).ToListAsync(ct);
}

/// <summary>"What if this person signed in to that application from there?" (PROMPT 6.6).</summary>
/// <param name="Platform">(1.40) Device platform to try; null = other.</param>
public sealed record WhatIf(Guid UserId, string? ClientId, string? Ip, string? ClientType, IReadOnlyList<string>? Amr, string? Platform = null) : IRequest<AccessDecision>;

public sealed class AccessHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, ConditionalAccess access, IHttpContextAccessor http)
    : IRequestHandler<GetAccessSetup, AccessSetupDto>, IRequestHandler<SaveAccessPolicy, AccessPolicyDto>, IRequestHandler<DeleteAccessPolicy, Unit>,
      IRequestHandler<SaveNamedLocation, NamedLocationDto>, IRequestHandler<DeleteNamedLocation, Unit>, IRequestHandler<SetEmergencyAccounts, Unit>,
      IRequestHandler<WhatIf, AccessDecision>
{
    public async Task<AccessSetupDto> Handle(GetAccessSetup r, CancellationToken ct)
    {
        var policies = await db.AccessPolicies.AsNoTracking().Where(p => p.TenantId == me.TenantId).OrderBy(p => p.Name).ThenBy(p => p.Id).ToListAsync(ct);
        var locations = await db.NamedLocations.AsNoTracking().Where(l => l.TenantId == me.TenantId).OrderBy(l => l.Name).ThenBy(l => l.Id).ToListAsync(ct);
        var emergency = await db.EmergencyAccounts.AsNoTracking().Where(e => e.TenantId == me.TenantId).Select(e => e.UserId).ToListAsync(ct);
        return new AccessSetupDto(policies.Select(Dto).ToList(), locations.Select(Dto).ToList(), emergency);
    }

    public async Task<AccessPolicyDto> Handle(SaveAccessPolicy r, CancellationToken ct)
    {
        var state = r.State switch
        {
            "ON" => PolicyState.On,
            "OFF" => PolicyState.Off,
            "REPORT_ONLY" => PolicyState.ReportOnly,
            _ => throw new ValidationFailedException([new FieldError("state", "policy_state_invalid")]),
        };
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        var errors = new List<FieldError>();
        if (name.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "access_policy_name_invalid"));
        }

        var c = r.Conditions ?? new PolicyConditions();
        var g = r.Grant ?? new PolicyGrant();
        var s = r.Session ?? new PolicySession();
        if (!c.Users.All && (c.Users.Include?.IsEmpty ?? true))
        {
            errors.Add(new FieldError("conditions.users", "policy_users_required"));
        }

        if (!c.Applications.All && (c.Applications.Include?.Length ?? 0) == 0)
        {
            errors.Add(new FieldError("conditions.applications", "policy_apps_required"));
        }

        if (c.ClientTypes?.Any(t => !ClientTypes.All.Contains(t, StringComparer.Ordinal)) == true ||
            c.SignInRisk?.Any(x => !SignInRisks.All.Contains(x, StringComparer.Ordinal)) == true ||
            c.UserRisk?.Any(x => !UserRiskLevels.All.Contains(x, StringComparer.Ordinal)) == true ||
            (c.Platforms?.Include ?? []).Concat(c.Platforms?.Exclude ?? []).Any(x => x != "any" && !DevicePlatforms.All.Contains(x, StringComparer.Ordinal)) ||
            (c.Platforms?.Exclude?.Contains("any", StringComparer.Ordinal) ?? false))
        {
            errors.Add(new FieldError("conditions", "policy_condition_invalid"));
        }

        var locationIds = await db.NamedLocations.AsNoTracking().Where(l => l.TenantId == me.TenantId).Select(l => l.Id.ToString()).ToListAsync(ct);
        if (new[] { c.Locations?.Include, c.Locations?.Exclude }.Where(x => x is not null).SelectMany(x => x!)
            .Any(i => i is not ("any" or "trusted") && !locationIds.Contains(i, StringComparer.OrdinalIgnoreCase)))
        {
            errors.Add(new FieldError("conditions.locations", "location_not_found"));
        }

        // docs/00 D143: a person or group that is not of this organisation would make a policy that looks like it covers somebody. What the saved policy
        // already names stays (it may have been purged since).
        var saved = r.Id is { } policyId
            ? await db.AccessPolicies.AsNoTracking().Where(p => p.Id == policyId && p.TenantId == me.TenantId).Select(p => p.Conditions).FirstOrDefaultAsync(ct) ?? ""
            : "";
        var users = New(c.Users.Include?.Users, c.Users.Exclude?.Users);
        var groups = New(c.Users.Include?.Groups, c.Users.Exclude?.Groups);
        if (await db.Users.IgnoreQueryFilters().CountAsync(u => users.Contains(u.Id) && u.TenantId == me.TenantId, ct) != users.Length ||
            await db.Groups.IgnoreQueryFilters().CountAsync(x => groups.Contains(x.Id) && x.TenantId == me.TenantId, ct) != groups.Length)
        {
            errors.Add(new FieldError("conditions.users", "policy_condition_invalid"));
        }

        Guid[] New(Guid[]? include, Guid[]? exclude) =>
            [.. (include ?? []).Concat(exclude ?? []).Distinct().Where(i => !saved.Contains(i.ToString("D"), StringComparison.OrdinalIgnoreCase))];

        if (g.RequireTermsOfUse is { } termsId && !await db.TermsOfUse.AsNoTracking().AnyAsync(t => t.Id == termsId && t.TenantId == me.TenantId, ct))
        {
            errors.Add(new FieldError("grant.requireTermsOfUse", "terms_not_found"));
        }

        if (g.RequireAuthenticationStrength is { } strengthId &&
            !await db.AuthenticationStrengths.AsNoTracking().AnyAsync(x => x.Id == strengthId && x.TenantId == me.TenantId, ct))
        {
            errors.Add(new FieldError("grant.requireAuthenticationStrength", "strength_not_found"));
        }

        if (!g.Block && !g.RequireMfa && !g.RequirePhishingResistant && g.RequireTermsOfUse is null && g.RequireAuthenticationStrength is null && !g.RequirePasswordChange && s.SignInFrequencyHours is null && !s.DisableRememberDevice && !s.NeverPersistentBrowser)
        {
            errors.Add(new FieldError("grant", "policy_does_nothing"));
        }

        // docs/00 D119: without a live user risk to remediate the change would be asked for ever; without a second factor whoever guessed the
        // password would clear the risk with it.
        if (g.RequirePasswordChange && (g.Block || (c.UserRisk?.Length ?? 0) == 0 || c.UserRisk!.Contains(UserRiskLevels.None, StringComparer.Ordinal) ||
                                        !(g.RequireMfa || g.RequirePhishingResistant)))
        {
            errors.Add(new FieldError("grant.requirePasswordChange", "policy_password_change_invalid"));
        }

        if (s.SignInFrequencyHours is { } h && h is < 1 or > 8760)
        {
            errors.Add(new FieldError("session.signInFrequencyHours", "policy_value_out_of_range"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var conditions = JsonSerializer.Serialize(c, ConditionalAccess.Json);
        var grant = JsonSerializer.Serialize(g, ConditionalAccess.Json);
        var session = JsonSerializer.Serialize(s, ConditionalAccess.Json);
        if (state == PolicyState.On && (g.Block || g.RequireMfa || g.RequirePhishingResistant || g.RequireAuthenticationStrength is not null))
        {
            // PROMPT 6.6: there is always a way in that no policy can close.
            if (!await db.EmergencyAccounts.AsNoTracking().AnyAsync(e => e.TenantId == me.TenantId, ct))
            {
                throw AppException.Unprocessable("emergency_account_required");
            }

            // Anti-lockout: the administrator saving it must still reach BlueID itself from where they are now.
            var self = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
            var sessionAmr = await db.Sessions.AsNoTracking().Where(x => x.Id == me.SessionId).Select(x => x.Amr).FirstOrDefaultAsync(ct);
            var trial = new AccessPolicy { TenantId = me.TenantId, Name = name, State = PolicyState.On, Conditions = conditions, Grant = grant, Session = session };
            var decision = await access.EvaluateAsync(new AccessContext(self, AccessApps.BlueId, http.HttpContext?.Connection.RemoteIpAddress?.ToString(),
                ClientTypes.Browser, JsonSerializer.Deserialize<string[]>(sessionAmr ?? "[]") ?? []), ct, [trial]);
            if (decision.Block)
            {
                throw AppException.Unprocessable("policy_locks_you_out");
            }
        }

        var row = await writer.SaveAccessPolicyAsync(me.TenantId, r.Id, name, state, conditions, grant, session, me.Actor, ct);
        return Dto(row);
    }

    public async Task<Unit> Handle(DeleteAccessPolicy r, CancellationToken ct)
    {
        await writer.DeleteAccessPolicyAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<NamedLocationDto> Handle(SaveNamedLocation r, CancellationToken ct) =>
        Dto(await writer.SaveNamedLocationAsync(me.TenantId, r.Id, r.Name, r.IpRanges, r.Trusted, me.Actor, ct));

    public async Task<Unit> Handle(DeleteNamedLocation r, CancellationToken ct)
    {
        await writer.DeleteNamedLocationAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(SetEmergencyAccounts r, CancellationToken ct)
    {
        await writer.SetEmergencyAccountsAsync(me.TenantId, r.UserIds, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<AccessDecision> Handle(WhatIf r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == r.UserId && u.TenantId == me.TenantId, ct) ?? throw AppException.NotFound("user_not_found");
        var type = r.ClientType ?? ClientTypes.Browser;
        if (!ClientTypes.All.Contains(type, StringComparer.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("clientType", "policy_condition_invalid")]);
        }

        if (r.Platform is { } p && !DevicePlatforms.All.Contains(p, StringComparer.Ordinal))
        {
            throw new ValidationFailedException([new FieldError("platform", "policy_condition_invalid")]);
        }

        return await access.EvaluateAsync(new AccessContext(user, r.ClientId, r.Ip, type, r.Amr ?? ["pwd"], Platform: r.Platform ?? DevicePlatforms.Other), ct);
    }

    private static AccessPolicyDto Dto(AccessPolicy p) => new(p.Id, p.Name, p.State switch
    {
        PolicyState.On => "ON",
        PolicyState.ReportOnly => "REPORT_ONLY",
        _ => "OFF",
    }, ConditionalAccess.Parse<PolicyConditions>(p.Conditions), ConditionalAccess.Parse<PolicyGrant>(p.Grant), ConditionalAccess.Parse<PolicySession>(p.Session), p.UpdatedAt);

    private static NamedLocationDto Dto(NamedLocation l) => new(l.Id, l.Name, ConditionalAccess.Parse<List<string>>(l.IpRanges), l.Trusted);
}
