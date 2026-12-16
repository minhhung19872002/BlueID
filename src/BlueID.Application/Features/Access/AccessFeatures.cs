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

        if (!g.Block && !g.RequireMfa && !g.RequirePhishingResistant && s.SignInFrequencyHours is null && !s.DisableRememberDevice && !s.NeverPersistentBrowser)
        {
            errors.Add(new FieldError("grant", "policy_does_nothing"));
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
        if (state == PolicyState.On && (g.Block || g.RequireMfa || g.RequirePhishingResistant))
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
