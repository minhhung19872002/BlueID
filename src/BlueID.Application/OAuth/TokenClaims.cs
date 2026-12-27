using System.Security.Claims;
using System.Text.Json;
using BlueID.Domain;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Application.OAuth;

/// <summary>
/// Claims of BlueID tokens: the integration contract (docs/05 5.3). Any change here is a contract change: docs/05 first,
/// MINOR bump, contract test.
/// </summary>
public static class TokenClaims
{
    public const string ContractVersion = "1.0";
    public const string Tenant = "tid";
    public const string Session = "sid";
    public const string AccountKind = "acct";
    public const string HomeTenant = "home_tid";
    public const string IdentityType = "idtyp";
    /// <summary>Contract 1.37 (BlueChat R8): the registered name of an application acting as itself, a label only (the name is the registering tenant's choice).</summary>
    public const string AppDisplayName = "app_displayname";
    public const string HourCycle = "hour_cycle";
    public const string Version = "ver";
    public const string Licenses = "lic";
    /// <summary>Contract 1.54 (B-46): service plans that are on; absent when the resource declares none for the SKUs held, [] when all are off.</summary>
    public const string Plans = "plans";
    public const string ResourceScopes = "scp";
    public const string Roles = "roles";
    public const string Groups = "groups";
    public const string HasGroups = "hasgroups";
    /// <summary>Contract 1.22: the person's tenant-wide BlueID admin role codes (e.g. GLOBAL_ADMIN), in tokens of every resource.</summary>
    public const string AdminRoleCodes = "bid_admin_roles";
    /// <summary>Contract 1.87 (B-58, docs/00 D170): the partner organisation this person administers for: { id, tid, name, sub }.</summary>
    public const string Partner = "bid_partner";
    /// <summary>Client capabilities (docs/05 5.3): ["cp1"] = the client handles insufficient_claims re-challenges.</summary>
    public const string ClientCapabilities = "xms_cc";
    /// <summary>RFC 8693 4.1: the product acting on the user's behalf after a token exchange (docs/05 9).</summary>
    public const string Actor = "act";
    /// <summary>Server-side only (no destination): the client type conditional access saw at authorize, for refreshes (docs/00 D23).</summary>
    public const string ClientType = "bid_ct";
    public const string AcrSingleFactor = "urn:blueid:acr:1fa";
    public const string AcrMultiFactor = "urn:blueid:acr:mfa";
    /// <summary>Phishing-resistant: a passkey or security key was part of the sign-in (docs/05 5.3).</summary>
    public const string AcrPhishingResistant = "urn:blueid:acr:phr";

    /// <summary>acr of a sign-in from its amr: phr with a hardware-bound key, mfa with two factors, else 1fa.</summary>
    public static string AcrOf(IReadOnlyList<string> amr) =>
        amr.Contains("mfa") ? amr.Contains("hwk") ? AcrPhishingResistant : AcrMultiFactor : AcrSingleFactor;

    /// <summary>Whether a sign-in meets a requested acr (phr ⊃ mfa ⊃ 1fa).</summary>
    public static bool Satisfies(IReadOnlyList<string> amr, string requested) => requested switch
    {
        AcrPhishingResistant => AcrOf(amr) == AcrPhishingResistant,
        AcrMultiFactor => AcrOf(amr) is AcrMultiFactor or AcrPhishingResistant,
        _ => true,
    };

    public sealed record SessionFacts(Guid SessionId, DateTimeOffset AuthTime, IReadOnlyList<string> Amr);

    /// <summary>Principal for a person (authorization code / refresh token grants).</summary>
    public static ClaimsPrincipal ForUser(User user, SessionFacts session, IEnumerable<string> scopes, string? resource, ResourceFacts? facts = null,
        bool clientCapable = false)
    {
        var id = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        id.SetClaim(Claims.Subject, user.Id.ToString("D"))
            .SetClaim(Tenant, user.TenantId.ToString("D"))
            .SetClaim(Session, session.SessionId.ToString("D"))
            .SetClaim(AccountKind, user.AccountType switch { AccountType.Guest => "guest", AccountType.Partner => "partner", _ => "member" })
            .SetClaim(IdentityType, "user")
            .SetClaim(Claims.AuthenticationTime, session.AuthTime.ToUnixTimeSeconds())
            .SetClaim(Claims.AuthenticationContextReference, AcrOf(session.Amr))
            .SetClaim(Version, ContractVersion);
        SetArray(id, Claims.AuthenticationMethodReference, [.. session.Amr]);
        if (user.HomeTenantId is { } home)
        {
            id.SetClaim(HomeTenant, home.ToString("D"));
        }

        var scopeSet = scopes.ToHashSet(StringComparer.Ordinal);
        if (scopeSet.Contains(Scopes.Profile))
        {
            id.SetClaim(Claims.Name, user.DisplayName)
                .SetClaim(Claims.PreferredUsername, user.UserPrincipalName);
            if (user.GivenName is { } g)
            {
                id.SetClaim(Claims.GivenName, g);
            }

            if (user.FamilyName is { } f)
            {
                id.SetClaim(Claims.FamilyName, f);
            }
        }

        if (scopeSet.Contains(Scopes.Profile) || scopeSet.Contains("bid.locale"))
        {
            if (user.Locale is { } l)
            {
                id.SetClaim(Claims.Locale, l);
            }

            if (user.TimeZone is { } z)
            {
                id.SetClaim(Claims.Zoneinfo, z);
            }

            if (user.HourCycle is { } h)
            {
                id.SetClaim(HourCycle, h);
            }
        }

        if (scopeSet.Contains(Scopes.Email) && user.Mail is { } mail)
        {
            id.SetClaim(Claims.Email, mail).SetClaim(Claims.EmailVerified, true);
        }

        // roles, lic, groups / hasgroups of the audience resource only (docs/05 5.3).
        if (facts is not null)
        {
            if (facts.Roles.Count > 0)
            {
                SetArray(id, Roles, [.. facts.Roles]);
            }

            if (facts.Licenses.Count > 0)
            {
                SetArray(id, Licenses, [.. facts.Licenses]);
            }

            if (facts.Plans is not null)
            {
                SetArray(id, Plans, [.. facts.Plans]);
            }

            if (facts.Groups is { Count: > 0 } groups)
            {
                SetArray(id, Groups, [.. groups]);
            }
            else if (facts.HasGroups)
            {
                id.AddClaim(new Claim(HasGroups, "true", ClaimValueTypes.Boolean));
            }

            if (facts.AdminRoles is { Count: > 0 } adminRoles)
            {
                SetArray(id, AdminRoleCodes, [.. adminRoles]);
            }

            if (facts.Partner is { } partner)
            {
                id.SetClaim(Partner, JsonSerializer.SerializeToElement(new Dictionary<string, string>
                {
                    ["id"] = partner.Id.ToString("D"), ["tid"] = partner.Tid.ToString("D"), ["name"] = partner.Name, ["sub"] = partner.Sub.ToString("D"),
                }));
            }
        }

        if (clientCapable)
        {
            SetArray(id, ClientCapabilities, ["cp1"]);
        }

        // docs/05 5.3: scp = the granted scopes of the audience resource only (OpenIddict adds RFC 9068 "scope" itself).
        var resourceScopes = scopeSet.Where(s => !ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)).Order(StringComparer.Ordinal).ToList();
        if (resourceScopes.Count > 0)
        {
            id.SetClaim(ResourceScopes, string.Join(' ', resourceScopes));
        }

        var principal = new ClaimsPrincipal(id);
        principal.SetScopes(scopeSet);
        if (resource is not null)
        {
            principal.SetResources(resource);
        }

        principal.SetDestinations(DestinationsOf);
        return principal;
    }

    /// <summary>Principal for an application acting as itself (client credentials): idtyp = app.</summary>
    /// <param name="servedTenant">Contract 1.19: the tenant a platform product reads (client credentials with <c>tenant</c>); default the app's own.</param>
    public static ClaimsPrincipal ForApplication(ClientApplication app, IEnumerable<string> scopes, string resource, IReadOnlyList<string>? roles = null,
        Guid? servedTenant = null)
    {
        var id = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        id.SetClaim(Claims.Subject, app.Id.ToString("D"))
            .SetClaim(Tenant, (servedTenant ?? app.TenantId).ToString("D"))
            .SetClaim(IdentityType, "app")
            .SetClaim(AppDisplayName, app.Name)
            .SetClaim(Version, ContractVersion);
        if (roles is { Count: > 0 })
        {
            SetArray(id, Roles, [.. roles]);
        }

        var principal = new ClaimsPrincipal(id);
        principal.SetScopes(scopes);
        principal.SetResources(resource);
        principal.SetDestinations(_ => [Destinations.AccessToken]);
        return principal;
    }

    /// <summary>
    /// A claim the contract types as string[] (docs/05 5.3: amr, roles, lic, groups, xms_cc) is a JSON array in the token even with one
    /// value — never a bare string (BUG-056).
    /// </summary>
    /// <summary>Whether a principal holds a value of a claim, stored as a string (older tokens) or inside a JSON array (BUG-056).</summary>
    public static bool HasValue(ClaimsPrincipal principal, string type, string value) =>
        principal.FindAll(type).Any(c => c.Value == value ||
            (c.Value.StartsWith('[') && System.Text.Json.JsonSerializer.Deserialize<string[]>(c.Value) is { } items && items.Contains(value, StringComparer.Ordinal)));

    private static void SetArray(ClaimsIdentity id, string type, IReadOnlyCollection<string> values)
    {
        foreach (var existing in id.FindAll(type).ToList())
        {
            id.RemoveClaim(existing);
        }

        // JSON_ARRAY: the token handler writes the value as a JSON array whatever its length.
        id.AddClaim(new Claim(type, System.Text.Json.JsonSerializer.Serialize(values), Microsoft.IdentityModel.JsonWebTokens.JsonClaimValueTypes.JsonArray));
    }

    private static IEnumerable<string> DestinationsOf(Claim claim)
    {
        switch (claim.Type)
        {
            // Identity claims every token carries.
            case Claims.Subject or Tenant or Session or AccountKind or HomeTenant or Version or Claims.AuthenticationTime
                or Claims.AuthenticationContextReference or Claims.AuthenticationMethodReference:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;
            case IdentityType or ResourceScopes or Licenses or Plans or ClientCapabilities or Actor:
                yield return Destinations.AccessToken;
                break;
            case Roles or Groups or HasGroups or AdminRoleCodes or Partner:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;
            case Claims.Name or Claims.PreferredUsername or Claims.GivenName or Claims.FamilyName:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;
            case Claims.Locale or Claims.Zoneinfo or HourCycle:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;
            case Claims.Email or Claims.EmailVerified:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;
            default:
                // Anything not in the contract stays out of tokens.
                yield break;
        }
    }

    public static IReadOnlyList<string> AmrOf(Session s) => JsonSerializer.Deserialize<string[]>(s.Amr) ?? [];
}
