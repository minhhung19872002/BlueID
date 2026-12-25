using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Logs, reports and the overview of the administrator's tenant (PROMPT 6.8).</summary>
[ApiController]
[Route("admin/v1")]
public sealed class AdminInsightController(ISender mediator) : ControllerBase
{
    [HttpGet("overview")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<OverviewDto>> Overview(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetOverview(), ct));

    /// <summary>Contract 1.73 (docs/00 D155): connections of the organisation that have not worked for a while; empty = all is well.</summary>
    [HttpGet("connection-health")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ConnectionProblemDto>>> ConnectionHealth(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListConnectionProblems(), ct));

    [HttpGet("sign-in-logs")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<IReadOnlyList<AdminSignInDto>>> SignInLogs([FromQuery] Guid? userId, [FromQuery] string? result, [FromQuery] string? clientId,
        [FromQuery] string? failureCode, [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to, [FromQuery] long? before, [FromQuery] int top = 50,
        [FromQuery] string? kind = null, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListSignInLogs(userId, result, clientId, failureCode, from, to, before, top, kind), ct));

    /// <summary>Contract 1.40 (docs/00 D88): the same filters as the list, as CSV (at most 100 000 rows, newest first).</summary>
    [HttpGet("sign-in-logs/export.csv")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<IActionResult> ExportSignInLogs([FromQuery] Guid? userId, [FromQuery] string? result, [FromQuery] string? clientId,
        [FromQuery] string? failureCode, [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to, [FromQuery] string? kind, CancellationToken ct) =>
        File(System.Text.Encoding.UTF8.GetBytes(await mediator.Send(new ExportSignInLogs(userId, result, clientId, failureCode, from, to, kind), ct)),
            "text/csv; charset=utf-8", "sign-in-logs.csv");

    [HttpGet("sign-in-logs/retention")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<SignInLogRetentionDto>> Retention(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetSignInLogRetention(), ct));

    /// <summary>Days 30..3650, or null to keep sign-in logs until erasure.</summary>
    [HttpPut("sign-in-logs/retention")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<SignInLogRetentionDto>> SetRetention([FromBody] SetSignInLogRetention body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("audit-logs/export.csv")]
    [RequirePermission(Permissions.AuditRead)]
    public async Task<IActionResult> ExportAuditLogs([FromQuery] string? action, [FromQuery] Guid? actorId, [FromQuery] string? entityId,
        [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to, CancellationToken ct) =>
        File(System.Text.Encoding.UTF8.GetBytes(await mediator.Send(new ExportAuditLogs(action, actorId, entityId, from, to), ct)),
            "text/csv; charset=utf-8", "audit-logs.csv");

    [HttpGet("audit-logs")]
    [RequirePermission(Permissions.AuditRead)]
    public async Task<ApiResponse<IReadOnlyList<AuditDto>>> AuditLogs([FromQuery] string? action, [FromQuery] Guid? actorId, [FromQuery] string? entityId,
        [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to, [FromQuery] long? before, [FromQuery] int top = 50, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListAuditLogs(action, actorId, entityId, from, to, before, top), ct));

    [HttpGet("reports/mfa-coverage")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<MfaCoverageDto>> MfaCoverage(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMfaCoverage(), ct));

    /// <summary>Contract 1.58 (docs/00 D136): which applications people use, and the organisation's own ones nobody does.</summary>
    [HttpGet("reports/application-usage")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<IReadOnlyList<ApplicationUsageDto>>> ApplicationUsage([FromQuery] int days = 30, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListApplicationUsage(days), ct));

    /// <summary>Contract 1.58 (docs/00 D136): how many members hold and use each authentication method.</summary>
    [HttpGet("reports/authentication-methods")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<AuthenticationMethodsReportDto>> AuthenticationMethods(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetAuthenticationMethodsReport(), ct));

    [HttpGet("reports/inactive-users")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<IReadOnlyList<PersonRef>>> Inactive([FromQuery] int days = 90, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListInactiveUsers(days), ct));

    [HttpGet("reports/failed-sign-ins")]
    [RequirePermission(Permissions.SignInLogsRead)]
    public async Task<ApiResponse<IReadOnlyList<FailedSignInsDto>>> Failed([FromQuery] int days = 7, [FromQuery] int minimum = 5, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListFailedSignIns(days, minimum), ct));

    [HttpGet("reports/expiring-secrets")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ExpiringSecretDto>>> Expiring([FromQuery] int days = 30, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListExpiringSecrets(days), ct));
}

/// <summary>Applications of the tenant, consents and tenant settings (PROMPT 6.5, 6.8).</summary>
[ApiController]
[Route("admin/v1")]
public sealed class AdminAppsController(ISender mediator) : ControllerBase
{
    [HttpGet("applications")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<TenantAppDto>>> Apps(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListTenantApps(), ct));

    [HttpPost("applications")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ActionResult<ApiResponse<RegisteredApp>>> Register([FromBody] RegisterApp body, CancellationToken ct)
    {
        var r = await mediator.Send(body, ct);
        return Created($"/admin/v1/applications/{r.App.Id}", ApiResponses.Ok(r));
    }

    /// <summary>Other publishers' multi-tenant applications this tenant added (PROMPT 6.5).</summary>
    [HttpGet("applications/external")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ExternalAppDto>>> External(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListExternalApps(), ct));

    [HttpPost("applications/external")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<ExternalAppDto>> AddExternal([FromBody] AddExternalApp body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("applications/external/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> RemoveExternal(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RemoveExternalApp(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.35 (B-30): the platform's catalog of other publishers' applications (listed and approved).</summary>
    [HttpGet("applications/catalog")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<CatalogPage>> Catalog([FromQuery] string? search, [FromQuery] string? category, [FromQuery] string? cursor,
        CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new BrowseCatalog(search, category, cursor), ct));

    /// <summary>Contract 1.35 (B-30): the catalog listing of one of the tenant's own multi-tenant applications.</summary>
    [HttpGet("applications/{id:guid}/listing")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<CatalogListingDto>> Listing(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetCatalogListing(id), ct));

    /// <summary>Lists (reviewed by the platform operators first) or withdraws the application.</summary>
    [HttpPut("applications/{id:guid}/listing")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<CatalogListingDto>> SaveListing(Guid id, [FromBody] ListingBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveCatalogListing(id, new BlueID.Application.Directory.CatalogListingInput(body.Listed, body.Description,
            body.Category, body.HomepageUrl, body.PrivacyUrl, body.TermsUrl)), ct));

    public sealed record ListingBody(bool Listed, string? Description, string? Category, string? HomepageUrl, string? PrivacyUrl, string? TermsUrl);

    /// <summary>Contract 1.34 (B-29): applications the organisation blocked.</summary>
    [HttpGet("applications/blocked")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<BlockedAppDto>>> Blocked(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListBlockedApps(), ct));

    /// <summary>Blocks an application in the organisation (blocking again updates the reason); its refresh tokens in the tenant are revoked.</summary>
    [HttpPost("applications/blocked")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<BlockedAppDto>> Block([FromBody] BlockApp body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("applications/blocked/{applicationId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> Unblock(Guid applicationId, CancellationToken ct)
    {
        await mediator.Send(new UnblockApp(applicationId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.26 (BlueChat R2): the application's API api://{clientId} and the Blue products pre-authorized for it (tabs).</summary>
    [HttpGet("applications/{id:guid}/api")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<BlueID.Application.OAuth.TabApiDto>> Api(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetAppApi(id), ct));

    [HttpPut("applications/{id:guid}/api")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<BlueID.Application.OAuth.TabApiDto>> SetApi(Guid id, [FromBody] ApiBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppApi(id, body.Enabled, body.PreAuthorizedResources), ct));

    public sealed record ApiBody(bool Enabled, IReadOnlyList<string>? PreAuthorizedResources);

    /// <summary>Contract 1.42 (docs/00 D112, docs/13 row 9f): replaces the roles the organisation defines for the application's API.</summary>
    [HttpPut("applications/{id:guid}/api/roles")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<BlueID.Application.OAuth.TabApiDto>> SetApiRoles(Guid id, [FromBody] ApiRolesBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppApiRoles(id, body.Roles), ct));

    public sealed record ApiRolesBody(IReadOnlyList<BlueID.Application.Directory.ApiRoleDefinition>? Roles);

    /// <summary>Who holds the API's roles (people and groups of the organisation).</summary>
    [HttpGet("applications/{id:guid}/api/role-assignments")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ApiRoleAssignmentDto>>> ApiRoleAssignments(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListApiRoleAssignments(id), ct));

    [HttpPost("applications/{id:guid}/api/role-assignments")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<ApiRoleAssignmentDto>> AssignApiRole(Guid id, [FromBody] ApiRoleAssignmentBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AssignApiRole(id, body.Role, body.UserId, body.GroupId), ct));

    public sealed record ApiRoleAssignmentBody(string Role, Guid? UserId, Guid? GroupId);

    [HttpDelete("applications/{id:guid}/api/role-assignments/{assignmentId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> RemoveApiRoleAssignment(Guid id, Guid assignmentId, CancellationToken ct)
    {
        await mediator.Send(new RemoveApiRoleAssignment(id, assignmentId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("applications/{id:guid}/secret")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<RegisteredApp>> Rotate(Guid id, [FromBody] SecretBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RotateAppSecret(id, body.SecretDays, body.KeepPreviousDays), ct));

    /// <summary>Contract 1.40 (docs/00 D86): end the replaced secret's overlap now.</summary>
    [HttpDelete("applications/{id:guid}/secret/previous")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> EndPreviousSecret(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new EndPreviousAppSecret(id), ct));

    /// <summary>Contract 1.41 (docs/00 D111, docs/13 row 9g): the application's registration as one JSON document.</summary>
    [HttpGet("applications/{id:guid}/manifest")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<AppManifest>> Manifest(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetAppManifest(id), ct));

    /// <summary>Applies a manifest (writable: redirectUris, postLogoutRedirectUris, homePageUrl, optionalClaims, api.enabled, api.preAuthorizedResources, api.appRoles).</summary>
    [HttpPut("applications/{id:guid}/manifest")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<AppManifest>> SetManifest(Guid id, [FromBody] System.Text.Json.JsonElement body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppManifest(id, body), ct));

    /// <summary>Contract 1.41 (docs/00 D109, docs/13 row 3b): collections (tabs) of the portal's app launcher.</summary>
    [HttpGet("app-collections")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Apps.AppCollectionDto>>> Collections(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Apps.ListAppCollections(), ct));

    [HttpPost("app-collections")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<Application.Features.Apps.AppCollectionDto>> CreateCollection([FromBody] CollectionBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Apps.SaveAppCollection(null, body.Name, body.Description, body.Position, body.ApplicationIds), ct));

    [HttpPut("app-collections/{collectionId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<Application.Features.Apps.AppCollectionDto>> UpdateCollection(Guid collectionId, [FromBody] CollectionBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Apps.SaveAppCollection(collectionId, body.Name, body.Description, body.Position, body.ApplicationIds), ct));

    [HttpDelete("app-collections/{collectionId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> DeleteCollection(Guid collectionId, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Apps.DeleteAppCollection(collectionId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.41 (docs/00 D108, docs/13 row 9i): extra claims the application gets in its id_token.</summary>
    [HttpPut("applications/{id:guid}/optional-claims")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> SetOptionalClaims(Guid id, [FromBody] OptionalClaimsBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppOptionalClaims(id, body.Claims), ct));

    /// <summary>Contract 1.40 (docs/13 row 3a): where the portal's app launcher opens the application.</summary>
    [HttpPut("applications/{id:guid}/home-page")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> SetHomePage(Guid id, [FromBody] HomePageBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppHomePage(id, body.HomePageUrl), ct));

    /// <summary>Contract 1.40 (docs/13 row 9b): the application's redirect and post-logout redirect URIs.</summary>
    [HttpPut("applications/{id:guid}/redirect-uris")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> SetRedirects(Guid id, [FromBody] RedirectsBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetAppRedirectUris(id, body.RedirectUris, body.PostLogoutRedirectUris), ct));

    /// <summary>Contract 1.39 (docs/00 D81): a certificate for private_key_jwt (PEM or base64 DER, public part only).</summary>
    [HttpPost("applications/{id:guid}/certificates")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> AddCertificate(Guid id, [FromBody] AppCertificateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AddAppCertificate(id, body.Certificate), ct));

    [HttpDelete("applications/{id:guid}/certificates/{certificateId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<TenantAppDto>> RemoveCertificate(Guid id, Guid certificateId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RemoveAppCertificate(id, certificateId), ct));

    /// <summary>Contract 1.41 (docs/00 D105): owners of the application (members who keep it running without an admin role).</summary>
    [HttpGet("applications/{id:guid}/owners")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<AppOwnerDto>>> Owners(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListAppOwners(id), ct));

    [HttpPost("applications/{id:guid}/owners")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<AppOwnerDto>> AddOwner(Guid id, [FromBody] OwnerBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AddAppOwner(id, body.UserId), ct));

    [HttpDelete("applications/{id:guid}/owners/{userId:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> RemoveOwner(Guid id, Guid userId, CancellationToken ct)
    {
        await mediator.Send(new RemoveAppOwner(id, userId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record OwnerBody(Guid UserId);

    [HttpDelete("applications/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> Remove(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RemoveApp(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("consents")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ConsentDto>>> Consents(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListTenantConsents(), ct));

    [HttpPost("consents")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<ConsentDto>> Grant([FromBody] GrantAdminConsent body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("consents/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> Revoke(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RevokeTenantConsent(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.33 (B-28): requests people sent for an administrator's approval of an application.</summary>
    [HttpGet("consent-requests")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<ConsentRequestDto>>> ConsentRequests([FromQuery] string? status, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListConsentRequests(status), ct));

    [HttpPost("consent-requests/{id:guid}/approve")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<ConsentRequestDto>> ApproveConsentRequest(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ApproveConsentRequest(id), ct));

    [HttpPost("consent-requests/{id:guid}/deny")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<ConsentRequestDto>> DenyConsentRequest(Guid id, [FromBody] DenyBody? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new DenyConsentRequest(id, body?.Reason), ct));

    public sealed record DenyBody(string? Reason);

    [HttpGet("tenant")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<TenantSettingsDto>> Tenant(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetTenantSettings(), ct));

    [HttpPatch("tenant")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<TenantSettingsDto>> UpdateTenant([FromBody] UpdateTenantSettings body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>docs/00 D97: delegated permissions classified as low risk (what "low risk only" consent lets people approve).</summary>
    [HttpGet("consent/permission-classifications")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<PermissionClassificationsDto>> PermissionClassifications(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetPermissionClassifications(), ct));

    [HttpPut("consent/permission-classifications")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<PermissionClassificationsDto>> SetPermissionClassifications([FromBody] SetPermissionClassifications body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    public sealed record SecretBody(int SecretDays = 365, int KeepPreviousDays = 0);

    public sealed record HomePageBody(string? HomePageUrl);
    public sealed record OptionalClaimsBody(IReadOnlyList<string>? Claims);
    public sealed record CollectionBody(string Name, string? Description, int Position, IReadOnlyList<Guid>? ApplicationIds);

    public sealed record RedirectsBody(IReadOnlyList<string>? RedirectUris, IReadOnlyList<string>? PostLogoutRedirectUris);

    public sealed record AppCertificateBody(string? Certificate);
}
