using BlueID.Application.Features.Me;
using BlueID.Application.Features.Users;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>"My account" (/me/v1): only the caller's own data; every handler scopes by the session's user id.</summary>
[ApiController]
[Route("me/v1")]
[SelfGuarded("acts only on the signed-in user's own profile, sessions and sign-in methods")]
public sealed class MeController(ISender mediator) : ControllerBase
{
    [HttpGet]
    public async Task<ApiResponse<MeDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMe(), ct));

    [HttpPatch("settings")]
    public async Task<ApiResponse<UserDto>> UpdateSettings([FromBody] UpdateMySettings body, CancellationToken ct)
    {
        var user = await mediator.Send(body, ct);
        if (body.Locale is not null)
        {
            // The newer choice counts on the sign-in pages too (BUG-215).
            LanguageCookie.Forget(HttpContext);
        }

        return ApiResponses.Ok(user);
    }

    [HttpGet("org")]
    public async Task<ApiResponse<MyOrgDto>> Org(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMyOrg(), ct));

    /// <summary>docs/00 D102: the person's eligible admin roles and their activations (just-in-time).</summary>
    [HttpGet("roles")]
    public async Task<ApiResponse<Application.Features.Admin.MyRolesDto>> Roles(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyRoles(), ct));

    [HttpPost("roles/{eligibilityId:guid}/activate")]
    public async Task<ApiResponse<Application.Features.Admin.MyRoleDto>> ActivateRole(Guid eligibilityId, [FromBody] ActivateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ActivateMyRole(eligibilityId, body.Hours, body.Justification), ct));

    /// <summary>Contract 1.63 (docs/00 D141): takes back my request that waits for an administrator.</summary>
    [HttpPost("roles/activation-requests/{requestId:guid}/withdraw")]
    public async Task<ApiResponse<object?>> WithdrawRoleActivation(Guid requestId, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Admin.WithdrawMyRoleActivation(requestId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("roles/activations/{activationId:guid}/deactivate")]
    public async Task<ApiResponse<object?>> DeactivateRole(Guid activationId, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Admin.DeactivateMyRole(activationId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record ActivateBody(int Hours, string? Justification);

    /// <summary>docs/00 D103: access review items the signed-in person may decide.</summary>
    [HttpGet("access-reviews")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.MyAccessReviewItemDto>>> AccessReviews(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyAccessReviews(), ct));

    [HttpPost("access-reviews/items/{itemId:guid}/decision")]
    public async Task<ApiResponse<object?>> DecideAccessReview(Guid itemId, [FromBody] DecisionBody body, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Admin.DecideMyAccessReviewItem(itemId, body.Decision, body.Justification), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record DecisionBody(string Decision, string? Justification);

    /// <summary>Contract 1.46 (docs/00 D124): licences the signed-in person may ask for, and what became of their requests.</summary>
    [HttpGet("license-requests")]
    public async Task<ApiResponse<Application.Features.Admin.MyLicenseRequestsDto>> LicenseRequests(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyLicenseRequests(), ct));

    [HttpPost("license-requests")]
    public async Task<ApiResponse<Application.Features.Admin.MyLicenseRequestDto>> RequestLicense([FromBody] Application.Features.Admin.RequestMyLicense body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>docs/00 D104: access packages the signed-in person may ask for or holds.</summary>
    [HttpGet("access-packages")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.MyAccessPackageDto>>> AccessPackages(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyAccessPackages(), ct));

    [HttpPost("access-packages/{packageId:guid}/request")]
    public async Task<ApiResponse<Application.Features.Admin.MyAccessPackageDto>> RequestAccessPackage(Guid packageId, [FromBody] RequestBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.RequestMyAccessPackage(packageId, body.Justification), ct));

    [HttpPost("access-packages/assignments/{assignmentId:guid}/end")]
    public async Task<ApiResponse<object?>> EndAccessPackage(Guid assignmentId, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Admin.EndMyAccessPackage(assignmentId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("access-package-approvals")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.MyApprovalDto>>> Approvals(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyApprovals(), ct));

    [HttpPost("access-package-approvals/{assignmentId:guid}")]
    public async Task<ApiResponse<object?>> DecideApproval(Guid assignmentId, [FromBody] ApprovalBody body, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Admin.DecideMyApproval(assignmentId, body.Approve, body.Note), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record RequestBody(string? Justification);

    public sealed record ApprovalBody(bool Approve, string? Note);

    [HttpGet("sessions")]
    public async Task<ApiResponse<IReadOnlyList<SessionDto>>> Sessions(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListMySessions(), ct));

    [HttpDelete("sessions/{id:guid}")]
    public async Task<ApiResponse<int>> RevokeSession(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RevokeMySession(id), ct));

    // Sign-in methods (PROMPT 6.1, 6.7). Changes need a recent sign-in (RecentSignIn).

    [HttpGet("security")]
    public async Task<ApiResponse<SecurityInfoDto>> Security(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMySecurity(), ct));

    [HttpPost("security/totp")]
    public async Task<ApiResponse<Application.Auth.TotpEnrolment>> BeginTotp([FromBody] BeginTotp body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("security/totp/{id:guid}/confirm")]
    public async Task<ApiResponse<EnrolResult>> ConfirmTotp(Guid id, [FromBody] CodeBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ConfirmTotp(id, body.Code), ct));

    [HttpPost("security/email")]
    public async Task<ApiResponse<Guid>> BeginEmail([FromBody] BeginEmailOtp body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("security/email/{id:guid}/confirm")]
    public async Task<ApiResponse<EnrolResult>> ConfirmEmail(Guid id, [FromBody] CodeBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ConfirmEmailOtp(id, body.Code), ct));

    [HttpPost("security/passkeys/options")]
    public async Task<ApiResponse<Application.Auth.WebAuthnChallenge>> PasskeyOptions(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new PasskeyOptions(), ct));

    [HttpPost("security/passkeys")]
    public async Task<ApiResponse<EnrolResult>> RegisterPasskey([FromBody] RegisterPasskey body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("security/recovery-codes")]
    public async Task<ApiResponse<IReadOnlyList<string>>> RecoveryCodes(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RegenerateRecoveryCodes(), ct));

    [HttpPost("security/methods/{id:guid}/default")]
    public async Task<ApiResponse<object?>> SetDefault(Guid id, CancellationToken ct)
    {
        await mediator.Send(new SetMyDefaultMfaMethod(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpDelete("security/methods/{id:guid}")]
    public async Task<ApiResponse<object?>> RemoveMethod(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RemoveMyMfaMethod(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.51 (B-43): the theme I see — of one of my groups, or the organisation's.</summary>
    [HttpGet("theme")]
    public async Task<ApiResponse<Application.Directory.PersonTheme>> Theme(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyTheme(), ct));

    [HttpPut("photo")]
    public async Task<ApiResponse<object?>> SetPhoto([FromBody] AdminUsersController.PhotoBody body, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Directory.SetUserPhoto(null, body.Sizes), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpDelete("photo")]
    public async Task<ApiResponse<object?>> RemovePhoto(CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Directory.SetUserPhoto(null, null), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("photo")]
    public async Task<IActionResult> Photo([FromQuery] int size = 96, CancellationToken ct = default) =>
        await mediator.Send(new Application.Features.Directory.GetUserPhoto(null, size), ct) is { } p ? File(p.Content, p.ContentType)
            : NotFound(ApiResponses.Error(HttpContext, "photo_not_found"));

    // PROMPT 6.7: activity, applications with access, groups, devices, download my data.

    /// <summary>docs/00 D96: terms of use the person accepted (with the version they accepted and the current one).</summary>
    [HttpGet("terms")]
    public async Task<ApiResponse<IReadOnlyList<BlueID.Application.Features.Access.MyTermsAcceptanceDto>>> Terms(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new BlueID.Application.Features.Access.ListMyTermsAcceptances(), ct));

    [HttpGet("sign-ins")]
    public async Task<ApiResponse<IReadOnlyList<MySignInDto>>> SignIns([FromQuery] long? before, [FromQuery] int top = 50, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListMySignIns(before, top), ct));

    /// <summary>"This wasn't me" (docs/13 row 2c): ends the person's other sessions and records the report for the administrators.</summary>
    [HttpPost("sign-ins/{id:long}/report")]
    public async Task<ApiResponse<ReportedSignInDto>> ReportSignIn(long id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ReportMySignIn(id), ct));

    /// <summary>docs/13 row 2e: the home organisation and the ones that invited the person as a guest.</summary>
    [HttpGet("organizations")]
    public async Task<ApiResponse<IReadOnlyList<MyOrganizationDto>>> Organizations(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListMyOrganizations(), ct));

    /// <summary>Leave an organisation the person is a guest of (docs/00 D85).</summary>
    [HttpPost("organizations/{tenantId:guid}/leave")]
    public async Task<ApiResponse<LeftOrganizationDto>> LeaveOrganization(Guid tenantId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new LeaveMyOrganization(tenantId), ct));

    [HttpGet("apps")]
    public async Task<ApiResponse<IReadOnlyList<MyAppDto>>> Apps(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListMyApps(), ct));

    /// <summary>Applications the person can open with BlueID (SAML, IdP-initiated), PROMPT 6.11.</summary>
    [HttpGet("launch")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Apps.LaunchableAppDto>>> Launch(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Apps.ListLaunchableApps(), ct));

    /// <summary>Contract 1.41 (docs/00 D109): the launcher's collections, only with applications the person can open.</summary>
    [HttpGet("launch/collections")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Apps.AppCollectionDto>>> LaunchCollections(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Apps.ListMyAppCollections(), ct));

    [HttpDelete("apps/{consentId:guid}")]
    public async Task<ApiResponse<object?>> RevokeApp(Guid consentId, CancellationToken ct)
    {
        await mediator.Send(new RevokeMyApp(consentId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("groups")]
    public async Task<ApiResponse<IReadOnlyList<MyGroupDto>>> Groups(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListMyGroups(), ct));

    /// <summary>Contract 1.28 (B-22): groups I own, with their expiry date under the tenant's group policy.</summary>
    [HttpGet("groups/owned")]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Policies.MyOwnedGroupDto>>> OwnedGroups(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Policies.ListMyOwnedGroups(), ct));

    /// <summary>Contract 1.28: an owner renews their group.</summary>
    [HttpPost("groups/{id:guid}/renew")]
    public async Task<ApiResponse<Application.Directory.GroupExpirationDto>> RenewGroup(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Policies.RenewMyGroup(id), ct));

    public sealed record OwnerClaimBody(string? Code);

    /// <summary>Contract 1.53 (B-45): the group my link lets me take over (the code travels in the body, not in the address).</summary>
    [HttpPost("owner-claims/view")]
    public async Task<ApiResponse<Application.Directory.OwnerClaimView>> ViewOwnerClaim([FromBody] OwnerClaimBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Directory.ViewMyOwnerClaim(body.Code), ct));

    /// <summary>Yes: I become the owner of the group.</summary>
    [HttpPost("owner-claims/accept")]
    public async Task<ApiResponse<object?>> AcceptOwnerClaim([FromBody] OwnerClaimBody body, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Directory.DecideMyOwnerClaim(body.Code, true), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("owner-claims/decline")]
    public async Task<ApiResponse<object?>> DeclineOwnerClaim([FromBody] OwnerClaimBody body, CancellationToken ct)
    {
        await mediator.Send(new Application.Features.Directory.DecideMyOwnerClaim(body.Code, false), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>docs/00 D93 (docs/13 row 3d): public groups the member may join (contract 1.40).</summary>
    [HttpGet("groups/joinable")]
    public async Task<ApiResponse<IReadOnlyList<JoinableGroupDto>>> JoinableGroups([FromQuery] string? search, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListJoinableGroups(search), ct));

    [HttpPost("groups/{id:guid}/join")]
    public async Task<ApiResponse<object?>> JoinGroup(Guid id, CancellationToken ct)
    {
        await mediator.Send(new JoinGroup(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.61 (docs/00 D139): private groups whose owners take requests to join.</summary>
    [HttpGet("groups/requestable")]
    public async Task<ApiResponse<IReadOnlyList<RequestableGroupDto>>> RequestableGroups([FromQuery] string? search, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListRequestableGroups(search), ct));

    /// <summary>Contract 1.61: I ask to join a private group; asking again changes the reason.</summary>
    [HttpPost("groups/{id:guid}/join-requests")]
    public async Task<ApiResponse<RequestableGroupDto>> AskToJoinGroup(Guid id, [FromBody] GroupJoinReasonBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AskToJoinGroup(id, body.Reason), ct));

    /// <summary>Contract 1.61: requests that wait for me as an owner of the group.</summary>
    [HttpGet("groups/{id:guid}/join-requests")]
    public async Task<ApiResponse<IReadOnlyList<GroupJoinRequestDto>>> GroupJoinRequests(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListOwnedGroupJoinRequests(id), ct));

    /// <summary>Contract 1.61: an owner opens their private group for requests, or closes it.</summary>
    [HttpPut("groups/{id:guid}/join-requests")]
    public async Task<ApiResponse<object?>> SetGroupJoinRequests(Guid id, [FromBody] GroupJoinRequestsBody body, CancellationToken ct)
    {
        await mediator.Send(new SetOwnedGroupJoinRequests(id, body.Enabled), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("groups/{id:guid}/join-requests/{requestId:guid}/approve")]
    public async Task<ApiResponse<object?>> ApproveGroupJoin(Guid id, Guid requestId, [FromBody] GroupJoinDecisionBody body, CancellationToken ct)
    {
        await mediator.Send(new DecideOwnedGroupJoinRequest(id, requestId, true, body.Message), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("groups/{id:guid}/join-requests/{requestId:guid}/deny")]
    public async Task<ApiResponse<object?>> DenyGroupJoin(Guid id, Guid requestId, [FromBody] GroupJoinDecisionBody body, CancellationToken ct)
    {
        await mediator.Send(new DecideOwnedGroupJoinRequest(id, requestId, false, body.Message), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("groups/{id:guid}/leave")]
    public async Task<ApiResponse<object?>> LeaveGroup(Guid id, CancellationToken ct)
    {
        await mediator.Send(new LeaveGroup(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>The people of a group I own; owners add and remove people (not groups) of their own groups.</summary>
    [HttpGet("groups/{id:guid}/members")]
    public async Task<ApiResponse<IReadOnlyList<OwnedGroupMemberDto>>> OwnedGroupMembers(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListOwnedGroupMembers(id), ct));

    [HttpPost("groups/{id:guid}/members")]
    public async Task<ApiResponse<object?>> AddOwnedGroupMember(Guid id, [FromBody] OwnedGroupMemberBody body, CancellationToken ct)
    {
        await mediator.Send(new AddOwnedGroupMember(id, body.UserId, body.UserPrincipalName), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Contract 1.49 (B-42): invites a guest into a group I own (201), or adds an existing guest to it (200).</summary>
    [HttpPost("groups/{id:guid}/guests")]
    [ProducesResponseType<ApiResponse<OwnedGroupGuestDto>>(200)]
    [ProducesResponseType<ApiResponse<OwnedGroupGuestDto>>(201)]
    public async Task<IActionResult> InviteGuestToOwnedGroup(Guid id, [FromBody] OwnedGroupGuestBody body, CancellationToken ct)
    {
        var guest = await mediator.Send(new InviteGuestToOwnedGroup(id, body.Email, body.DisplayName, body.ExpiresInDays), ct);
        return StatusCode(guest.Existing ? 200 : 201, ApiResponses.Ok(guest));
    }

    [HttpDelete("groups/{id:guid}/members/{userId:guid}")]
    public async Task<ApiResponse<object?>> RemoveOwnedGroupMember(Guid id, Guid userId, CancellationToken ct)
    {
        await mediator.Send(new RemoveOwnedGroupMember(id, userId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("devices")]
    public async Task<ApiResponse<IReadOnlyList<MyDeviceDto>>> Devices(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListMyDevices(), ct));

    [HttpDelete("devices/{id:guid}")]
    public async Task<ApiResponse<object?>> ForgetDevice(Guid id, CancellationToken ct)
    {
        await mediator.Send(new ForgetMyDevice(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Download my data: a JSON file (no secrets).</summary>
    [HttpGet("export")]
    public async Task<IActionResult> Export(CancellationToken ct)
    {
        var data = await mediator.Send(new ExportMyData(), ct);
        Response.Headers.CacheControl = "no-store";
        return File(System.Text.Encoding.UTF8.GetBytes(data.GetRawText()), "application/json", "blueid-my-data.json");
    }

    [HttpGet("app-passwords")]
    public async Task<ApiResponse<IReadOnlyList<Application.Auth.AppPasswordDto>>> AppPasswords(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListMyAppPasswords(), ct));

    [HttpGet("app-passwords/resources")]
    public async Task<ApiResponse<IReadOnlyList<AppPasswordResource>>> AppPasswordResources(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListAppPasswordResources(), ct));

    [HttpPost("app-passwords")]
    public async Task<ApiResponse<Application.Auth.NewAppPassword>> CreateAppPassword([FromBody] CreateMyAppPassword body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("app-passwords/{id:guid}")]
    public async Task<ApiResponse<object?>> RevokeAppPassword(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RevokeMyAppPassword(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record CodeBody(string Code);
}

/// <summary>Body of <c>POST /me/v1/groups/{id}/members</c> (contract 1.40): the person's id or sign-in name.</summary>
public sealed record OwnedGroupMemberBody(Guid? UserId, string? UserPrincipalName);

public sealed record GroupJoinReasonBody(string? Reason = null);

public sealed record GroupJoinRequestsBody(bool Enabled);

public sealed record GroupJoinDecisionBody(string? Message = null);

public sealed record OwnedGroupGuestBody(string? Email, string? DisplayName, int? ExpiresInDays);
