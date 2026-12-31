using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Features.Directory;
using BlueID.Application.Features.Policies;
using BlueID.Application.Features.Tenants;
using BlueID.Application.Features.Users;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// People of the administrator's tenant (/admin/v1, PROMPT 5, 6.3). No logic here: MediatR features. User
/// administration also works for org-unit-scoped roles; the features check each target (AdminReach).
/// </summary>
/// <summary>
/// Contract 1.19: resource accounts (shared mailbox, room, equipment). Only creation is here; afterwards they are users of
/// /admin/v1/users (PATCH with capacity/location, rename, aliases, manager = owner, disable, delete, restore).
/// </summary>
[ApiController]
[Route("admin/v1/resource-accounts")]
public sealed class AdminResourceAccountsController(ISender mediator) : ControllerBase
{
    [HttpPost]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ActionResult<ApiResponse<DirectoryUserDto>>> Create([FromBody] CreateResourceAccount body, CancellationToken ct)
    {
        var account = await mediator.Send(body, ct);
        return Created($"/admin/v1/users/{account.Id}", ApiResponses.Ok(account));
    }
}

[ApiController]
[Route("admin/v1/users")]
public sealed class AdminUsersController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<Page<DirectoryUserDto>>> List([FromQuery] string? search, [FromQuery] string? filter, [FromQuery] int top = 100,
        [FromQuery] string? cursor = null, [FromQuery] bool count = false, [FromQuery] bool? isAdmin = null, [FromQuery] bool? licensed = null,
        CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListUsers(search, top, cursor, count, filter, isAdmin, licensed), ct));

    [HttpGet("export.csv")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<IActionResult> Export(CancellationToken ct) =>
        File(System.Text.Encoding.UTF8.GetBytes(await mediator.Send(new ExportUsers(), ct)), "text/csv; charset=utf-8", "users.csv");

    [HttpPost("import")]
    [RequirePermission(Permissions.UsersWrite)]
    [RequestSizeLimit(2_000_000)]
    public async Task<ApiResponse<ImportResult>> Import([FromBody] ImportUsers body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("bulk")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<IReadOnlyList<BulkResult>>> Bulk([FromBody] BulkUsers body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("deleted")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<IReadOnlyList<DirectoryUserDto>>> Deleted(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListDeletedUsers(), ct));

    [HttpGet("{id:guid}")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<DirectoryUserDto>> Get(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetUser(id), ct));

    [HttpPost]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ActionResult<ApiResponse<DirectoryUserDto>>> Create([FromBody] CreateUser body, CancellationToken ct)
    {
        var user = await mediator.Send(body, ct);
        return Created($"/admin/v1/users/{user.Id}", ApiResponses.Ok(user));
    }

    [HttpPatch("{id:guid}")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> Update(Guid id, [FromBody] UserPatch body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new UpdateUser(id, body), ct));

    [HttpPost("{id:guid}/disable")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> Disable(Guid id, CancellationToken ct) => Done(await mediator.Send(new SetUserEnabled(id, false), ct));

    [HttpPost("{id:guid}/enable")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> Enable(Guid id, CancellationToken ct) => Done(await mediator.Send(new SetUserEnabled(id, true), ct));

    [HttpPost("{id:guid}/revoke-sessions")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<int>> RevokeSessions(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RevokeUserSessions(id), ct));

    /// <summary>docs/13 rows 2d, 6c: the browsers the person signed in from (contract 1.40).</summary>
    [HttpGet("{id:guid}/devices")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Me.MyDeviceDto>>> Devices(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListUserDevices(id), ct));

    /// <summary>Contract 1.82 (docs/00 D165): the person's addresses whose latest mail from BlueID did not arrive.</summary>
    [HttpGet("{id:guid}/mail-problems")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<IReadOnlyList<Application.Mail.MailProblemDto>>> MailProblems(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Mail.ListMailProblems(id), ct));

    /// <summary>docs/00 D91 (docs/13 row 5h): the person's temporary access pass, without its code (null = none).</summary>
    [HttpGet("{id:guid}/access-pass")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<AccessPassDto?>> AccessPass(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetAccessPass(id), ct));

    /// <summary>Creates a temporary access pass (replacing the earlier one); the code is in this answer only.</summary>
    [HttpPost("{id:guid}/access-pass")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<NewAccessPassDto>> CreateAccessPass(Guid id, [FromBody] AccessPassBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new CreateAccessPass(id, body.StartsAt, body.LifetimeMinutes ?? 60, body.OneTime ?? true), ct));

    /// <summary>docs/00 D94 (docs/13 row 5j): registers a hardware OATH token for the person, proved by a code it shows now.</summary>
    [HttpPost("{id:guid}/oath-tokens")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<OathTokenDto>> ImportOathToken(Guid id, [FromBody] OathTokenBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ImportOathToken(id, body.Serial, body.Secret, body.Period ?? 30, body.Digits ?? 6, body.Code), ct));

    [HttpDelete("{id:guid}/access-pass")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<object?>> DeleteAccessPass(Guid id, CancellationToken ct) => Done(await mediator.Send(new DeleteAccessPass(id), ct));

    [HttpDelete("{id:guid}/devices/{deviceId:guid}")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<object?>> ForgetDevice(Guid id, Guid deviceId, CancellationToken ct) =>
        Done(await mediator.Send(new ForgetUserDevice(id, deviceId), ct));

    [HttpPost("{id:guid}/rename")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> Rename(Guid id, [FromBody] RenameBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RenameUser(id, body.UserPrincipalName), ct));

    [HttpPost("{id:guid}/aliases")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> AddAlias(Guid id, [FromBody] AddressBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AddAlias(id, body.Address), ct));

    [HttpDelete("{id:guid}/aliases/{address}")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> RemoveAlias(Guid id, string address, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RemoveAlias(id, address), ct));

    [HttpPut("{id:guid}/manager")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> SetManager(Guid id, [FromBody] ManagerBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetManager(id, body.ManagerId), ct));

    /// <summary>Contract 1.24: the person becomes a shared mailbox (same id and addresses, no sign-in, no licence); body managerId = new owner.</summary>
    [HttpPost("{id:guid}/convert-to-shared-mailbox")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> ConvertToShared(Guid id, [FromBody] ManagerBody? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ConvertToSharedMailbox(id, body?.ManagerId), ct));

    [HttpPut("{id:guid}/org-unit")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> SetOrgUnit(Guid id, [FromBody] OrgUnitBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetUserOrgUnit(id, body.OrgUnitId), ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct) => Done(await mediator.Send(new DeleteUser(id), ct));

    [HttpPost("{id:guid}/restore")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<DirectoryUserDto>> Restore(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RestoreUser(id), ct));

    [HttpDelete("{id:guid}/permanent")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> Purge(Guid id, CancellationToken ct) => Done(await mediator.Send(new PurgeUser(id), ct));

    [HttpPost("{id:guid}/reset-mfa")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<object?>> ResetMfa(Guid id, CancellationToken ct) => Done(await mediator.Send(new ResetUserMfa(id), ct));

    [HttpPost("{id:guid}/reset-password")]
    [RequirePermission(Permissions.UsersSecurity)]
    public async Task<ApiResponse<ResetPasswordResult>> ResetPassword(Guid id, [FromBody] PasswordBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ResetUserPassword(id, body.Password, body.MustChange), ct));

    [HttpGet("{id:guid}/member-of")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<DirectoryGroupDto>>> MemberOf(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new UserMemberOf(id), ct));

    /// <summary>Contract 1.88: 404 manager_not_found when there is none, or none the administrator reaches.</summary>
    [HttpGet("{id:guid}/manager")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<DirectoryUserDto>> Manager(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new UserManager(id), ct));

    [HttpGet("{id:guid}/direct-reports")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<DirectoryUserDto>>> DirectReports(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new UserDirectReports(id), ct));

    [HttpGet("{id:guid}/licenses")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<LicenseDto>>> Licenses(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new UserLicenses(id), ct));

    [HttpPost("{id:guid}/licenses")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<IReadOnlyList<LicenseDto>>> AssignLicense(Guid id, [FromBody] SkuBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AssignUserLicense(id, body.Sku, body.DisabledPlans), ct));

    /// <summary>Contract 1.54 (B-46, docs/00 D132): the service plans this person's own assignment does not give (the whole list; [] = all on).</summary>
    [HttpPut("{id:guid}/licenses/{sku}")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<IReadOnlyList<LicenseDto>>> SetLicensePlans(Guid id, string sku, [FromBody] LicensePlansBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetUserLicensePlans(id, sku, body.DisabledPlans), ct));

    [HttpDelete("{id:guid}/licenses/{sku}")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<IReadOnlyList<LicenseDto>>> RemoveLicense(Guid id, string sku, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RemoveUserLicense(id, sku), ct));

    [HttpPut("{id:guid}/photo")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> SetPhoto(Guid id, [FromBody] PhotoBody body, CancellationToken ct) =>
        Done(await mediator.Send(new SetUserPhoto(id, body.Sizes), ct));

    [HttpDelete("{id:guid}/photo")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<object?>> RemovePhoto(Guid id, CancellationToken ct) => Done(await mediator.Send(new SetUserPhoto(id, null), ct));

    [HttpGet("{id:guid}/photo")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<IActionResult> Photo(Guid id, [FromQuery] int size = 96, CancellationToken ct = default) =>
        await mediator.Send(new GetUserPhoto(id, size), ct) is { } p ? File(p.Content, p.ContentType)
            : NotFound(ApiResponses.Error(HttpContext, "photo_not_found"));

    private static ApiResponse<object?> Done(Unit _) => ApiResponses.Ok<object?>(null);

    public sealed record PhotoBody(Dictionary<string, string>? Sizes);
    public sealed record RenameBody(string UserPrincipalName);
    public sealed record AddressBody(string Address);
    public sealed record ManagerBody(Guid? ManagerId);
    public sealed record OrgUnitBody(Guid? OrgUnitId);
    /// <param name="Password">Contract 1.23: left out → BlueID makes one and answers it once.</param>
    public sealed record PasswordBody(string? Password, bool MustChange = true);
    /// <param name="DisabledPlans">Contract 1.54: service plans to leave off; left out = all on.</param>
    public sealed record SkuBody(string Sku, IReadOnlyList<string>? DisabledPlans = null);

    public sealed record LicensePlansBody(IReadOnlyList<string>? DisabledPlans);
}

[ApiController]
[Route("admin/v1/groups")]
public sealed class AdminGroupsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<Page<DirectoryGroupDto>>> List([FromQuery] string? search, [FromQuery] string? filter, [FromQuery] int top = 100,
        [FromQuery] string? cursor = null, [FromQuery] bool count = false, [FromQuery] bool? hasOwner = null, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new ListGroups(search, filter, top, cursor, count, hasOwner), ct));

    /// <summary>Contract 1.25 (B-19): deleted groups that can still be restored, newest first.</summary>
    [HttpGet("deleted")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<IReadOnlyList<DeletedGroupDto>>> Deleted(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListDeletedGroups(), ct));

    [HttpPost("{id:guid}/restore")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<RestoredGroupDto>> Restore(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RestoreGroup(id), ct));

    [HttpDelete("{id:guid}/permanent")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> Purge(Guid id, CancellationToken ct) => Done(await mediator.Send(new PurgeGroup(id), ct));

    /// <summary>Contract 1.28 (B-22): whether the group expires under the tenant's group policy, and when.</summary>
    [HttpGet("{id:guid}/expiration")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<GroupExpirationDto>> Expiration(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Policies.GetGroupExpiration(id), ct));

    /// <summary>Contract 1.28 (B-22): renews the group now (group.renewed).</summary>
    [HttpPost("{id:guid}/renew")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<GroupExpirationDto>> Renew(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Policies.RenewGroup(id), ct));

    [HttpGet("{id:guid}")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<DirectoryGroupDto>> Get(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetGroup(id), ct));

    [HttpPost]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ActionResult<ApiResponse<DirectoryGroupDto>>> Create([FromBody] CreateGroup body, CancellationToken ct)
    {
        var g = await mediator.Send(body, ct);
        return Created($"/admin/v1/groups/{g.Id}", ApiResponses.Ok(g));
    }

    [HttpPatch("{id:guid}")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<DirectoryGroupDto>> Update(Guid id, [FromBody] GroupPatch body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new UpdateGroup(id, body), ct));

    /// <summary>Contract 1.48 (B-40, docs/00 D126): puts the group in an org unit (null: takes it out); the unit's GROUPS_ADMIN then manages it.</summary>
    [HttpPut("{id:guid}/org-unit")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<DirectoryGroupDto>> SetOrgUnit(Guid id, [FromBody] AdminUsersController.OrgUnitBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetGroupOrgUnit(id, body.OrgUnitId), ct));

    /// <summary>Contract 1.53 (B-45, docs/00 D131): single-use links for members to take over this group, which has no owner. BlueID sends no mail.</summary>
    [HttpPost("{id:guid}/owner-claims")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<OwnerClaimLinks>> OwnerClaims(Guid id, [FromBody] OwnerClaimsBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new IssueOwnerClaims(id, body), ct));

    /// <summary>Contract 1.44 (B-36): another address of a group with mail; the primary one is changed with PATCH mail.</summary>
    [HttpPost("{id:guid}/aliases")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<DirectoryGroupDto>> AddAlias(Guid id, [FromBody] AdminUsersController.AddressBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AddGroupAlias(id, body.Address), ct));

    [HttpDelete("{id:guid}/aliases/{address}")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<DirectoryGroupDto>> RemoveAlias(Guid id, string address, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RemoveGroupAlias(id, address), ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct) => Done(await mediator.Send(new DeleteGroup(id), ct));

    [HttpGet("{id:guid}/members")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<IReadOnlyList<MemberDto>>> Members(Guid id, [FromQuery] bool transitive = false, CancellationToken ct = default) =>
        ApiResponses.Ok(await mediator.Send(new GroupMembers(id, transitive), ct));

    [HttpPost("{id:guid}/members")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> AddMember(Guid id, [FromBody] MemberBody body, CancellationToken ct) =>
        Done(await mediator.Send(new AddGroupMember(id, body.UserId, body.GroupId), ct));

    [HttpDelete("{id:guid}/members/{memberId:guid}")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> RemoveMember(Guid id, Guid memberId, CancellationToken ct) => Done(await mediator.Send(new RemoveGroupMember(id, memberId), ct));

    [HttpGet("{id:guid}/owners")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<IReadOnlyList<MemberDto>>> Owners(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GroupOwners(id), ct));

    [HttpPost("{id:guid}/owners")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> AddOwner(Guid id, [FromBody] OwnerBody body, CancellationToken ct) => Done(await mediator.Send(new AddGroupOwner(id, body.UserId), ct));

    [HttpDelete("{id:guid}/owners/{userId:guid}")]
    [RequirePermission(Permissions.GroupsWrite, Units = true)]
    public async Task<ApiResponse<object?>> RemoveOwner(Guid id, Guid userId, CancellationToken ct) => Done(await mediator.Send(new RemoveGroupOwner(id, userId), ct));

    [HttpGet("{id:guid}/licenses")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<IReadOnlyList<string>>> Licenses(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GroupLicenses(id), ct));

    [HttpPost("{id:guid}/licenses")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<object?>> AssignLicense(Guid id, [FromBody] AdminUsersController.SkuBody body, CancellationToken ct) =>
        Done(await mediator.Send(new AssignGroupLicense(id, body.Sku, body.DisabledPlans), ct));

    /// <summary>Contract 1.54 (B-46, docs/00 D132): the group's licences, their service plans and which of them it does not give.</summary>
    [HttpGet("{id:guid}/license-plans")]
    [RequirePermission(Permissions.GroupsRead, Units = true)]
    public async Task<ApiResponse<IReadOnlyList<GroupLicenseDto>>> LicensePlans(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GroupLicensePlans(id), ct));

    [HttpPut("{id:guid}/licenses/{sku}")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<IReadOnlyList<GroupLicenseDto>>> SetLicensePlans(Guid id, string sku, [FromBody] AdminUsersController.LicensePlansBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetGroupLicensePlans(id, sku, body.DisabledPlans), ct));

    [HttpDelete("{id:guid}/licenses/{sku}")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<object?>> RemoveLicense(Guid id, string sku, CancellationToken ct) => Done(await mediator.Send(new RemoveGroupLicense(id, sku), ct));

    private static ApiResponse<object?> Done(Unit _) => ApiResponses.Ok<object?>(null);

    public sealed record MemberBody(Guid? UserId, Guid? GroupId);
    public sealed record OwnerBody(Guid UserId);
}

/// <summary>Org units, domains, licences, roles of the administrator's tenant.</summary>
[ApiController]
[Route("admin/v1")]
public sealed class AdminTenantController(ISender mediator) : ControllerBase
{
    [HttpGet("org-units")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<OrgUnitDto>>> OrgUnits(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListOrgUnits(), ct));

    [HttpPost("org-units")]
    [RequirePermission(Permissions.OrgUnitsWrite)]
    public async Task<ApiResponse<OrgUnitDto>> CreateOrgUnit([FromBody] CreateOrgUnit body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPatch("org-units/{id:guid}")]
    [RequirePermission(Permissions.OrgUnitsWrite)]
    public async Task<ApiResponse<OrgUnitDto>> UpdateOrgUnit(Guid id, [FromBody] OrgUnitPatch body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new UpdateOrgUnit(id, body.Name, body.ParentId, body.MoveToRoot), ct));

    [HttpDelete("org-units/{id:guid}")]
    [RequirePermission(Permissions.OrgUnitsWrite)]
    public async Task<ApiResponse<object?>> DeleteOrgUnit(Guid id, CancellationToken ct) => Done(await mediator.Send(new DeleteOrgUnit(id), ct));

    [HttpGet("domains")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<DomainDto>>> Domains(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListDomains(), ct));

    [HttpPost("domains")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<DomainDto>> AddDomain([FromBody] AddDomain body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("domains/{id:guid}/verify")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<DomainDto>> VerifyDomain(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new VerifyDomain(id), ct));

    /// <summary>Contract 1.21 (D53): the services the domain carries.</summary>
    [HttpPatch("domains/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<DomainDto>> UpdateDomain(Guid id, [FromBody] DomainChange body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new UpdateDomain(id, body.SupportedServices), ct));

    /// <summary>Contract 1.23 (B-03): people and addresses still on the domain.</summary>
    [HttpGet("domains/{id:guid}/usage")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<DomainUsageDto>> DomainUsage(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetDomainUsage(id), ct));

    [HttpPost("domains/{id:guid}/default")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> DefaultDomain(Guid id, CancellationToken ct) => Done(await mediator.Send(new SetDefaultDomain(id), ct));

    /// <summary>Contract 1.55 (B-48, docs/00 D133): the domain names are added under, how many an organisation may have and has.</summary>
    [HttpGet("domains/platform")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<PlatformDomainInfoDto>> PlatformDomain(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetPlatformDomainInfo(), ct));

    /// <summary>Contract 1.55 (B-48): one more name under the platform's domain, verified at once.</summary>
    [HttpPost("domains/platform")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<DomainDto>> AddPlatformDomain([FromBody] AddPlatformDomain body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.55 (B-48): the platform domain the organisation keeps.</summary>
    [HttpPost("domains/{id:guid}/fallback")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> FallbackDomain(Guid id, CancellationToken ct) => Done(await mediator.Send(new SetFallbackDomain(id), ct));

    /// <summary>Contract 1.55: <c>useFallback=true</c> removes the default domain too; the fallback becomes the default.</summary>
    [HttpDelete("domains/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> RemoveDomain(Guid id, [FromQuery] bool useFallback = false, CancellationToken ct = default) =>
        Done(await mediator.Send(new RemoveDomain(id, useFallback), ct));

    [HttpGet("subscriptions")]
    [RequirePermission(Permissions.LicensesRead)]
    public async Task<ApiResponse<IReadOnlyList<SubscriptionDto>>> Subscriptions(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListSubscriptions(), ct));

    /// <summary>Contract 1.45 (B-37, docs/00 D123): people assigned a licence who do not get it, with the reason.</summary>
    [HttpGet("license-errors")]
    [RequirePermission(Permissions.LicensesRead)]
    public async Task<ApiResponse<Page<LicenseErrorDto>>> LicenseErrors([FromQuery] string? sku, [FromQuery] Guid? userId, [FromQuery] Guid? groupId,
        [FromQuery] string? cursor, CancellationToken ct, [FromQuery] int top = 50, [FromQuery] bool count = false) =>
        ApiResponses.Ok(await mediator.Send(new ListLicenseErrors(sku, userId, groupId, top, cursor, count), ct));

    /// <summary>Contract 1.46 (B-38, docs/00 D124): people asking for a licence.</summary>
    [HttpGet("license-requests")]
    [RequirePermission(Permissions.LicensesRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.LicenseRequestDto>>> LicenseRequests([FromQuery] string? status, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListLicenseRequests(status), ct));

    [HttpPost("license-requests/{id:guid}/approve")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.LicenseRequestDto>> ApproveLicenseRequest(Guid id, [FromBody] LicenseDecisionBody? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.DecideLicenseRequest(id, true, body?.Message), ct));

    [HttpPost("license-requests/{id:guid}/deny")]
    [RequirePermission(Permissions.LicensesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.LicenseRequestDto>> DenyLicenseRequest(Guid id, [FromBody] LicenseDecisionBody? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.DecideLicenseRequest(id, false, body?.Message), ct));

    public sealed record LicenseDecisionBody(string? Message);

    [HttpGet("resources")]
    [RequirePermission(Permissions.GroupsRead)]
    public async Task<ApiResponse<IReadOnlyList<ResourceDto>>> Resources(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListResources(), ct));

    [HttpGet("app-role-assignments")]
    [RequirePermission(Permissions.GroupsRead)]
    public async Task<ApiResponse<IReadOnlyList<AppRoleAssignmentDto>>> AppRoleAssignments([FromQuery] Guid? resourceId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListAppRoleAssignments(resourceId), ct));

    [HttpPost("app-role-assignments")]
    [RequirePermission(Permissions.AppRolesWrite)]
    public async Task<ApiResponse<object?>> AssignAppRole([FromBody] AssignAppRole body, CancellationToken ct) => Done(await mediator.Send(body, ct));

    [HttpPost("app-role-assignments/remove")]
    [RequirePermission(Permissions.AppRolesWrite)]
    public async Task<ApiResponse<object?>> RemoveAppRole([FromBody] RemoveAppRole body, CancellationToken ct) => Done(await mediator.Send(body, ct));

    /// <summary>Contract 1.23 (B-10): the roles an administrator can hand out — BlueID's and the Blue products'.</summary>
    [HttpGet("admin-roles")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.AdminRoleDefinitionDto>>> AdminRoleCatalog(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListAdminRoleDefinitions(), ct));

    /// <summary>docs/00 D100: the permissions a custom role may grant.</summary>
    [HttpGet("custom-admin-roles/permissions")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<string>>> CustomRolePermissions(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListCustomAdminRolePermissions(), ct));

    [HttpPost("custom-admin-roles")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.AdminRoleDefinitionDto>> CreateCustomRole([FromBody] Application.Features.Admin.CustomAdminRoleBody body,
        CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.SaveCustomAdminRole(null, body), ct));

    [HttpPut("custom-admin-roles/{code}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.AdminRoleDefinitionDto>> UpdateCustomRole(string code,
        [FromBody] Application.Features.Admin.CustomAdminRoleBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.SaveCustomAdminRole(code, body), ct));

    [HttpDelete("custom-admin-roles/{code}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> DeleteCustomRole(string code, CancellationToken ct) =>
        Done(await mediator.Send(new Application.Features.Admin.DeleteCustomAdminRole(code), ct));

    /// <summary>docs/00 D102: eligible (just-in-time) admin roles.</summary>
    [HttpGet("admin-role-eligibilities")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.RoleEligibilityDto>>> RoleEligibilities(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListRoleEligibilities(), ct));

    [HttpPost("admin-role-eligibilities")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.RoleEligibilityDto>> AddRoleEligibility([FromBody] Application.Features.Admin.AddRoleEligibility body,
        CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.63 (docs/00 D141): activations of this eligibility need another administrator's approval, or no longer do.</summary>
    [HttpPut("admin-role-eligibilities/{id:guid}/approval")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.RoleEligibilityDto>> SetRoleEligibilityApproval(Guid id, [FromBody] RoleApprovalBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.SetRoleEligibilityApproval(id, body.ApprovalRequired), ct));

    /// <summary>Contract 1.63: people who wait for an administrator to let them activate a role.</summary>
    [HttpGet("role-activation-requests")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.RoleActivationRequestDto>>> RoleActivationRequests(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListRoleActivationRequests(), ct));

    [HttpPost("role-activation-requests/{id:guid}/approve")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> ApproveRoleActivation(Guid id, [FromBody] RoleDecisionBody body, CancellationToken ct) =>
        Done(await mediator.Send(new Application.Features.Admin.DecideRoleActivation(id, true, body.Note), ct));

    [HttpPost("role-activation-requests/{id:guid}/deny")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> DenyRoleActivation(Guid id, [FromBody] RoleDecisionBody body, CancellationToken ct) =>
        Done(await mediator.Send(new Application.Features.Admin.DecideRoleActivation(id, false, body.Note), ct));

    public sealed record RoleApprovalBody(bool ApprovalRequired);

    public sealed record RoleDecisionBody(string? Note = null);

    [HttpDelete("admin-role-eligibilities/{id:guid}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> RemoveRoleEligibility(Guid id, CancellationToken ct) =>
        Done(await mediator.Send(new Application.Features.Admin.RemoveRoleEligibility(id), ct));

    [HttpGet("role-activation-settings")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<Application.Features.Admin.RoleActivationSettingsDto>> RoleActivationSettings(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetRoleActivationSettings(), ct));

    [HttpPut("role-activation-settings")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.RoleActivationSettingsDto>> SetRoleActivationSettings(
        [FromBody] Application.Features.Admin.SetRoleActivationSettings body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>
    /// Contract 1.42 (BlueAdmin B-32, docs/00 D114): the caller's own live admin roles with scope, org unit (and the units below it) and the
    /// permissions each opens — so an administrator of some units only can be let in and shown only what they may do.
    /// </summary>
    [HttpGet("me/admin-access")]
    [SelfGuarded("the caller's own roles only")]
    public async Task<ApiResponse<Application.Features.Admin.MyAdminAccessDto>> MyAdminAccess(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetMyAdminAccess(), ct));

    [HttpGet("admin-role-assignments")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<AdminRoleAssignmentDto>>> AdminRoles(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListAdminRoleAssignments(), ct));

    [HttpPost("admin-role-assignments")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> AssignAdminRole([FromBody] AssignAdminRole body, CancellationToken ct) => Done(await mediator.Send(body, ct));

    [HttpDelete("admin-role-assignments/{id:guid}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> RemoveAdminRole(Guid id, CancellationToken ct) => Done(await mediator.Send(new RemoveAdminRole(id), ct));

    private static ApiResponse<object?> Done(Unit _) => ApiResponses.Ok<object?>(null);

    public sealed record OrgUnitPatch(string? Name, Guid? ParentId, bool MoveToRoot = false);
}

/// <summary>Platform operators: what the tenant wizard and the subscription editor can choose from.</summary>
[ApiController]
[Route("admin/v1/platform/catalog")]
public sealed class PlatformCatalogController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<PlatformCatalogDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetPlatformCatalog(), ct));
}

/// <summary>Platform operators: tenants of the whole service and their subscriptions.</summary>
[ApiController]
[Route("admin/v1/platform/tenants")]
public sealed class PlatformTenantsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<TenantDto>>> List(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListTenants(), ct));

    [HttpPost]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ActionResult<ApiResponse<TenantDto>>> Create([FromBody] CreateTenant body, CancellationToken ct)
    {
        var t = await mediator.Send(body, ct);
        return Created($"/admin/v1/platform/tenants/{t.Id}", ApiResponses.Ok(t));
    }

    [HttpPut("{id:guid}/subscriptions/{sku}")]
    [RequirePermission(Permissions.PlatformSubscriptionsWrite)]
    public async Task<ApiResponse<SubscriptionDto>> SetSubscription(Guid id, string sku, [FromBody] SubscriptionBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetTenantSubscription(id, sku, body.Seats, body.ValidTo, body.IsTrial, body.Limits), ct));

    /// <summary>
    /// Contract 1.50 (B-41): schedules a change of the subscription — another number of seats and/or another SKU of the same product, at
    /// <c>effectiveAt</c>. The end is <c>validTo</c> of the subscription itself.
    /// </summary>
    [HttpPost("{id:guid}/subscriptions/{sku}/changes")]
    [RequirePermission(Permissions.PlatformSubscriptionsWrite)]
    public async Task<ActionResult<ApiResponse<ScheduledSubscriptionChangeDto>>> ScheduleSubscriptionChange(Guid id, string sku, [FromBody] SubscriptionChangeBody body,
        CancellationToken ct) =>
        StatusCode(201, ApiResponses.Ok(await mediator.Send(new ScheduleSubscriptionChange(id, sku, body.EffectiveAt, body.Seats, body.ToSku), ct)));

    /// <summary>Contract 1.50: withdraws a waiting change, or puts away one that failed.</summary>
    [HttpDelete("{id:guid}/subscription-changes/{changeId:guid}")]
    [RequirePermission(Permissions.PlatformSubscriptionsWrite)]
    public async Task<ApiResponse<object?>> CancelSubscriptionChange(Guid id, Guid changeId, CancellationToken ct)
    {
        await mediator.Send(new CancelSubscriptionChange(id, changeId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record SubscriptionChangeBody(DateTimeOffset EffectiveAt, int? Seats, string? ToSku);

    /// <param name="Limits">Contract 1.20: overrides of the SKU's limits for this tenant; null keeps them, {} goes back to the defaults.</param>
    public sealed record SubscriptionBody(int Seats, DateTimeOffset? ValidTo, bool IsTrial = false, Dictionary<string, long>? Limits = null);

    /// <summary>Every session of the tenant ends; sign-in, refresh and its applications' tokens are refused until resumed.</summary>
    [HttpPost("{id:guid}/suspend")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<TenantDto>> Suspend(Guid id, [FromBody] SuspendBody? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetTenantSuspended(id, true, body?.Reason), ct));

    [HttpPost("{id:guid}/resume")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<TenantDto>> Resume(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetTenantSuspended(id, false, null), ct));

    public sealed record SuspendBody(string? Reason);

    /// <summary>The tenant page: domains with their TXT records, people, subscriptions, suspensions, audit (docs/00 D39).</summary>
    [HttpGet("{id:guid}")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<TenantDetailDto>> Detail(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetTenantDetail(id), ct));

    /// <summary>Contract 1.80: the organisation's short name (addresses of products are made of it).</summary>
    [HttpPut("{id:guid}/slug")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<TenantDetailDto>> RenameSlug(Guid id, [FromBody] SlugBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RenameTenantSlug(id, body.Slug), ct));

    public sealed record SlugBody(string? Slug);

    /// <summary>People of the tenant, for choosing whom support signs in as (docs/00 D41).</summary>
    [HttpGet("{id:guid}/users")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<Page<BlueID.Application.Directory.DirectoryUserDto>>> Users(Guid id, [FromQuery] string? search, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SearchTenantUsers(id, search), ct));

    /// <summary>What each product says about the tenant (docs/05 7.7); "not_reported" when it has no answer.</summary>
    [HttpGet("{id:guid}/products")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<ProductTenantStatusDto>>> Products(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetTenantProductStatus(id), ct));

    /// <summary>Everything BlueID keeps about the tenant, without secrets (docs/00 D40). Streamed JSON.</summary>
    [HttpGet("{id:guid}/export")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task Export(Guid id, [FromServices] TenantExport export, [FromServices] BlueID.Application.Directory.IDirectoryWriter writer,
        [FromServices] BlueID.Infrastructure.Persistence.BlueIdDbContext db, [FromServices] BlueID.Application.Web.ICurrentUser me, CancellationToken ct)
    {
        await mediator.Send(new GetTenantDetail(id), ct); // platform guard and 404
        await writer.RecordTenantExportAsync(id, me.Actor, ct);
        Response.ContentType = "application/json";
        Response.Headers.ContentDisposition = $"attachment; filename=\"blueid-tenant-{id:D}.json\"";
        await export.WriteAsync(id, Response.Body, ct);
    }

    /// <summary>Schedules the end of the tenant: suspended now, purged after the grace period, tenant.deleted to the products.</summary>
    [HttpPost("{id:guid}/deletion")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<TenantDetailDto>> ScheduleDeletion(Guid id, [FromBody] DeletionBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ScheduleTenantDeletion(id, body.GraceDays, body.Reason ?? "", body.ConfirmSlug ?? ""), ct));

    [HttpDelete("{id:guid}/deletion")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<TenantDetailDto>> CancelDeletion(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new CancelTenantDeletion(id), ct));

    public sealed record DeletionBody(int GraceDays, string? Reason, string? ConfirmSlug);

    /// <summary>A support sign-in as one person of the tenant: the returned URL opens it once, in this operator's browser only.</summary>
    [HttpPost("{id:guid}/support-sessions")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<SupportSessionDto>> Support(Guid id, [FromBody] SupportBody body, CancellationToken ct)
    {
        var result = await mediator.Send(new StartSupportSession(id, body.UserId, body.Reason ?? "", body.Minutes ?? 30), ct);
        if (result.Request is not null)
        {
            // Contract 1.47 (D125): nothing to open yet, the organisation decides first.
            Response.StatusCode = StatusCodes.Status202Accepted;
        }

        return ApiResponses.Ok(result);
    }

    /// <summary>Contract 1.47 (B-39, docs/00 D125): requests operators sent to an organisation that approves support itself.</summary>
    [HttpGet("{id:guid}/support-requests")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<SupportRequestDto>>> SupportRequests(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListTenantSupportRequests(id), ct));

    [HttpPost("{id:guid}/support-requests/{requestId:guid}/start")]
    [RequirePermission(Permissions.PlatformTenantsWrite)]
    public async Task<ApiResponse<SupportSessionDto>> StartApprovedSupport(Guid id, Guid requestId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new StartApprovedSupport(id, requestId), ct));

    public sealed record SupportBody(Guid UserId, string? Reason, int? Minutes);
}

/// <summary>Password and second-factor policy of the administrator's tenant (read at every sign-in: lesson 5).</summary>
[ApiController]
[Route("admin/v1/policies")]
public sealed class AdminPoliciesController(ISender mediator) : ControllerBase
{
    /// <summary>Contract 1.47 (B-39, docs/00 D125): support sessions of platform operators wait for this organisation's approval.</summary>
    [HttpGet("support-access")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<SupportAccessPolicyDto>> GetSupportAccess(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetSupportAccessPolicy(), ct));

    /// <summary>Global administrators only (roles.write), like the decisions below.</summary>
    [HttpPut("support-access")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<SupportAccessPolicyDto>> SetSupportAccess([FromBody] SetSupportAccessPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("support-access/requests")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<SupportRequestDto>>> SupportRequests(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListSupportRequests(), ct));

    [HttpPost("support-access/requests/{id:guid}/approve")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<SupportRequestDto>> ApproveSupportRequest(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new DecideSupportRequest(id, true), ct));

    [HttpPost("support-access/requests/{id:guid}/deny")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<SupportRequestDto>> DenySupportRequest(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new DecideSupportRequest(id, false), ct));

    [HttpGet("password")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<PasswordPolicyDto>> GetPassword(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetPasswordPolicy(), ct));

    [HttpPut("password")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<PasswordPolicyDto>> SetPassword([FromBody] SetPasswordPolicy body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("mfa")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<MfaPolicyDto>> GetMfa(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMfaPolicy(), ct));

    [HttpPut("mfa")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<MfaPolicyDto>> SetMfa([FromBody] SetMfaPolicy body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("tokens")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<TokenPolicyDto>> GetTokens(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetTokenPolicy(), ct));

    [HttpPut("tokens")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<TokenPolicyDto>> SetTokens([FromBody] SetTokenPolicy body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.25 (B-20): self-service password reset — on/off, for whom, where the link goes, second factor.</summary>
    [HttpGet("self-service-reset")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<SelfServiceResetPolicyDto>> GetSelfServiceReset(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetSelfServiceResetPolicy(), ct));

    [HttpPut("self-service-reset")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<SelfServiceResetPolicyDto>> SetSelfServiceReset([FromBody] SetSelfServiceResetPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.30 (B-24): which optional profile fields (pronouns, name pronunciation) the tenant uses. ETag; If-Match optional.</summary>
    [HttpGet("profile-fields")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Me.ProfileFieldsDto>> GetProfileFields(CancellationToken ct)
    {
        var result = await mediator.Send(new GetProfileFieldPolicy(), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }

    [HttpPut("profile-fields")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Me.ProfileFieldsDto>> SetProfileFields([FromBody] SetProfileFieldPolicyBody body, CancellationToken ct)
    {
        var ifMatch = Request.Headers.IfMatch.ToString();
        var result = await mediator.Send(new SetProfileFieldPolicy(body, string.IsNullOrEmpty(ifMatch) ? null : ifMatch), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }

    /// <summary>Contract 1.52 (B-44): which fields the profile card of the Blue products shows, in order. ETag; If-Match optional.</summary>
    [HttpGet("profile-card")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<ProfileCardPolicyDto>> GetProfileCard(CancellationToken ct)
    {
        var result = await mediator.Send(new GetProfileCardPolicy(), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }

    [HttpPut("profile-card")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<ProfileCardPolicyDto>> SetProfileCard([FromBody] SetProfileCardBody body, CancellationToken ct)
    {
        var ifMatch = Request.Headers.IfMatch.ToString();
        var result = await mediator.Send(new SetProfileCardPolicy(body, string.IsNullOrEmpty(ifMatch) ? null : ifMatch), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }

    /// <summary>Contract 1.29 (B-23): licence auto-claim — the SKU a member gets at their first token for a resource they hold no licence of.</summary>
    [HttpGet("license-auto-claim")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<LicenseAutoClaimPolicyDto>> GetLicenseAutoClaim(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetLicenseAutoClaimPolicy(), ct));

    [HttpPut("license-auto-claim")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<LicenseAutoClaimPolicyDto>> SetLicenseAutoClaim([FromBody] SetLicenseAutoClaimPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>
    /// Contract 1.42 (docs/00 D113): self-service sign-up — people of the listed verified domains may create their own member account after
    /// proving their mailbox; they join the listed static groups.
    /// </summary>
    [HttpGet("self-service-signup")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<SelfServiceSignUpPolicyDto>> GetSelfServiceSignUp(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetSelfServiceSignUpPolicy(), ct));

    [HttpPut("self-service-signup")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<SelfServiceSignUpPolicyDto>> SetSelfServiceSignUp([FromBody] SetSelfServiceSignUpPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.57 (B-49, docs/00 D135): the organisation's own process for licence requests instead of asking in BlueID.</summary>
    [HttpGet("license-requests")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Admin.LicenseRequestPolicyDto>> GetLicenseRequests(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetLicenseRequestPolicy(), ct));

    [HttpPut("license-requests")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.LicenseRequestPolicyDto>> SetLicenseRequests([FromBody] Application.Features.Admin.SetLicenseRequestPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.83 (B-60, docs/00 D166): who gets new features of the products early.</summary>
    [HttpGet("release-track")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Admin.ReleaseTrackPolicyDto>> GetReleaseTrack(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetReleaseTrackPolicy(), ct));

    [HttpPut("release-track")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.ReleaseTrackPolicyDto>> SetReleaseTrack([FromBody] Application.Features.Admin.SetReleaseTrackPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.89 (B-61, docs/00 D171): one switch over guests in every collaboration group.</summary>
    [HttpGet("collaboration-groups")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Admin.CollaborationGroupPolicyDto>> GetCollaborationGroups(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.GetCollaborationGroupPolicy(), ct));

    [HttpPut("collaboration-groups")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Admin.CollaborationGroupPolicyDto>> SetCollaborationGroups([FromBody] Application.Features.Admin.SetCollaborationGroupPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.42 (docs/00 D117): certificate-based sign-in of the tenant (needs at least one root CA to turn on).</summary>
    [HttpGet("certificate-auth")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<CertificateAuthPolicyDto>> GetCertificateAuth(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetCertificateAuthPolicy(), ct));

    [HttpPut("certificate-auth")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<CertificateAuthPolicyDto>> SetCertificateAuth([FromBody] SetCertificateAuthPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>Contract 1.28 (B-22): group naming (prefix, suffix, blocked words) and expiry. ETag; If-Match on PUT is optional.</summary>
    [HttpGet("groups")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<GroupPolicyDto>> GetGroups(CancellationToken ct)
    {
        var result = await mediator.Send(new GetGroupPolicy(), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }

    [HttpPut("groups")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<GroupPolicyDto>> SetGroups([FromBody] SetGroupPolicyBody body, CancellationToken ct)
    {
        var ifMatch = Request.Headers.IfMatch.ToString();
        var result = await mediator.Send(new SetGroupPolicy(body, string.IsNullOrEmpty(ifMatch) ? null : ifMatch), ct);
        Response.Headers.ETag = result.ETag;
        return ApiResponses.Ok(result.Policy);
    }
}

/// <summary>Platform operators: which product may call which product on a user's behalf (Token Exchange, docs/05 9).</summary>
[ApiController]
[Route("admin/v1/platform/exchange-rules")]
public sealed class PlatformExchangeRulesController(Application.OAuth.ExchangeRules rules, ICurrentUser me, Infrastructure.Persistence.BlueIdDbContext db)
    : ControllerBase
{
    // The permission comes only with the platform role; the platform-tenant check is the second lock, as for every platform feature.
    [HttpGet]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<IReadOnlyList<Application.OAuth.ExchangeRuleDto>>> List(CancellationToken ct)
    {
        await Application.Features.Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        return ApiResponses.Ok(await rules.ListAsync(ct));
    }

    [HttpPut]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<Application.OAuth.ExchangeRuleDto>> Set([FromBody] RuleBody body, CancellationToken ct)
    {
        await Application.Features.Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        return ApiResponses.Ok(await rules.SetAsync(body.From ?? "", body.To ?? "", body.Scopes ?? [], me.Actor, ct));
    }

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<object?>> Remove(Guid id, CancellationToken ct)
    {
        await Application.Features.Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        await rules.RemoveAsync(id, me.Actor, ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record RuleBody(string? From, string? To, IReadOnlyList<string>? Scopes);
}

/// <summary>
/// Contract 1.35 (B-30, docs/00 D75): platform operators review what publishers list in the application catalog before other tenants see it.
/// The handlers check the platform tenant as well (PlatformGuard).
/// </summary>
[ApiController]
[Route("admin/v1/platform/catalog-reviews")]
public sealed class PlatformCatalogReviewsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Admin.CatalogReviewDto>>> List([FromQuery] string? status, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.ListCatalogReviews(status), ct));

    [HttpPost("{applicationId:guid}/approve")]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<Application.Features.Admin.CatalogReviewDto>> Approve(Guid applicationId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.DecideCatalogReview(applicationId, true, null), ct));

    [HttpPost("{applicationId:guid}/reject")]
    [RequirePermission(Permissions.PlatformAppsWrite)]
    public async Task<ApiResponse<Application.Features.Admin.CatalogReviewDto>> Reject(Guid applicationId, [FromBody] RejectBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Admin.DecideCatalogReview(applicationId, false, body.Reason), ct));

    public sealed record RejectBody(string? Reason);
}

/// <summary>Guests of the administrator's tenant (PROMPT 6.4): invitations and periodic review.</summary>
[ApiController]
[Route("admin/v1/guests")]
public sealed class AdminGuestsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<Application.Features.Guests.GuestDto>>> List(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Guests.ListGuests(), ct));

    [HttpPost("invitations")]
    [RequirePermission(Permissions.GuestsInvite)]
    public async Task<ActionResult<ApiResponse<Application.Features.Guests.GuestDto>>> Invite([FromBody] Application.Features.Guests.InviteGuest body, CancellationToken ct)
    {
        var g = await mediator.Send(body, ct);
        return Created($"/admin/v1/users/{g.Id}", ApiResponses.Ok(g));
    }

    [HttpPost("{id:guid}/review")]
    [RequirePermission(Permissions.UsersWrite)]
    public async Task<ApiResponse<Application.Features.Guests.GuestDto>> Review(Guid id, [FromBody] ReviewBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Guests.ReviewGuest(id, body.ExpiresInDays), ct));

    public sealed record ReviewBody(int ExpiresInDays);
}

/// <summary>Cross-tenant access settings of the administrator's tenant (PROMPT 6.4).</summary>
[ApiController]
[Route("admin/v1/policies/cross-tenant")]
public sealed class AdminCrossTenantController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Guests.CrossTenantDto>> Get(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Guests.GetCrossTenant(), ct));

    [HttpPut]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Guests.CrossTenantDto>> Set([FromBody] Application.Features.Guests.SetCrossTenant body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("partners/{partnerTenantId:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Guests.CrossTenantDto>> Remove(Guid partnerTenantId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Guests.RemoveCrossTenant(partnerTenantId), ct));
}

/// <summary>Contract 1.26 (BlueChat R1, docs/00 D61): who may invite guests (also through products) and which domains.</summary>
[ApiController]
[Route("admin/v1/policies/guest-invitations")]
public sealed class AdminGuestInvitationPolicyController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<Application.Features.Guests.GuestInvitationPolicyDto>> Get(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new Application.Features.Guests.GetGuestInvitationPolicy(), ct));

    [HttpPut]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<Application.Features.Guests.GuestInvitationPolicyDto>> Set([FromBody] Application.Features.Guests.SetGuestInvitationPolicy body,
        CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));
}

/// <summary>Body of <c>PATCH /admin/v1/domains/{id}</c> (contract 1.21).</summary>
public sealed record DomainChange(IReadOnlyList<string>? SupportedServices);

/// <summary>docs/00 D91: when the pass starts (default now), how long it lasts (10..1440 minutes, default 60), one sign-in only (default).</summary>
public sealed record AccessPassBody(DateTimeOffset? StartsAt, int? LifetimeMinutes, bool? OneTime);

/// <summary>docs/00 D94: serial, base32 secret, 30/60-second step (default 30), 6/8 digits (default 6), a code the token shows now.</summary>
public sealed record OathTokenBody(string? Serial, string? Secret, int? Period, int? Digits, string? Code);
