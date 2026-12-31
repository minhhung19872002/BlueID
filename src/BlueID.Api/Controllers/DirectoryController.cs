using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Api.Controllers;

/// <summary>
/// The directory API for products and third-party applications (docs/05 8): bearer tokens for {issuer}/directory,
/// data of the token's tenant only. Reads: directory.read (a person, delegated) or directory.read.all (an application);
/// writes: the readwrite scopes plus the person's administrator role, or a first-party / administrator-consented
/// application. Writes go through the same directory writer as the portal.
/// </summary>
[ApiController]
[StrictBody]
[Route("directory/v1")]
public sealed class DirectoryController(DirectoryQueries queries, IDirectoryWriter writer, PermissionService permissions, BlueIdDbContext db) : ControllerBase
{
    private const string Read = "directory.read";
    private const string ReadAll = "directory.read.all";
    private const string ReadWrite = "directory.readwrite";
    private const string ReadWriteAll = "directory.readwrite.all";
    private const string Delta = "directory.delta";
    private const string GuestsInvite = "directory.guests.invite";

    private DirectoryCaller Caller => (DirectoryCaller)HttpContext.Items[DirectoryCaller.ItemKey]!;

    // ---------------- Users ----------------

    [HttpGet("users")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Users([FromQuery] string? filter, [FromQuery] string? select, [FromQuery] string? orderBy, [FromQuery] int top = 100,
        [FromQuery] string? cursor = null, [FromQuery] bool count = false, [FromQuery] string? withoutLicense = null, CancellationToken ct = default)
    {
        var page = await queries.UsersAsync(Caller.TenantId, filter, null, orderBy, top, cursor, count, null, ct, withoutLicense: withoutLicense);
        return Ok(ApiResponses.Ok(new BlueID.Application.Common.Page<object>([.. page.Items.Select(u => Select(u, select)).ToList()], page.NextCursor, page.Count)));
    }

    [HttpGet("users/{id}")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> GetUser(string id, [FromQuery] string? select, CancellationToken ct)
    {
        var dto = await queries.UserDtoAsync(await FindUserAsync(id, ct), ct);
        Response.Headers.ETag = dto.ETag;
        return Ok(ApiResponses.Ok(Select(dto, select)));
    }

    [HttpGet("users/{id}/manager")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Manager(string id, CancellationToken ct) =>
        await queries.ManagerAsync(await FindUserAsync(id, ct), ct) is { } m ? Ok(ApiResponses.Ok(m)) : NotFoundError("manager_not_found");

    [HttpGet("users/{id}/directReports")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> DirectReports(string id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.DirectReportsAsync(await FindUserAsync(id, ct), ct), nextCursor = (string?)null }));

    [HttpGet("users/{id}/memberOf")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> MemberOf(string id, CancellationToken ct) => await MemberOfAsync(id, false, ct);

    [HttpGet("users/{id}/transitiveMemberOf")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> TransitiveMemberOf(string id, CancellationToken ct) => await MemberOfAsync(id, true, ct);

    /// <summary>Contract 1.19 (R4 of BlueDrive): the whole organisation-unit tree of the tenant (id, parentId, name), one page.</summary>
    [HttpGet("orgUnits")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> OrgUnits(CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.OrgUnitsAsync(Caller.TenantId, ct), nextCursor = (string?)null }));

    [HttpGet("users/{id}/licenses")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Licenses(string id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.LicensesAsync(await FindUserAsync(id, ct), ct), nextCursor = (string?)null }));

    /// <summary>
    /// Contract 1.19 (R9 of BlueDrive, R2 of BlueMail): assign a licence directly — a tenant administrator's delegated token
    /// (directory.readwrite, licences.write) or an application with directory.readwrite.all. Same rules as the portal (seats are the
    /// subscription's business, resource accounts hold none). Answers the person's licences.
    /// </summary>
    [HttpPost("users/{id}/licenses")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> AssignLicense(string id, [FromBody] LicenseBody body, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.LicensesWrite, ct);
        var user = await FindUserAsync(id, ct);
        await writer.AssignLicenseAsync(Caller.TenantId, user.Id, null, body.Sku ?? "", Actor, ct, disabledPlans: body.DisabledPlans);
        return Ok(ApiResponses.Ok(new { items = await queries.LicensesAsync(user, ct), nextCursor = (string?)null }));
    }

    /// <summary>Contract 1.54 (B-46): the service plans the person's own assignment does not give; [] = all on.</summary>
    [HttpPut("users/{id}/licenses/{sku}")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> SetLicensePlans(string id, string sku, [FromBody] LicensePlansBody body, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.LicensesWrite, ct);
        var user = await FindUserAsync(id, ct);
        await writer.SetLicensePlansAsync(Caller.TenantId, user.Id, null, sku, body.DisabledPlans ?? [], Actor, ct);
        return Ok(ApiResponses.Ok(new { items = await queries.LicensesAsync(user, ct), nextCursor = (string?)null }));
    }

    [HttpDelete("users/{id}/licenses/{sku}")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> RemoveLicense(string id, string sku, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.LicensesWrite, ct);
        var user = await FindUserAsync(id, ct);
        await writer.RemoveLicenseAsync(Caller.TenantId, user.Id, null, sku, Actor, ct);
        return Ok(ApiResponses.Ok(new { items = await queries.LicensesAsync(user, ct), nextCursor = (string?)null }));
    }

    /// <summary>Contract 1.52 (B-44): the person's profile card: the fields the organisation chose, those with a value, in order (docs/05 8.7).</summary>
    [HttpGet("users/{id}/card")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Card(string id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(await HttpContext.RequestServices.GetRequiredService<ProfileCards>().ForUserAsync(await FindUserAsync(id, ct), ct)));

    /// <summary>Contract 1.51 (B-43): the theme the person sees in the products (docs/05 4.4); may be kept for five minutes.</summary>
    [HttpGet("users/{id}/theme")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Theme(string id, CancellationToken ct)
    {
        var user = await FindUserAsync(id, ct);
        if (Caller.UserId is { } me && me != user.Id && !await SeesAllGroupsAsync(ct))
        {
            // Somebody else's theme tells a group they are in, perhaps a private one.
            throw AppException.Forbidden();
        }

        Response.Headers.CacheControl = "private, max-age=300";
        return Ok(ApiResponses.Ok(await HttpContext.RequestServices.GetRequiredService<BlueID.Application.Directory.Themes>().ForUserAsync(Caller.TenantId, user.Id, ct)));
    }

    /// <summary>Contract 1.83 (B-60): whether the person gets new features early (docs/05 8.7); may be kept for five minutes.</summary>
    [HttpGet("users/{id}/releaseTrack")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> ReleaseTrack(string id, CancellationToken ct)
    {
        var user = await FindUserAsync(id, ct);
        if (Caller.UserId is { } me && me != user.Id && !await SeesAllGroupsAsync(ct))
        {
            // Somebody else's track tells a group they are in, perhaps a private one.
            throw AppException.Forbidden();
        }

        Response.Headers.CacheControl = "private, max-age=300";
        return Ok(ApiResponses.Ok(await HttpContext.RequestServices.GetRequiredService<ReleaseTracks>().ForUserAsync(Caller.TenantId, user.Id, ct)));
    }

    [HttpGet("users/{id}/photo")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Photo(string id, [FromQuery] int size = 96, CancellationToken ct = default)
    {
        if (size is not (48 or 96 or 240))
        {
            return Error(HttpStatusCode.BadRequest, "photo_size_invalid");
        }

        var user = await FindUserAsync(id, ct);
        var photo = user.PhotoKey is null ? null
            : await db.UserPhotos.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.UserId == user.Id && x.Size == size && x.DeletedAt == null, ct);
        if (photo is null)
        {
            return NotFoundError("photo_not_found");
        }

        Response.Headers.ETag = "\"" + user.PhotoKey + "\"";
        Response.Headers.CacheControl = "private, max-age=3600";
        return File(photo.Content, photo.ContentType);
    }

    [HttpPost("users")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> CreateUser([FromBody] DirectoryNewUser body, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.UsersWrite, ct);
        // Contract 1.19: accountType RESOURCE with resource { kind, capacity, location } makes a shared mailbox, room or equipment.
        var resource = body.AccountType is "RESOURCE";
        if (body.AccountType is not (null or "MEMBER" or "RESOURCE"))
        {
            throw new ValidationFailedException([new FieldError("accountType", "account_type_invalid")]);
        }

        var user = await writer.CreateUserAsync(Caller.TenantId, new NewUser(body.UserPrincipalName ?? "", body.DisplayName ?? "", body.GivenName, body.FamilyName,
            body.JobTitle, body.Department, body.Locale, body.TimeZone, body.Password, !resource && (body.MustChangePassword ?? true), ExternalId: body.ExternalId,
            AccountType: resource ? AccountType.Resource : AccountType.Member, ResourceKind: body.Resource?.Kind, Capacity: body.Resource?.Capacity,
            Location: body.Resource?.Location, Office: body.Office, MobilePhone: body.MobilePhone, UsageLocation: body.UsageLocation), Actor, ct);
        var dto = await queries.UserDtoAsync((await queries.FindUserAsync(Caller.TenantId, user.Id.ToString(), ct))!, ct);
        Response.Headers.ETag = dto.ETag;
        return Created($"/directory/v1/users/{user.Id}", ApiResponses.Ok(dto));
    }

    [HttpPatch("users/{id}")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> UpdateUser(string id, [FromBody] UserPatch body, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.UsersWrite, ct);
        var user = await FindUserAsync(id, ct);
        // Optimistic concurrency (docs/05 8.4): the caller states which version it changes.
        var ifMatch = Request.Headers.IfMatch.ToString();
        if (string.IsNullOrEmpty(ifMatch))
        {
            return Error(HttpStatusCode.PreconditionFailed, "if_match_required");
        }

        if (ifMatch != "*" && ifMatch != DirectoryQueries.ETagOf(user.UpdatedAt))
        {
            return Error(HttpStatusCode.PreconditionFailed, "etag_mismatch");
        }

        var updated = await writer.UpdateUserAsync(Caller.TenantId, user.Id, body, Actor, ct);
        var dto = await queries.UserDtoAsync(updated, ct);
        Response.Headers.ETag = dto.ETag;
        return Ok(ApiResponses.Ok(dto));
    }

    [HttpDelete("users/{id}")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> DeleteUser(string id, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.UsersWrite, ct);
        var user = await FindUserAsync(id, ct);
        if (user.Id == Caller.UserId)
        {
            return Error(HttpStatusCode.UnprocessableEntity, "cannot_disable_self");
        }

        await writer.DeleteUserAsync(Caller.TenantId, user.Id, Actor, ct);
        return NoContent();
    }

    [HttpGet("users/delta")]
    [RequireScope(Delta)]
    public async Task<IActionResult> UsersDelta([FromQuery] string? deltaToken, [FromQuery] string? cursor, [FromQuery] int top = 100, CancellationToken ct = default)
    {
        await EnsureDeltaAsync(ct);
        return Ok(ApiResponses.Ok(await queries.DeltaAsync(Caller.TenantId, "users", deltaToken, cursor, top, ct)));
    }

    // ---------------- Groups ----------------

    [HttpGet("groups")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Groups([FromQuery] string? filter, [FromQuery] string? select, [FromQuery] int top = 100, [FromQuery] string? cursor = null,
        [FromQuery] bool count = false, [FromQuery] bool? hasOwner = null, CancellationToken ct = default)
    {
        System.Linq.Expressions.Expression<Func<Group, bool>>? scope = null;
        if (Caller.UserId is { } me && !await SeesAllGroupsAsync(ct))
        {
            // A person sees public groups and the private ones they belong to or own.
            var mine = await queries.VisiblePrivateGroupsAsync(me, ct);
            scope = g => g.Visibility == GroupVisibility.Public || mine.Contains(g.Id);
        }

        var page = await queries.GroupsAsync(Caller.TenantId, filter, null, top, cursor, count, scope, ct, hasOwner);
        return Ok(ApiResponses.Ok(new BlueID.Application.Common.Page<object>([.. page.Items.Select(g => Select(g, select)).ToList()], page.NextCursor, page.Count)));
    }

    [HttpGet("groups/{id:guid}")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Group(Guid id, [FromQuery] string? select, CancellationToken ct) =>
        Ok(ApiResponses.Ok(Select(await queries.GroupDtoAsync(await FindGroupAsync(id, ct), ct), select)));

    [HttpGet("groups/{id:guid}/members")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Members(Guid id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.MembersAsync(await FindGroupAsync(id, ct), false, ct), nextCursor = (string?)null }));

    [HttpGet("groups/{id:guid}/transitiveMembers")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> TransitiveMembers(Guid id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.MembersAsync(await FindGroupAsync(id, ct), true, ct), nextCursor = (string?)null }));

    [HttpGet("groups/{id:guid}/owners")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Owners(Guid id, CancellationToken ct) =>
        Ok(ApiResponses.Ok(new { items = await queries.OwnersAsync(await FindGroupAsync(id, ct), ct), nextCursor = (string?)null }));

    [HttpPost("groups/{id:guid}/members")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> AddMember(Guid id, [FromBody] DirectoryMember body, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.GroupsWrite, ct);
        await EnsureGroupMayChangeAsync(id, ct);
        await writer.AddMemberAsync(Caller.TenantId, (await FindGroupAsync(id, ct)).Id, body.Type == "user" ? body.Id : null, body.Type == "group" ? body.Id : null, Actor, ct);
        return NoContent();
    }

    [HttpDelete("groups/{id:guid}/members/{memberId:guid}")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> RemoveMember(Guid id, Guid memberId, CancellationToken ct)
    {
        await EnsureCanWriteAsync(Permissions.GroupsWrite, ct);
        await EnsureGroupMayChangeAsync(id, ct);
        await writer.RemoveMemberAsync(Caller.TenantId, (await FindGroupAsync(id, ct)).Id, memberId, Actor, ct);
        return NoContent();
    }

    /// <summary>
    /// Contract 1.28 (B-22): renews a group. A delegated caller who owns the group may; otherwise as for any group write (groups.write,
    /// application tokens with .all).
    /// </summary>
    [HttpPost("groups/{id:guid}/renew")]
    [RequireScope(ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> RenewGroup(Guid id, CancellationToken ct)
    {
        var group = await FindGroupAsync(id, ct);
        var owner = Caller.UserId is { } me && Caller.Has(ReadWrite) &&
                    await db.GroupOwners.IgnoreQueryFilters().AnyAsync(o => o.GroupId == group.Id && o.UserId == me && o.DeletedAt == null, ct);
        if (!owner)
        {
            await EnsureCanWriteAsync(Permissions.GroupsWrite, ct);
        }

        var expiry = HttpContext.RequestServices.GetRequiredService<GroupExpiry>();
        return Ok(ApiResponses.Ok(await expiry.RenewAsync(Caller.TenantId, group.Id, Actor, ct)));
    }

    [HttpGet("groups/delta")]
    [RequireScope(Delta)]
    public async Task<IActionResult> GroupsDelta([FromQuery] string? deltaToken, [FromQuery] string? cursor, [FromQuery] int top = 100, CancellationToken ct = default)
    {
        await EnsureDeltaAsync(ct);
        return Ok(ApiResponses.Ok(await queries.DeltaAsync(Caller.TenantId, "groups", deltaToken, cursor, top, ct)));
    }

    /// <summary>Contract 1.20 (R4 of BlueDrive): delta of the organisation-unit tree (docs/05 8.5).</summary>
    [HttpGet("orgUnits/delta")]
    [RequireScope(Delta)]
    public async Task<IActionResult> OrgUnitsDelta([FromQuery] string? deltaToken, [FromQuery] string? cursor, [FromQuery] int top = 100, CancellationToken ct = default)
    {
        await EnsureDeltaAsync(ct);
        return Ok(ApiResponses.Ok(await queries.DeltaAsync(Caller.TenantId, "orgUnits", deltaToken, cursor, top, ct)));
    }

    // ---------------- Guests and other organisations (contract 1.26, BlueChat R1, R6) ----------------

    /// <summary>
    /// A person invites a guest through a product (docs/00 D61): delegated token with directory.guests.invite only — the tenant's guest
    /// invitation policy and the cross-tenant settings decide about that person. 201 with the new guest's id at once (usable before the
    /// guest accepts), 200 with <c>existing = true</c> when the address is already a guest here.
    /// </summary>
    [HttpPost("guests/invitations")]
    [RequireScope(GuestsInvite)]
    public async Task<IActionResult> InviteGuest([FromBody] GuestInvitationBody body, CancellationToken ct)
    {
        if (Caller.UserId is not { } me)
        {
            return Error(HttpStatusCode.Forbidden, "delegated_token_required");
        }

        var invitations = HttpContext.RequestServices.GetRequiredService<Application.Guests.Invitations>();
        var (guest, existing) = await invitations.InviteForPersonAsync(Caller.TenantId, me, body.Email ?? "", body.DisplayName, body.ExpiresInDays ?? 180, Actor, ct, body.GroupId);
        var dto = new
        {
            id = guest.Id, mail = guest.Mail, displayName = guest.DisplayName, userPrincipalName = guest.UserPrincipalName,
            invitationState = guest.InvitationState, expiresAt = guest.GuestExpiresAt, existing,
        };
        return existing ? Ok(ApiResponses.Ok(dto)) : Created($"/directory/v1/users/{guest.Id}", ApiResponses.Ok(dto));
    }

    /// <summary>
    /// Contract 1.53 (B-45, docs/00 D131): links that let members take over a group without an owner — the admin center's application, nobody signed
    /// in (administrators: /admin/v1/groups/{id}/owner-claims).
    /// </summary>
    [HttpPost("groups/{id:guid}/ownerClaims")]
    [RequireScope(BlueID.Application.OAuth.AdminCenter.OwnerClaimsScope)]
    public async Task<IActionResult> OwnerClaims(Guid id, [FromBody] OwnerClaimsBody body, CancellationToken ct)
    {
        if (Caller.Delegated)
        {
            throw AppException.Forbidden();
        }

        return Ok(ApiResponses.Ok(await HttpContext.RequestServices.GetRequiredService<OwnerClaims>().IssueAsync(Caller.TenantId, id, body, null, Actor, ct)));
    }

    /// <summary>
    /// What this tenant and another organisation (its id, or one of its verified domains) allow together (docs/00 D63): external access and
    /// direct connect, each way. Products check it before people of the two meet, and again on <c>tenant.cross_tenant_changed</c>.
    /// </summary>
    [HttpGet("crossTenantAccess/{partner}")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> CrossTenantAccess(string partner, CancellationToken ct)
    {
        var partnerId = await PartnerAsync(partner, ct);
        return Ok(ApiResponses.Ok(await AccessDtoAsync(partnerId, ct)));
    }

    /// <summary>
    /// A person of another organisation by e-mail address (docs/00 D63), for external access or direct connect: only when this tenant's
    /// people may reach that organisation's (either way of working); members that are active only. Refused before anyone is looked up.
    /// </summary>
    [HttpGet("external/users/by-address")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> ExternalUserByAddress([FromQuery] string? address, CancellationToken ct)
    {
        if (!BlueID.Infrastructure.Text.Identifiers.TryNormalizeAddress(address ?? "", out var normalized))
        {
            throw new ValidationFailedException([new FieldError("address", "email_invalid")]);
        }

        var partnerId = await PartnerAsync(BlueID.Infrastructure.Text.Identifiers.DomainOf(normalized), ct);
        var access = await HttpContext.RequestServices.GetRequiredService<Application.Guests.GuestAccess>().ExternalDecisionAsync(Caller.TenantId, partnerId, ct);
        if (!access.ExternalAccessOutbound && !access.DirectConnectOutbound)
        {
            return Error(HttpStatusCode.Forbidden, "cross_tenant_blocked");
        }

        var person = await (from a in db.UserAddresses.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            where a.Address == normalized && a.DeletedAt == null && u.TenantId == partnerId && u.DeletedAt == null &&
                                  u.AccountType == AccountType.Member && u.Status == UserStatus.Active
                            select new { u.Id, u.TenantId, u.DisplayName, u.Mail, u.UserPrincipalName }).AsNoTracking().FirstOrDefaultAsync(ct);
        if (person is null)
        {
            return NotFoundError("user_not_found");
        }

        return Ok(ApiResponses.Ok(new
        {
            person.Id, person.TenantId, person.DisplayName, person.Mail, person.UserPrincipalName, accountType = "MEMBER",
            access = await AccessDtoAsync(partnerId, ct),
        }));
    }

    private async Task<Guid> PartnerAsync(string partner, CancellationToken ct)
    {
        Guid? id;
        if (Guid.TryParse(partner, out var g))
        {
            id = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == g && t.DeletedAt == null).Select(t => (Guid?)t.Id).FirstOrDefaultAsync(ct);
        }
        else
        {
            id = BlueID.Infrastructure.Text.Identifiers.TryNormalizeDomain(partner.Trim().TrimStart('@'), out var domain)
                ? await db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null)
                    .Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct)
                : null;
        }

        return id switch
        {
            null => throw AppException.NotFound("partner_not_found"),
            { } same when same == Caller.TenantId => throw new ValidationFailedException([new FieldError("partner", "partner_is_self")]),
            { } found => found,
        };
    }

    private async Task<object> AccessDtoAsync(Guid partnerId, CancellationToken ct)
    {
        var d = await HttpContext.RequestServices.GetRequiredService<Application.Guests.GuestAccess>().ExternalDecisionAsync(Caller.TenantId, partnerId, ct);
        var name = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == partnerId).Select(t => t.Name).FirstAsync(ct);
        return new
        {
            partnerTenantId = partnerId, partnerName = name,
            externalAccess = new { outbound = d.ExternalAccessOutbound, inbound = d.ExternalAccessInbound },
            directConnect = new { outbound = d.DirectConnectOutbound, inbound = d.DirectConnectInbound },
        };
    }

    // ---------------- Tenant ----------------

    [HttpGet("domains")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Domains(CancellationToken ct) =>
        Ok(ApiResponses.Ok((await queries.DomainsAsync(Caller.TenantId, true, ct))
            .Select(d => new { name = d.Name, unicodeName = d.UnicodeName, verified = d.Verified, verifiedAt = d.VerifiedAt, isDefault = d.IsDefault, federated = d.Federated,
                supportedServices = d.SupportedServices, isPlatform = d.IsPlatform, isFallback = d.IsFallback })));

    [HttpGet("tenant")]
    [RequireScope(Read, ReadAll, ReadWrite, ReadWriteAll)]
    public async Task<IActionResult> Tenant(CancellationToken ct) => Ok(ApiResponses.Ok(await queries.TenantAsync(Caller.TenantId, ct)));

    // ---------------- Helpers ----------------

    private Actor Actor => new(Caller.UserId ?? Caller.ApplicationId, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
        Caller.Delegated ? "user" : "app");

    private async Task<User> FindUserAsync(string id, CancellationToken ct) =>
        await queries.FindUserAsync(Caller.TenantId, id, ct) ?? throw AppException.NotFound("user_not_found");

    private async Task<Group> FindGroupAsync(Guid id, CancellationToken ct)
    {
        var g = await queries.FindGroupAsync(Caller.TenantId, id, ct) ?? throw AppException.NotFound("group_not_found");
        if (g.Visibility == GroupVisibility.Private && Caller.UserId is { } me && !await SeesAllGroupsAsync(ct) &&
            !(await queries.VisiblePrivateGroupsAsync(me, ct)).Contains(g.Id))
        {
            throw AppException.NotFound("group_not_found");
        }

        return g;
    }

    private async Task<IActionResult> MemberOfAsync(string id, bool transitive, CancellationToken ct)
    {
        var groups = await queries.MemberOfAsync(await FindUserAsync(id, ct), transitive, ct);
        if (Caller.UserId is { } me && !await SeesAllGroupsAsync(ct))
        {
            var mine = await queries.VisiblePrivateGroupsAsync(me, ct);
            groups = groups.Where(g => g.Visibility == GroupVisibility.Public || mine.Contains(g.Id)).ToList();
        }

        return Ok(ApiResponses.Ok(new { items = groups, nextCursor = (string?)null }));
    }

    /// <summary>
    /// Delegated: the person's own administrator role, tenant-wide. Application: first-party, or a tenant administrator
    /// consented to it (docs/05 3.3).
    /// </summary>
    /// <summary>
    /// BUG-095: a delegated caller changes a privileged group only as a global administrator. An application acting as itself was
    /// admitted by a global administrator's consent (EnsureCanWriteAsync) and is not narrowed further here.
    /// </summary>
    /// <summary>
    /// BUG-097: on behalf of a person, the directory shows what that person may see — every group only for a tenant-wide reader of groups,
    /// whatever scope name the token carries. An application acting as itself (admitted by an administrator) sees the whole tenant.
    /// </summary>
    private async Task<bool> SeesAllGroupsAsync(CancellationToken ct) =>
        Caller.UserId is not { } me || (await permissions.TenantWideAsync(me, ct)).Contains(Permissions.GroupsRead);

    /// <summary>Delta returns every change, private groups' members included: an application, or a person who may read the whole tenant.</summary>
    private async Task EnsureDeltaAsync(CancellationToken ct)
    {
        if (Caller.UserId is { } me &&
            !(await permissions.TenantWideAsync(me, ct)).IsSupersetOf([Permissions.UsersRead, Permissions.GroupsRead]))
        {
            throw AppException.Forbidden();
        }
    }

    private async Task EnsureGroupMayChangeAsync(Guid groupId, CancellationToken ct)
    {
        if (Caller.Delegated)
        {
            await HttpContext.RequestServices.GetRequiredService<PrivilegedGroups>().EnsureMayChangeAsync(Caller.TenantId, groupId, Caller.UserId, ct);
        }
    }

    private async Task EnsureCanWriteAsync(string permission, CancellationToken ct)
    {
        if (Caller.UserId is { } me)
        {
            if (!Caller.Has(ReadWrite) || !(await permissions.TenantWideAsync(me, ct)).Contains(permission))
            {
                throw AppException.Forbidden();
            }

            return;
        }

        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstAsync(a => a.Id == Caller.ApplicationId, ct);
        var consented = app.FirstParty || await db.Consents.IgnoreQueryFilters().AnyAsync(c => c.ApplicationId == app.Id && c.TenantId == Caller.TenantId &&
                                                                                               c.UserId == null && c.RevokedAt == null && c.DeletedAt == null, ct);
        if (!Caller.Has(ReadWriteAll) || !consented)
        {
            throw AppException.Forbidden();
        }
    }

    /// <summary>"select=id,displayName,mail": only those fields (and always id).</summary>
    private static JsonNode Select<T>(T dto, string? select)
    {
        var node = JsonSerializer.SerializeToNode(dto, WebJson.Options)!.AsObject();
        if (string.IsNullOrWhiteSpace(select))
        {
            return node;
        }

        var keep = select.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Append("id").ToHashSet(StringComparer.Ordinal);
        foreach (var name in node.Select(kv => kv.Key).Where(k => !keep.Contains(k)).ToList())
        {
            node.Remove(name);
        }

        return node;
    }

    private ObjectResult Error(HttpStatusCode status, string code) => new(ApiResponses.Error(HttpContext, code)) { StatusCode = (int)status };

    private ObjectResult NotFoundError(string code) => Error(HttpStatusCode.NotFound, code);

    public sealed record DirectoryNewUser(string? UserPrincipalName, string? DisplayName, string? GivenName, string? FamilyName, string? JobTitle,
        string? Department, string? Locale, string? TimeZone, string? Password, bool? MustChangePassword, string? ExternalId,
        string? AccountType = null, ResourceAccountInput? Resource = null, string? Office = null, string? MobilePhone = null, string? UsageLocation = null);

    public sealed record DirectoryMember(string Type, Guid Id);

    public sealed record LicenseBody(string? Sku, IReadOnlyList<string>? DisabledPlans = null);

    public sealed record LicensePlansBody(IReadOnlyList<string>? DisabledPlans);

    /// <summary><c>groupId</c> (contract 1.49): a group the person owns; the guest becomes a member of it with the invitation.</summary>
    public sealed record GuestInvitationBody(string? Email, string? DisplayName, int? ExpiresInDays, Guid? GroupId = null);
}
