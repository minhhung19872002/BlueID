using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Contract 1.87 (BlueAdmin B-58, docs/00 D170): organisations that administer this one, and the ones this one administers.</summary>
[ApiController]
[Route("admin/v1")]
public sealed class AdminPartnersController(ISender mediator) : ControllerBase
{
    [HttpGet("partners")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<PartnerDto>>> Partners(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListPartners(), ct));

    [HttpGet("partners/{id:guid}")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<PartnerDto>> Partner(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetPartner(id), ct));

    /// <summary>What an invitation asks for; a POST so the code stays out of addresses and logs.</summary>
    [HttpPost("partners/invitations/look")]
    [ReadOnlyPost]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<PartnerInvitationDto>> Look([FromBody] LookAtPartnerInvitation body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    /// <summary>The session must have used a second factor (403 <c>partner_mfa_required</c>).</summary>
    [HttpPost("partners/invitations/accept")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<PartnerDto>> Accept([FromBody] AcceptPartnerInvitation body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("partners/invitations/decline")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> Decline([FromBody] DeclinePartnerInvitation body, CancellationToken ct) => Done(await mediator.Send(body, ct));

    /// <summary>The last role ends the relationship.</summary>
    [HttpDelete("partners/{id:guid}/roles/{role}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<PartnerDto>> RemoveRole(Guid id, string role, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RemovePartnerRole(id, role), ct));

    [HttpPost("partners/{id:guid}/end")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<PartnerDto>> EndPartner(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new EndPartner(id), ct));

    [HttpGet("customers")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<CustomerDto>>> Customers(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListCustomers(), ct));

    [HttpGet("customers/{id:guid}")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<CustomerDto>> Customer(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetCustomer(id), ct));

    /// <summary>The admin roles an invitation may name.</summary>
    [HttpGet("customers/delegable-roles")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<string>>> DelegableRoles(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListDelegableRoles(), ct));

    [HttpGet("customers/invitations")]
    [RequirePermission(Permissions.RolesRead)]
    public async Task<ApiResponse<IReadOnlyList<CustomerInvitationDto>>> Invitations(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListCustomerInvitations(), ct));

    [HttpPost("customers/invitations")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<CreatedCustomerInvitationDto>> Invite([FromBody] InviteCustomer body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpDelete("customers/invitations/{id:guid}")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<object?>> Withdraw(Guid id, CancellationToken ct) => Done(await mediator.Send(new WithdrawCustomerInvitation(id), ct));

    /// <summary>The whole list of people who may enter, each with some of the accepted roles.</summary>
    [HttpPut("customers/{id:guid}/people")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<CustomerDto>> People(Guid id, [FromBody] PartnerPeopleBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetCustomerPeople(id, body.People), ct));

    [HttpPost("customers/{id:guid}/end")]
    [RequirePermission(Permissions.RolesWrite)]
    public async Task<ApiResponse<CustomerDto>> EndCustomer(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new EndCustomer(id), ct));

    private static ApiResponse<object?> Done(Unit _) => ApiResponses.Ok<object?>(null);

    public sealed record PartnerPeopleBody(IReadOnlyList<PartnerPersonInput>? People);
}
