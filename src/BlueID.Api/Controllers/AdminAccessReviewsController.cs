using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Access reviews (docs/00 D103, docs/13 row 18e).</summary>
[ApiController]
[Route("admin/v1/access-reviews")]
public sealed class AdminAccessReviewsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<AccessReviewDto>>> List(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListAccessReviews(), ct));

    [HttpGet("{id:guid}/items")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<AccessReviewItemDto>>> Items(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetAccessReviewItems(id), ct));

    [HttpPost]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessReviewDto>> Start([FromBody] StartAccessReview body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPost("{id:guid}/complete")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessReviewDto>> Complete(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new CompleteAccessReview(id), ct));

    /// <summary>Contract 1.60 (docs/00 D138): no further rounds; one in progress carries on.</summary>
    [HttpPost("{id:guid}/stop-repeating")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessReviewDto>> StopRepeating(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new StopRepeatingAccessReview(id), ct));

    [HttpPost("{id:guid}/cancel")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Cancel(Guid id, CancellationToken ct)
    {
        await mediator.Send(new CancelAccessReview(id), ct);
        return ApiResponses.Ok<object?>(null);
    }
}
