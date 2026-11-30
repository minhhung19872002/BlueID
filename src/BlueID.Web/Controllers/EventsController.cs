using BlueID.Application.Events;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Controllers;

/// <summary>
/// SET polling (RFC 8936, docs/05 7.4): a product's own application (client credentials, scope events.poll) fetches
/// and acknowledges the events of its resource — the fallback when pushes cannot reach it.
/// </summary>
[ApiController]
[IgnoreAntiforgeryToken]
public sealed class EventsController(BlueIdDbContext db, EventPoll poll) : ControllerBase
{
    [HttpPost("~/events/v1/poll")]
    [RequireScope("events.poll")]
    public async Task<IActionResult> Poll([FromBody] EventPoll.Request body, CancellationToken ct)
    {
        var caller = (DirectoryCaller)HttpContext.Items[DirectoryCaller.ItemKey]!;
        // docs/05 7.4: a first-party application bound to its resource.
        var resourceId = caller.ApplicationId is { } appId
            ? await db.ClientApplications.IgnoreQueryFilters().Where(a => a.Id == appId && a.DeletedAt == null && a.Enabled && a.FirstParty && a.Kind == ApplicationKind.Confidential).Select(a => a.ResourceId).FirstOrDefaultAsync(ct)
            : null;
        if (resourceId is not { } rid || !await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Id == rid && r.EventsEnabled && r.DeletedAt == null, ct))
        {
            // RFC 8936 2.4: errors use the SET error vocabulary.
            return StatusCode(StatusCodes.Status403Forbidden, new { err = "access_denied", description = "The client has no resource that receives events." });
        }

        var r = await poll.PollAsync(rid, body, ct);
        return Ok(new { sets = r.Sets, moreAvailable = r.MoreAvailable });
    }
}
