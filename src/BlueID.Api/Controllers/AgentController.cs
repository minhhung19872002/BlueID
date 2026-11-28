using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Provisioning;
using BlueID.Application.Scim;
using BlueID.Domain;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// The outbound channel of BlueID Connect agents (PROMPT 6.10, docs/00 D25): every call comes from inside the customer's
/// network, signed by the agent's key. Pass-through checks are long-polled; the agent answers each one it claimed.
/// </summary>
[ApiController]
[Route("agent/v1/{tenantId:guid}")]
[RequireProvisioningClient("agent/v1")]
public sealed class AgentController(PassThrough passThrough, IDirectoryWriter writer, TimeProvider clock) : ControllerBase
{
    private ScimCaller Caller => (ScimCaller)HttpContext.Items[RequireProvisioningClientAttribute.CallerKey]!;

    private byte[] Body => (byte[])HttpContext.Items[RequireProvisioningClientAttribute.BodyKey]!;

    /// <summary>Waits up to <c>wait</c> seconds (≤ 25) for a password check; 204 when none came.</summary>
    [HttpGet("pass-through/next")]
    public async Task<IActionResult> Next(Guid tenantId, [FromQuery] int? wait, CancellationToken ct)
    {
        if (Caller.Kind != ProvisioningKind.Agent)
        {
            return Forbid();
        }

        var until = clock.GetUtcNow() + TimeSpan.FromSeconds(Math.Clamp(wait ?? 20, 0, 25));
        while (true)
        {
            if (await passThrough.ClaimAsync(tenantId, Caller.ClientId, ct) is { } task)
            {
                return Ok(task);
            }

            if (clock.GetUtcNow() >= until)
            {
                return NoContent();
            }

            await Task.Delay(TimeSpan.FromMilliseconds(200), ct);
        }
    }

    public sealed record Answer(string Result);

    /// <summary>The outcome of a check: "valid", "invalid" or "error" (directory unreachable…).</summary>
    [HttpPost("pass-through/{id:guid}")]
    public async Task<IActionResult> Respond(Guid tenantId, Guid id, CancellationToken ct)
    {
        var answer = JsonSerializer.Deserialize<Answer>(Body, JsonSerializerOptions.Web);
        var state = answer?.Result switch
        {
            "valid" => PassThroughState.Valid,
            "invalid" => PassThroughState.Invalid,
            "error" => PassThroughState.Failed,
            _ => (PassThroughState?)null,
        };
        if (state is null)
        {
            return BadRequest();
        }

        return await passThrough.AnswerAsync(tenantId, Caller.ClientId, id, state.Value, ct) ? NoContent() : NotFound();
    }

    /// <summary>What the last sync did (counts, errors); shown to administrators.</summary>
    [HttpPost("sync-report")]
    public async Task<IActionResult> Report(Guid tenantId, CancellationToken ct)
    {
        try
        {
            using var doc = JsonDocument.Parse(Body, new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object || Body.Length > 16 * 1024)
            {
                return BadRequest();
            }

            await writer.RecordSyncReportAsync(tenantId, Caller.ClientId, doc.RootElement.GetRawText(), ct);
            return NoContent();
        }
        catch (JsonException)
        {
            return BadRequest();
        }
    }
}
