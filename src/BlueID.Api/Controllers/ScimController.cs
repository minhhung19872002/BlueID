using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Provisioning;
using BlueID.Application.Scim;
using BlueID.Infrastructure.Configuration;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// SCIM 2.0 service provider (RFC 7644) for one tenant: <c>/scim/v2/{tenantId}</c>. Answers and errors use the SCIM shapes,
/// not BlueID's <c>{ success, data }</c> envelope (PROMPT 6.10, docs/05 2). Versions (contract 1.21, docs/00 D52): every resource has
/// <c>meta.version</c> and an <c>ETag</c> header; If-None-Match on GET gives 304, If-Match on PUT/PATCH/DELETE is checked atomically (412).
/// Lists sort by <c>sortBy</c>/<c>sortOrder</c>.
/// </summary>
[ApiController]
[Route("scim/v2/{tenantId:guid}")]
[RequireProvisioningClient("scim/v2")]
public sealed class ScimController(ScimService scim, ScimBulk bulk, BidSettings settings) : ControllerBase
{
    private string BaseUrl(Guid tenantId) => $"{settings.Issuer.TrimEnd('/')}/scim/v2/{tenantId}";

    [HttpGet("ServiceProviderConfig")]
    public Task<IActionResult> Config(Guid tenantId, CancellationToken ct) =>
        Run((_, _) => Task.FromResult<(int, JsonObject?)>((200, ScimResources.ServiceProviderConfig(BaseUrl(tenantId)))));

    [HttpGet("ResourceTypes")]
    public Task<IActionResult> ResourceTypes(Guid tenantId, CancellationToken ct) =>
        Run(async (c, _) => (200, ScimResources.ResourceTypes(BaseUrl(tenantId), (await scim.OrganisationAttributesAsync(c.TenantId, ct)).Count > 0)));

    [HttpGet("ResourceTypes/{name}")]
    public Task<IActionResult> ResourceType(Guid tenantId, string name, CancellationToken ct) =>
        Run(async (c, _) =>
        {
            var match = ScimResources.ResourceTypes(BaseUrl(tenantId), (await scim.OrganisationAttributesAsync(c.TenantId, ct)).Count > 0)["Resources"]!.AsArray().OfType<JsonObject>()
                            .FirstOrDefault(r => string.Equals(r["id"]?.ToString(), name, StringComparison.OrdinalIgnoreCase))
                        ?? throw ScimException.NotFound($"Resource type {name} not found.");
            return (200, (JsonObject)match.DeepClone());
        });

    [HttpGet("Schemas")]
    public Task<IActionResult> Schemas(Guid tenantId, CancellationToken ct) =>
        Run(async (c, _) => (200, ScimResources.Schemas(BaseUrl(tenantId), await scim.OrganisationAttributesAsync(c.TenantId, ct))));

    [HttpGet("Schemas/{id}")]
    public Task<IActionResult> Schema(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, _) => (200,
            ScimResources.AllSchemas(BaseUrl(tenantId), await scim.OrganisationAttributesAsync(c.TenantId, ct)).FirstOrDefault(s => string.Equals(s["id"]?.ToString(), id, StringComparison.OrdinalIgnoreCase))
            ?? throw ScimException.NotFound($"Schema {id} not found.")));

    [HttpGet("Users")]
    public Task<IActionResult> ListUsers(Guid tenantId, [FromQuery] string? filter, [FromQuery] int? startIndex, [FromQuery] int? count,
        [FromQuery] string? attributes, [FromQuery] string? excludedAttributes, [FromQuery] string? sortBy, [FromQuery] string? sortOrder, CancellationToken ct) =>
        Run(async (c, _) => (200, await scim.ListUsersAsync(c, BaseUrl(tenantId), filter, startIndex, count, attributes, excludedAttributes, sortBy, sortOrder, ct)));

    [HttpGet("Users/{id}")]
    public Task<IActionResult> GetUser(Guid tenantId, string id, [FromQuery] string? attributes, [FromQuery] string? excludedAttributes, CancellationToken ct) =>
        Run(async (c, _) => Read(await scim.GetUserAsync(c, BaseUrl(tenantId), Id(id), attributes, excludedAttributes, ct)));

    [HttpPost("Users")]
    public Task<IActionResult> CreateUser(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) => Tagged(201, await scim.CreateUserAsync(c, BaseUrl(tenantId), Json(body), ct)));

    [HttpPut("Users/{id}")]
    public Task<IActionResult> ReplaceUser(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, body) => Tagged(200, await scim.ReplaceUserAsync(c, BaseUrl(tenantId), Id(id), Json(body), IfMatch, ct)));

    [HttpPatch("Users/{id}")]
    public Task<IActionResult> PatchUser(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, body) => Tagged(200, await scim.PatchUserAsync(c, BaseUrl(tenantId), Id(id), Json(body), IfMatch, ct)));

    [HttpDelete("Users/{id}")]
    public Task<IActionResult> DeleteUser(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, _) =>
        {
            await scim.DeleteUserAsync(c, Id(id), IfMatch, ct);
            return (204, null);
        });

    [HttpGet("Groups")]
    public Task<IActionResult> ListGroups(Guid tenantId, [FromQuery] string? filter, [FromQuery] int? startIndex, [FromQuery] int? count,
        [FromQuery] string? attributes, [FromQuery] string? excludedAttributes, [FromQuery] string? sortBy, [FromQuery] string? sortOrder, CancellationToken ct) =>
        Run(async (c, _) => (200, await scim.ListGroupsAsync(c, BaseUrl(tenantId), filter, startIndex, count, attributes, excludedAttributes, sortBy, sortOrder, ct)));

    [HttpGet("Groups/{id}")]
    public Task<IActionResult> GetGroup(Guid tenantId, string id, [FromQuery] string? attributes, [FromQuery] string? excludedAttributes, CancellationToken ct) =>
        Run(async (c, _) => Read(await scim.GetGroupAsync(c, BaseUrl(tenantId), Id(id), attributes, excludedAttributes, ct)));

    [HttpPost("Groups")]
    public Task<IActionResult> CreateGroup(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) => Tagged(201, await scim.CreateGroupAsync(c, BaseUrl(tenantId), Json(body), ct)));

    [HttpPut("Groups/{id}")]
    public Task<IActionResult> ReplaceGroup(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, body) => Tagged(200, await scim.ReplaceGroupAsync(c, BaseUrl(tenantId), Id(id), Json(body), IfMatch, ct)));

    [HttpPatch("Groups/{id}")]
    public Task<IActionResult> PatchGroup(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, body) =>
        {
            Response.Headers.ETag = await scim.PatchGroupAsync(c, BaseUrl(tenantId), Id(id), Json(body), IfMatch, ct);
            return (204, null);
        });

    [HttpDelete("Groups/{id}")]
    public Task<IActionResult> DeleteGroup(Guid tenantId, string id, CancellationToken ct) =>
        Run(async (c, _) =>
        {
            await scim.DeleteGroupAsync(c, Id(id), IfMatch, ct);
            return (204, null);
        });

    /// <summary>RFC 7644 3.7 (contract 1.42, docs/00 D116): the batch an HR source sends; 200 with one result per operation.</summary>
    [HttpPost("Bulk")]
    public Task<IActionResult> Bulk(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) => (200, await bulk.RunAsync(c, BaseUrl(tenantId), Json(body), ct)));

    private string? IfMatch => Request.Headers.IfMatch.Count > 0 ? Request.Headers.IfMatch.ToString() : null;

    /// <summary>A resource with its version: ETag header (and meta.version in the body).</summary>
    private (int, JsonObject?) Tagged(int status, (JsonObject Body, string Version) r)
    {
        Response.Headers.ETag = r.Version;
        return (status, r.Body);
    }

    /// <summary>GET of one resource: 304 when the caller already holds this version (If-None-Match).</summary>
    private (int, JsonObject?) Read((JsonObject Body, string Version) r)
    {
        Response.Headers.ETag = r.Version;
        return Request.Headers.IfNoneMatch.Count > 0 && ScimVersions.Matches(Request.Headers.IfNoneMatch.ToString(), r.Version) ? (304, null) : (200, r.Body);
    }

    /// <summary>
    /// A query in the body instead of the URL (RFC 7644 3.4.3): <c>{ filter, startIndex, count, attributes[], excludedAttributes[], sortBy, sortOrder }</c>.
    /// </summary>
    private sealed record Search(string? Filter, int? StartIndex, int? Count, string? Attributes, string? Excluded, string? SortBy, string? SortOrder);

    private static Search ReadSearch(byte[] body)
    {
        var e = Json(body);
        string? Text(string name) => e.TryGetProperty(name, out var v) ? v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Array => string.Join(',', v.EnumerateArray().Select(x => x.GetString())),
            _ => null,
        } : null;
        int? Number(string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : null;
        if (e.ValueKind != JsonValueKind.Object)
        {
            throw ScimException.InvalidValue("A SearchRequest object is expected.");
        }

        return new Search(Text("filter"), Number("startIndex"), Number("count"), Text("attributes"), Text("excludedAttributes"), Text("sortBy"), Text("sortOrder"));
    }

    [HttpPost("Users/.search")]
    public Task<IActionResult> SearchUsers(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) =>
        {
            var q = ReadSearch(body);
            return (200, await scim.ListUsersAsync(c, BaseUrl(tenantId), q.Filter, q.StartIndex, q.Count, q.Attributes, q.Excluded, q.SortBy, q.SortOrder, ct));
        });

    [HttpPost("Groups/.search")]
    public Task<IActionResult> SearchGroups(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) =>
        {
            var q = ReadSearch(body);
            return (200, await scim.ListGroupsAsync(c, BaseUrl(tenantId), q.Filter, q.StartIndex, q.Count, q.Attributes, q.Excluded, q.SortBy, q.SortOrder, ct));
        });

    /// <summary>
    /// Search over every resource type: people first, then groups; a type that cannot apply the filter is left out. sortBy orders within
    /// each type (an attribute only one type has is refused by the other: that type is left out, like a filter it cannot apply).
    /// </summary>
    [HttpPost(".search")]
    public Task<IActionResult> SearchAll(Guid tenantId, CancellationToken ct) =>
        Run(async (c, body) =>
        {
            var q = ReadSearch(body);
            var start = Math.Max(1, q.StartIndex ?? 1);
            var count = Math.Clamp(q.Count ?? 100, 0, ScimResources.MaxPage);
            JsonObject? users = null, groups = null;
            ScimException? lastError = null;
            try
            {
                users = await scim.ListUsersAsync(c, BaseUrl(tenantId), q.Filter, start, count, q.Attributes, q.Excluded, q.SortBy, q.SortOrder, ct);
            }
            catch (ScimException e) when (e.ScimType is "invalidFilter" or "invalidValue")
            {
                lastError = e;
            }

            var usersTotal = users?["totalResults"]?.GetValue<long>() ?? 0;
            var usersShown = (users?["Resources"] as JsonArray)?.Count ?? 0;
            try
            {
                var groupStart = (int)Math.Max(1, start - usersTotal);
                groups = await scim.ListGroupsAsync(c, BaseUrl(tenantId), q.Filter, groupStart, Math.Max(0, count - usersShown), q.Attributes, q.Excluded,
                    q.SortBy, q.SortOrder, ct);
            }
            catch (ScimException e) when (e.ScimType is "invalidFilter" or "invalidValue")
            {
                lastError = e;
            }

            if (users is null && groups is null)
            {
                throw lastError!;
            }

            var items = new List<JsonObject>();
            items.AddRange((users?["Resources"] as JsonArray ?? []).OfType<JsonObject>().Select(x => (JsonObject)x.DeepClone()));
            items.AddRange((groups?["Resources"] as JsonArray ?? []).OfType<JsonObject>().Select(x => (JsonObject)x.DeepClone()));
            return (200, ScimResources.List(items, usersTotal + (groups?["totalResults"]?.GetValue<long>() ?? 0), start));
        });

    /// <summary>The discovery resources are read-only (RFC 7644 4): other methods are 405, in the SCIM error shape.</summary>
    [AcceptVerbs("POST", "PUT", "PATCH", "DELETE", Route = "ServiceProviderConfig")]
    [AcceptVerbs("POST", "PUT", "PATCH", "DELETE", Route = "ResourceTypes")]
    [AcceptVerbs("POST", "PUT", "PATCH", "DELETE", Route = "ResourceTypes/{name}")]
    [AcceptVerbs("POST", "PUT", "PATCH", "DELETE", Route = "Schemas")]
    [AcceptVerbs("POST", "PUT", "PATCH", "DELETE", Route = "Schemas/{id}")]
    public IActionResult ReadOnly()
    {
        Response.Headers.Allow = "GET";
        return Scim(405, ScimResources.Error(405, null, "This resource is read-only."));
    }

    /// <summary>Anything else under the tenant's SCIM base: 404 in the SCIM error shape.</summary>
    [Route("{*rest}", Order = 1000)]
    public IActionResult Unknown(string rest) => Scim(404, ScimResources.Error(404, null, $"/{rest} is not a SCIM endpoint of BlueID."));

    /// <summary>An id that is not a BlueID id names nothing: 404, like any unknown id.</summary>
    private static Guid Id(string raw) => Guid.TryParse(raw, out var g) ? g : throw ScimException.NotFound($"{raw} not found.");

    private static JsonElement Json(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 32 });
            return doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new ScimException(400, "invalidSyntax", "The body is not valid JSON.");
        }
    }

    private async Task<IActionResult> Run(Func<ScimCaller, byte[], Task<(int Status, JsonObject? Body)>> action)
    {
        try
        {
            var caller = (ScimCaller)HttpContext.Items[RequireProvisioningClientAttribute.CallerKey]!;
            var body = (byte[])HttpContext.Items[RequireProvisioningClientAttribute.BodyKey]!;
            var (status, result) = await action(caller, body);
            if (status == 201 && result?["meta"]?["location"]?.ToString() is { } location)
            {
                Response.Headers.Location = location;
            }

            return status switch
            {
                204 => NoContent(),
                304 => StatusCode(304),
                _ => Scim(status, result!),
            };
        }
        catch (ScimException e)
        {
            return Scim(e.Status, ScimResources.Error(e.Status, e.ScimType, e.Message));
        }
    }

    private static ContentResult Scim(int status, JsonObject body) =>
        new() { StatusCode = status, ContentType = ScimResources.MediaType, Content = body.ToJsonString() };
}
