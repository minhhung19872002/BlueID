using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.23 (BlueAdmin B-03): the administration API's OpenAPI description is published at <c>/admin/v1/openapi.json</c> and is
/// the same document as <c>docs/openapi/admin-v1.json</c>. A change of /admin/v1 changes that file in the same commit — and so goes
/// through the contract (docs/05 9a: MINOR bump, history row). Regenerate with <c>BID_UPDATE_CONTRACT=1</c>.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class AdminOpenApiTests(StackFixture stack)
{
    private static string Published => Path.Combine(StackFixture.RepoRoot(), "docs", "openapi", "admin-v1.json");

    [Fact]
    public async Task The_published_description_is_the_one_the_api_serves()
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var res = await c.GetAsync("/admin/v1/openapi.json");
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        var served = JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
        served["paths"]!.AsObject().Select(p => p.Key).Should().OnlyContain(p => p.StartsWith("/admin/v1/", StringComparison.Ordinal));

        if (Environment.GetEnvironmentVariable("BID_UPDATE_CONTRACT") == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Published)!);
            await File.WriteAllTextAsync(Published, served.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }) + "\n");
        }

        var committed = JsonNode.Parse(await File.ReadAllTextAsync(Published))!;
        JsonNode.DeepEquals(served, committed).Should().BeTrue(
            "docs/openapi/admin-v1.json must match /admin/v1 — a change of the administration API is a contract change (regenerate with BID_UPDATE_CONTRACT=1)");
    }

    [Theory]
    [InlineData("directory")]
    [InlineData("me")]
    [InlineData("internal")]
    public async Task The_other_published_apis_match_their_committed_descriptions(string area)
    {
        // Contract 1.39 (PROMPT 5 "OpenAPI đầy đủ", BUG-140): same rule as /admin/v1 for /directory/v1, /me/v1, /internal/v1.
        var published = Path.Combine(StackFixture.RepoRoot(), "docs", "openapi", $"{area}-v1.json");
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var res = await c.GetAsync($"/{area}/v1/openapi.json");
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        var served = JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
        var paths = served["paths"]!.AsObject().Select(p => p.Key).ToList();
        paths.Should().NotBeEmpty().And.OnlyContain(p => p.StartsWith($"/{area}/v1/", StringComparison.Ordinal));

        if (Environment.GetEnvironmentVariable("BID_UPDATE_CONTRACT") == "1")
        {
            await File.WriteAllTextAsync(published, served.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }) + "\n");
        }

        JsonNode.DeepEquals(served, JsonNode.Parse(await File.ReadAllTextAsync(published))!).Should().BeTrue(
            $"docs/openapi/{area}-v1.json must match /{area}/v1 — a change of that API is a contract change (regenerate with BID_UPDATE_CONTRACT=1)");
    }

    [Fact]
    public async Task The_other_documents_are_not_published()
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        (await c.GetAsync("/admin/all/openapi.json")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await c.GetAsync("/all/v1/openapi.json")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await c.GetAsync("/admin/directory/openapi.json")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await c.GetAsync("/swagger/all/swagger.json")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
