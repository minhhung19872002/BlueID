using System.Net;
using System.Text.Json;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.42 (docs/00 D116, docs/13 row 18j): an HR source sends worker records through SCIM Bulk with BlueID's HR extension.</summary>
public sealed partial class Phase10Tests
{
    private const string HrSchema = "urn:blueid:params:scim:schemas:extension:hr:1.0:User";
    private const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

    private static Dictionary<string, object?> Worker(string userName, string externalId, string number, string? hire, string? managerNumber = null,
        string title = "Engineer")
    {
        var hr = new Dictionary<string, object?> { ["hireDate"] = hire };
        if (managerNumber is not null)
        {
            hr["managerEmployeeNumber"] = managerNumber;
        }

        return new Dictionary<string, object?>
        {
            ["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User", Enterprise, HrSchema },
            ["userName"] = userName, ["externalId"] = externalId, ["displayName"] = "Worker " + number, ["title"] = title, ["active"] = true,
            [Enterprise] = new { employeeNumber = number, department = "Ops" },
            [HrSchema] = hr,
        };
    }

    private static object Bulk(params object[] operations) => new
    {
        schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:BulkRequest" },
        Operations = operations,
    };

    [Fact]
    public async Task An_HR_source_sends_worker_records_in_bulk_and_BlueID_matches_them_by_external_id()
    {
        await TenantAsync();
        var cfg = (await ScimAsync(HttpMethod.Get, Base + "/ServiceProviderConfig")).Body.GetProperty("bulk");
        cfg.GetProperty("supported").GetBoolean().Should().BeTrue();
        cfg.GetProperty("maxOperations").GetInt32().Should().Be(100);
        (await ScimAsync(HttpMethod.Get, Base + "/ResourceTypes/User")).Body.GetProperty("schemaExtensions").EnumerateArray()
            .Select(x => x.GetProperty("schema").GetString()).Should().Contain(HrSchema);

        var tag = Guid.NewGuid().ToString("N")[..6];
        var boss = $"boss.{tag}@{Domain}";
        var worker = $"worker.{tag}@{Domain}";
        var (status, body, _) = await ScimAsync(HttpMethod.Post, Base + "/Bulk", Bulk(
            new { method = "POST", bulkId = "m", path = "/Users", data = Worker(boss, "hr-m-" + tag, "M-" + tag, "2026-01-05") },
            new { method = "POST", bulkId = "w", path = "/Users", data = Worker(worker, "hr-w-" + tag, "W-" + tag, "2027-02-01", managerNumber: "M-" + tag) },
            new
            {
                method = "POST", bulkId = "g", path = "/Groups",
                data = new { schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = "HR Ops " + tag, members = new[] { new { value = "bulkId:w" } } },
            },
            new
            {
                method = "PATCH", path = "/Users/bulkId:w",
                data = new
                {
                    schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
                    Operations = new[] { new { op = "add", path = HrSchema + ":leaveDate", value = "2027-12-31" } },
                },
            },
            new { method = "POST", path = "/Users", data = Worker($"x.{tag}@{Domain}", "hr-x-" + tag, "X", null) },
            new { method = "POST", bulkId = "bad", path = "/Users", data = Worker($"y.{tag}@{Domain}", "hr-y-" + tag, "Y", "31/12/2027") },
            new { method = "DELETE", path = "/Users/bulkId:nothing" }));
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var results = body.GetProperty("Operations").EnumerateArray().ToList();
        results.Select(r => r.GetProperty("status").GetString()).Should().Equal("201", "201", "201", "200", "400", "400", "400");
        results[0].GetProperty("bulkId").GetString().Should().Be("m");
        results[5].GetProperty("response").GetProperty("detail").GetString().Should().Contain("hireDate");
        var bossId = Guid.Parse(results[0].GetProperty("location").GetString()!.Split('/')[^1]);
        var workerId = Guid.Parse(results[1].GetProperty("location").GetString()!.Split('/')[^1]);
        results[1].GetProperty("version").GetString().Should().StartWith("W/");

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.Id == workerId);
            w.EmployeeHireDate.Should().Be(new DateOnly(2027, 2, 1));
            w.EmployeeLeaveDate.Should().Be(new DateOnly(2027, 12, 31), "the PATCH in the same request named the worker by its bulkId");
            w.ManagerId.Should().Be(bossId, "managerEmployeeNumber names the manager of an earlier record");
            var group = await db.Groups.IgnoreQueryFilters().SingleAsync(g => g.DisplayName == "HR Ops " + tag);
            (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == group.Id && m.MemberUserId == workerId && m.DeletedAt == null)).Should().BeTrue();
            (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == $"y.{tag}@{Domain}")).Should().BeFalse("a refused record creates nobody");
        }

        // The resource shows the dates, never the write-only manager number.
        var (_, got, _) = await ScimAsync(HttpMethod.Get, $"{Base}/Users/{workerId}");
        got.GetProperty(HrSchema).GetProperty("hireDate").GetString().Should().Be("2027-02-01");
        got.GetProperty(HrSchema).TryGetProperty("managerEmployeeNumber", out _).Should().BeFalse();

        // The next batch sends the same worker again: matched by externalId, replaced (200), not a 409. failOnErrors stops after the first failure.
        var (again, second, _) = await ScimAsync(HttpMethod.Post, Base + "/Bulk", new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:BulkRequest" },
            failOnErrors = 1,
            Operations = new object[]
            {
                new { method = "POST", bulkId = "w2", path = "/Users", data = Worker(worker, "hr-w-" + tag, "W-" + tag, "2027-02-01", managerNumber: "M-" + tag, title: "Lead") },
                new { method = "POST", bulkId = "z", path = "/Users", data = Worker($"z.{tag}@{Domain}", "hr-z-" + tag, "Z", "2027-02-01", managerNumber: "NOBODY") },
                new { method = "DELETE", path = $"/Users/{bossId}" },
            },
        });
        again.Should().Be(HttpStatusCode.OK, second.ToString());
        var r2 = second.GetProperty("Operations").EnumerateArray().ToList();
        r2.Select(r => r.GetProperty("status").GetString()).Should().Equal(["200", "400"], "the third operation never ran");
        r2[0].GetProperty("location").GetString().Should().EndWith(workerId.ToString());
        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{bossId}")).Status.Should().Be(HttpStatusCode.OK);

        // A PUT without the HR extension (an identity provider that never knew it) leaves the dates alone.
        var plain = Worker(worker, "hr-w-" + tag, "W-" + tag, null, title: "Lead");
        plain.Remove(HrSchema);
        plain["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User", Enterprise };
        (await ScimAsync(HttpMethod.Put, $"{Base}/Users/{workerId}", plain)).Status.Should().Be(HttpStatusCode.OK);
        await using (var scope = stack.WebScope())
        {
            var w = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().SingleAsync(u => u.Id == workerId);
            w.JobTitle.Should().Be("Lead");
            w.EmployeeHireDate.Should().Be(new DateOnly(2027, 2, 1));
        }

        // Limits and shape.
        var tooMany = Enumerable.Range(0, 101).Select(i => (object)new { method = "DELETE", path = $"/Users/{Guid.NewGuid()}" }).ToArray();
        (await ScimAsync(HttpMethod.Post, Base + "/Bulk", Bulk(tooMany))).Status.Should().Be(HttpStatusCode.RequestEntityTooLarge);
        (await ScimAsync(HttpMethod.Post, Base + "/Bulk", new { Operations = new[] { new { method = "DELETE", path = "/Users/x" } } })).Status
            .Should().Be(HttpStatusCode.BadRequest, "schemas must name the BulkRequest message");
    }
}
