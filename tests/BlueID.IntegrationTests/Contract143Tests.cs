using System.Buffers.Binary;
using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.43 (docs/05 8.7, docs/00 D120, D121): an administrator sets a person's photo (BlueAdmin B-34); what restoring a deleted
/// person does with names, addresses and the unit (B-33, B-47); clearing fields and creating people inside a unit (B-35).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract143Tests(StackFixture stack)
{
    private const int MaxBytes = 256 * 1024;

    [Fact]
    public async Task An_administrator_sets_replaces_and_removes_a_photo()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "photo");
        var path = $"/admin/v1/users/{person.Id}/photo";
        (await CodeAsync(admin, HttpMethod.Get, path, null)).Should().Be((HttpStatusCode.NotFound, "photo_not_found", null));

        var sent = new Dictionary<int, string> { [48] = Png(48), [96] = Jpeg(96), [240] = Png(240) };
        await OkAsync(admin, HttpMethod.Put, path, Sizes(sent[48], sent[96], sent[240]));
        var first = await EtagAsync(admin, person.Id);
        first.Should().NotBeNullOrEmpty();
        foreach (var (size, picture) in sent)
        {
            var (type, bytes) = await PictureAsync(admin, $"{path}?size={size}");
            type.Should().Be(size == 96 ? "image/jpeg" : "image/png");
            bytes.Should().Equal(Convert.FromBase64String(picture), "the picture is served as it was sent");
        }

        (await CodeAsync(admin, HttpMethod.Get, path + "?size=64", null)).Code.Should().Be("photo_not_found");

        await OkAsync(admin, HttpMethod.Put, path, Sizes(Png(48), Png(96), Png(240, MaxBytes)));
        (await EtagAsync(admin, person.Id)).Should().NotBeNullOrEmpty().And.NotBe(first, "products see a new picture by its etag");

        await OkAsync(admin, HttpMethod.Delete, path, null);
        (await EtagAsync(admin, person.Id)).Should().BeNull();
        await OkAsync(admin, HttpMethod.Delete, path, null);

        // A body without sizes removes the photo too: the contract warns about it.
        await OkAsync(admin, HttpMethod.Put, path, Sizes(Png(48), Png(96), Png(240)));
        await OkAsync(admin, HttpMethod.Put, path, new { });
        (await EtagAsync(admin, person.Id)).Should().BeNull();

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var changed = await db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == person.Id && e.EventType == "user.updated").Select(e => e.Payload).ToListAsync();
        changed.Should().NotBeEmpty().And.OnlyContain(p => JsonDocument.Parse(p, default).RootElement.GetProperty("changed")[0].GetString() == "photo");
    }

    [Fact]
    public async Task A_wrong_picture_is_refused_and_the_old_one_stays()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "wrong");
        var path = $"/admin/v1/users/{person.Id}/photo";
        await OkAsync(admin, HttpMethod.Put, path, Sizes(Png(48), Png(96), Png(240)));
        var before = await EtagAsync(admin, person.Id);

        var required = (HttpStatusCode.BadRequest, "photo_sizes_required", "sizes");
        (await PutAsync(new() { ["48"] = Png(48), ["96"] = Png(96) })).Should().Be(required, "all three sizes are needed");
        (await PutAsync(new())).Should().Be(required);
        (await PutAsync(new() { ["48"] = Png(48), ["96"] = Png(96), ["240"] = Png(240), ["64"] = Png(64) })).Should().Be(required);
        (await PutAsync(new() { ["048"] = Png(48), ["96"] = Png(96), ["240"] = Png(240) })).Should().Be(required);
        (await PutAsync(new() { ["99999999999"] = Png(48), ["96"] = Png(96), ["240"] = Png(240) })).Should().Be(required, "a huge number is a wrong key, not a crash");
        (await PutAsync(new() { ["large"] = Png(48), ["96"] = Png(96), ["240"] = Png(240) })).Should().Be(required);

        var invalid = (HttpStatusCode.BadRequest, "photo_invalid", "sizes.240");
        (await PutAsync(With240("data:image/png;base64," + Png(240)))).Should().Be(invalid, "plain base64, not a data: URL");
        (await PutAsync(With240(""))).Should().Be(invalid);
        (await PutAsync(With240(Png(96)))).Should().Be(invalid, "the pixels must match the key");
        (await PutAsync(With240(Png(240, height: 200)))).Should().Be(invalid, "the picture is square");
        (await PutAsync(With240(Png(240, MaxBytes + 1)))).Should().Be(invalid);
        (await PutAsync(With240(Convert.ToBase64String("RIFF____WEBPVP8 "u8)))).Should().Be(invalid, "PNG and JPEG only");
        (await EtagAsync(admin, person.Id)).Should().Be(before);

        Task<(HttpStatusCode, string?, string?)> PutAsync(Dictionary<string, string> sizes) => CodeAsync(admin, HttpMethod.Put, path, new { sizes });
        static Dictionary<string, string> With240(string picture) => new() { ["48"] = Png(48), ["96"] = Png(96), ["240"] = picture };
    }

    [Fact]
    public async Task Resource_accounts_have_photos_and_unit_administrators_stay_in_their_unit()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, room) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/resource-accounts",
            new { kind = "ROOM", userPrincipalName = "room-" + Guid.NewGuid().ToString("N")[..6] + "@" + t.Domain, displayName = "Room" });
        ((int)status).Should().BeInRange(200, 201, room.ToString());
        await OkAsync(admin, HttpMethod.Put, $"/admin/v1/users/{room.GetProperty("data").GetProperty("id").GetGuid()}/photo", Sizes(Png(48), Png(96), Png(240)));

        var (_, unit) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/org-units", new { name = "North" });
        var unitId = unit.GetProperty("data").GetProperty("id").GetGuid();
        var inside = await PersonAsync(t, "inside");
        var outside = await PersonAsync(t, "outside");
        var regional = await PersonAsync(t, "regional");
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.SetOrgUnitAsync(t.Id, inside.Id, unitId, Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, regional.Id, AdminRoles.UserAdmin, AdminScope.OrgUnit, unitId, Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(regional.UserPrincipalName);
        await OkAsync(cookie, HttpMethod.Put, $"/admin/v1/users/{inside.Id}/photo", Sizes(Png(48), Png(96), Png(240)));
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/users/{outside.Id}/photo", Sizes(Png(48), Png(96), Png(240)))).Status.Should().Be(HttpStatusCode.NotFound);
        var plain = await stack.CookieOfAsync(outside.UserPrincipalName);
        (await stack.ApiAsync(plain, HttpMethod.Put, $"/admin/v1/users/{inside.Id}/photo", Sizes(Png(48), Png(96), Png(240)))).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    // ---- B-33, B-47: restoring a deleted person --------------------------------------------------------------------------------------

    [Fact]
    public async Task Names_and_addresses_of_a_deleted_person_stay_theirs_until_the_purge()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "leaver");
        var other = await PersonAsync(t, "other");
        var alias = "nick-" + Guid.NewGuid().ToString("N")[..6] + "@" + t.Domain;
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/aliases", new { address = alias });
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}", null);

        foreach (var name in new[] { person.UserPrincipalName, alias })
        {
            (await CodeAsync(admin, HttpMethod.Post, "/admin/v1/users", NewPerson(name))).Status.Should().Be(HttpStatusCode.Conflict);
            (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/users/{other.Id}/rename", new { userPrincipalName = name })).Status.Should().Be(HttpStatusCode.Conflict);
            (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/users/{other.Id}/aliases", new { address = name })).Should().Be((HttpStatusCode.Conflict, "address_taken", null));
            (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Team", type = "MAIL_SECURITY", mail = name })).Status
                .Should().Be(HttpStatusCode.Conflict);
        }

        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/restore", null);
        var (_, back) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{person.Id}");
        back.GetProperty("data").GetProperty("userPrincipalName").GetString().Should().Be(person.UserPrincipalName);
        back.GetProperty("data").GetProperty("addresses").EnumerateArray().Select(a => a.GetProperty("address").GetString())
            .Should().BeEquivalentTo([person.UserPrincipalName, alias]);

        // Not deleted any more: a second restore finds nobody. After a purge the names are free at once.
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/restore", null)).Should().Be((HttpStatusCode.NotFound, "user_not_found", null));
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}", null);
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}/permanent", null);
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{other.Id}/aliases", new { address = alias });
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users", NewPerson(person.UserPrincipalName))).Status.Should().Be(HttpStatusCode.Created);
    }

    [Fact]
    public async Task A_person_whose_unit_is_gone_comes_back_outside_any_unit()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var unit = await UnitAsync(admin, "Closing");
        var person = await PersonAsync(t, "closing");
        await OkAsync(admin, HttpMethod.Put, $"/admin/v1/users/{person.Id}/org-unit", new { orgUnitId = unit });
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{person.Id}", null);
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/org-units/{unit}", null);
        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/restore");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("orgUnitId").ValueKind.Should().Be(JsonValueKind.Null);
    }

    // ---- B-35: clearing fields, creating inside a unit --------------------------------------------------------------------------------

    [Fact]
    public async Task An_empty_text_clears_a_field_and_null_keeps_it()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var person = await PersonAsync(t, "fields");
        var path = $"/admin/v1/users/{person.Id}";
        var fields = new Dictionary<string, string>
        {
            ["givenName"] = "An", ["familyName"] = "Nguyễn", ["jobTitle"] = "Kế toán", ["department"] = "Tài chính", ["office"] = "Hà Nội",
            ["mobilePhone"] = "+84 900 000 001", ["businessPhone"] = "+84 24 0000 0001", ["employeeId"] = "E-1", ["usageLocation"] = "VN",
            ["locale"] = "vi", ["timeZone"] = "Asia/Ho_Chi_Minh", ["hourCycle"] = "h23",
        };
        await OkAsync(admin, HttpMethod.Patch, path, fields);
        await OkAsync(admin, HttpMethod.Patch, path, fields.ToDictionary(f => f.Key, _ => (string?)null));
        var kept = await PersonJsonAsync();
        fields.Keys.Should().AllSatisfy(k => kept.GetProperty(k).GetString().Should().Be(fields[k], k + ": null keeps the value"));

        await OkAsync(admin, HttpMethod.Patch, path, fields.ToDictionary(f => f.Key, _ => ""));
        var cleared = await PersonJsonAsync();
        fields.Keys.Should().AllSatisfy(k => cleared.GetProperty(k).ValueKind.Should().Be(JsonValueKind.Null, k + ": an empty text clears it"));
        (await CodeAsync(admin, HttpMethod.Patch, path, new { displayName = "" })).Should().Be((HttpStatusCode.BadRequest, "display_name_invalid", "displayName"));

        async Task<JsonElement> PersonJsonAsync() => (await stack.ApiAsync(admin, HttpMethod.Get, path)).Body.GetProperty("data");
    }

    [Fact]
    public async Task A_unit_administrator_creates_people_only_inside_the_unit()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var north = await UnitAsync(admin, "North");
        var hanoi = await UnitAsync(admin, "Hà Nội", north);
        var south = await UnitAsync(admin, "South");
        var regional = await PersonAsync(t, "regional");
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
                .AssignAdminRoleAsync(t.Id, regional.Id, AdminRoles.UserAdmin, AdminScope.OrgUnit, north, Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(regional.UserPrincipalName);
        foreach (var unit in new[] { north, hanoi })
        {
            var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/users", NewPerson(Name(), unit));
            status.Should().Be(HttpStatusCode.Created, body.ToString());
            body.GetProperty("data").GetProperty("orgUnitId").GetGuid().Should().Be(unit);
        }

        // BUG-155: a user administrator reads and writes people; passwords belong to the helpdesk role.
        var (_, access) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/me/admin-access");
        access.GetProperty("data").GetProperty("orgUnitPermissions").EnumerateArray().Select(p => p.GetString())
            .Should().Equal("directory.groups.read", "directory.groups.write", "directory.users.read", "directory.users.write");
        // What the form needs: the verified domains and the names of the units.
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/domains")).Body.GetProperty("data").EnumerateArray()
            .Should().Contain(d => d.GetProperty("name").GetString() == t.Domain && d.GetProperty("verified").GetBoolean());
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/org-units")).Body.GetProperty("data").EnumerateArray().Select(u => u.GetProperty("id").GetGuid())
            .Should().Contain([north, hanoi, south]);

        foreach (var unit in new Guid?[] { null, south, Guid.NewGuid() })
        {
            (await CodeAsync(cookie, HttpMethod.Post, "/admin/v1/users", NewPerson(Name(), unit))).Should().Be((HttpStatusCode.Forbidden, "org_unit_outside_scope", null));
        }

        // A tenant-wide administrator naming a unit that does not exist creates nobody.
        var lost = Name();
        (await CodeAsync(admin, HttpMethod.Post, "/admin/v1/users", NewPerson(lost, Guid.NewGuid()))).Should().Be((HttpStatusCode.NotFound, "org_unit_not_found", null));
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users", NewPerson(lost, south))).Status.Should().Be(HttpStatusCode.Created);

        string Name() => "new-" + Guid.NewGuid().ToString("N")[..8] + "@" + t.Domain;
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private static object Sizes(string s48, string s96, string s240) => new { sizes = new Dictionary<string, string> { ["48"] = s48, ["96"] = s96, ["240"] = s240 } };

    private static string Png(int width, int length = 33, int? height = null)
    {
        var bytes = new byte[length];
        new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, (byte)'I', (byte)'H', (byte)'D', (byte)'R' }.CopyTo(bytes, 0);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(16), (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(20), (uint)(height ?? width));
        return Convert.ToBase64String(bytes);
    }

    private static string Jpeg(int size)
    {
        byte[] bytes = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 0, 0, 0, 1, 1, 0x11, 0, 0xFF, 0xD9];
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), (ushort)size);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), (ushort)size);
        return Convert.ToBase64String(bytes);
    }

    private static object NewPerson(string userPrincipalName, Guid? orgUnitId = null) =>
        new { userPrincipalName, displayName = "New Person", password = "Lantern-Orchid-Twenty", mustChangePassword = false, orgUnitId };

    private async Task<Guid> UnitAsync(string cookie, string name, Guid? parentId = null)
    {
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/org-units", new { name, parentId });
        return body.GetProperty("data").GetProperty("id").GetGuid();
    }

    private async Task OkAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, response.ToString());
    }

    private async Task<(HttpStatusCode Status, string? Code, string? Field)> CodeAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        var error = response.GetProperty("errors")[0];
        return (status, error.GetProperty("code").GetString(), error.GetProperty("field").GetString());
    }

    private async Task<(string? Type, byte[] Bytes)> PictureAsync(string cookie, string path)
    {
        using var client = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", cookie);
        using var response = await client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        return (response.Content.Headers.ContentType?.MediaType, await response.Content.ReadAsByteArrayAsync());
    }

    private async Task<string?> EtagAsync(string cookie, Guid userId)
    {
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{userId}");
        return body.GetProperty("data").TryGetProperty("photo", out var p) && p.ValueKind == JsonValueKind.Object ? p.GetProperty("etag").GetString() : null;
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c143-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new TestTenant(tenant.Id, domain, admin);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
