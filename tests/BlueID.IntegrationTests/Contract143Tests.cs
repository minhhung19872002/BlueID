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

/// <summary>Contract 1.43 (docs/05 8.7 "Ảnh của người dùng", docs/00 D120, BlueAdmin B-34): an administrator sets a person's photo.</summary>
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
