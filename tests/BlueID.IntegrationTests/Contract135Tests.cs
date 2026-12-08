using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.35 (BlueAdmin B-30, docs/00 D75): a publisher lists its multi-tenant application, a platform operator reviews it before other tenants
/// see it, other tenants browse the catalog and add it; a later change waits for review while the approved version stays visible.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract135Tests(StackFixture stack)
{
    [Fact]
    public async Task A_listing_is_reviewed_before_other_tenants_see_it_and_a_change_waits_for_review_again()
    {
        var publisher = await TenantAsync("pub");
        var consumer = await TenantAsync("use");
        var (appId, clientId, name) = await AppAsync(publisher, multiTenant: true);
        var pub = await stack.CookieOfAsync(publisher.Admin);
        var use = await stack.CookieOfAsync(consumer.Admin);
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var listing = $"/admin/v1/applications/{appId}/listing";

        var (_, empty) = await stack.ApiAsync(pub, HttpMethod.Get, listing);
        empty.GetProperty("data").GetProperty("listed").GetBoolean().Should().BeFalse();
        empty.GetProperty("data").GetProperty("status").ValueKind.Should().Be(JsonValueKind.Null);

        var body = new
        {
            listed = true, description = "Expense reports for teams", category = "finance", homepageUrl = "https://expense.example",
            privacyUrl = "https://expense.example/privacy", termsUrl = (string?)null,
        };
        (await stack.ApiAsync(pub, HttpMethod.Put, listing, body with { category = "MAGIC" })).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(pub, HttpMethod.Put, listing, body with { homepageUrl = "http://expense.example" })).Status.Should().Be(HttpStatusCode.BadRequest);
        var (saved, savedBody) = await stack.ApiAsync(pub, HttpMethod.Put, listing, body);
        saved.Should().Be(HttpStatusCode.OK, savedBody.ToString());
        savedBody.GetProperty("data").GetProperty("status").GetString().Should().Be("PENDING_REVIEW");
        savedBody.GetProperty("data").GetProperty("category").GetString().Should().Be("FINANCE");
        savedBody.GetProperty("data").GetProperty("visible").GetBoolean().Should().BeFalse();
        (await CatalogItemAsync(use, name)).Should().BeNull("nothing is visible before an operator approves it");

        // The review queue: platform operators only.
        (await stack.ApiAsync(pub, HttpMethod.Get, "/admin/v1/platform/catalog-reviews")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(op, HttpMethod.Get, "/admin/v1/platform/catalog-reviews?status=MAYBE")).Status.Should().Be(HttpStatusCode.BadRequest);
        var review = await ReviewAsync(op, appId, "PENDING_REVIEW");
        review.GetProperty("clientId").GetString().Should().Be(clientId);
        review.GetProperty("publisherTenantId").GetString().Should().Be(publisher.Id.ToString("D"));
        review.GetProperty("redirectUris").EnumerateArray().Select(u => u.GetString()).Should().Equal(OAuthHelper.Redirect);
        review.GetProperty("previous").ValueKind.Should().Be(JsonValueKind.Null);

        (await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/reject", new { reason = "" })).Status
            .Should().Be(HttpStatusCode.BadRequest, "a rejection needs a reason");
        var (approved, approval) = await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/approve");
        approved.Should().Be(HttpStatusCode.OK, approval.ToString());
        approval.GetProperty("data").GetProperty("status").GetString().Should().Be("LISTED");
        (await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/approve")).Status.Should().Be(HttpStatusCode.Conflict);
        (await stack.MailToAsync(publisher.Admin)).Should().Contain(m => m.Subject.Contains("is in the application catalog"));

        // Other tenants see it; its own tenant does not.
        (await CatalogItemAsync(pub, name)).Should().BeNull();
        var item = (await CatalogItemAsync(use, name))!.Value;
        item.GetProperty("applicationId").GetString().Should().Be(appId.ToString("D"));
        item.GetProperty("clientId").GetString().Should().Be(clientId);
        item.GetProperty("description").GetString().Should().Be("Expense reports for teams");
        item.GetProperty("category").GetString().Should().Be("FINANCE");
        item.GetProperty("publisherDomain").GetString().Should().Be(publisher.Domain);
        item.GetProperty("verifiedPublisher").GetBoolean().Should().BeTrue();
        item.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()).Should().Contain(["openid", "t.read", "directory.readwrite"]);
        item.GetProperty("adminConsentScopes").EnumerateArray().Select(s => s.GetString()).Should().Equal("directory.readwrite");
        item.GetProperty("added").GetBoolean().Should().BeFalse();
        item.GetProperty("blocked").GetBoolean().Should().BeFalse();
        item.GetProperty("consented").GetBoolean().Should().BeFalse();
        (await stack.ApiAsync(use, HttpMethod.Get, "/admin/v1/applications/catalog?category=nope")).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(use, HttpMethod.Get, "/admin/v1/applications/catalog?cursor=%%%")).Status.Should().Be(HttpStatusCode.BadRequest);

        // Blocked (1.34): shown as blocked and not added; unblocked, it is added.
        (await stack.ApiAsync(use, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = appId })).Status.Should().Be(HttpStatusCode.OK);
        (await CatalogItemAsync(use, name))!.Value.GetProperty("blocked").GetBoolean().Should().BeTrue();
        var (refused, refusedBody) = await stack.ApiAsync(use, HttpMethod.Post, "/admin/v1/applications/external", new { clientId });
        refused.Should().Be(HttpStatusCode.Conflict);
        refusedBody.ToString().Should().Contain("app_blocked");
        (await stack.ApiAsync(use, HttpMethod.Delete, $"/admin/v1/applications/blocked/{appId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(use, HttpMethod.Post, "/admin/v1/applications/external", new { clientId })).Status.Should().Be(HttpStatusCode.OK);
        (await CatalogItemAsync(use, name))!.Value.GetProperty("added").GetBoolean().Should().BeTrue();

        // A change waits for review; the approved version stays visible meanwhile.
        (await stack.ApiAsync(pub, HttpMethod.Put, listing, body with { description = "Now with invoices" })).Status.Should().Be(HttpStatusCode.OK);
        (await CatalogItemAsync(use, name))!.Value.GetProperty("description").GetString().Should().Be("Expense reports for teams");
        var change = await ReviewAsync(op, appId, "PENDING_REVIEW");
        change.GetProperty("description").GetString().Should().Be("Now with invoices");
        change.GetProperty("previous").GetProperty("description").GetString().Should().Be("Expense reports for teams");

        // Rejected: hidden until the publisher sends a version the operators approve (D75); the publisher hears why.
        var (rejected, rejection) = await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/reject",
            new { reason = "The privacy page does not load" });
        rejected.Should().Be(HttpStatusCode.OK, rejection.ToString());
        rejection.GetProperty("data").GetProperty("status").GetString().Should().Be("REJECTED");
        (await CatalogItemAsync(use, name)).Should().BeNull();
        (await stack.MailToAsync(publisher.Admin)).Should().Contain(m => m.Subject.Contains("was not approved") && m.Body.Contains("The privacy page does not load"));
        var (_, after) = await stack.ApiAsync(pub, HttpMethod.Get, listing);
        after.GetProperty("data").GetProperty("status").GetString().Should().Be("REJECTED");
        after.GetProperty("data").GetProperty("reviewReason").GetString().Should().Be("The privacy page does not load");

        // A change to the application itself (a new redirect URI) after approval is reviewed again too.
        (await stack.ApiAsync(pub, HttpMethod.Put, listing, body)).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/approve")).Status.Should().Be(HttpStatusCode.OK);
        await using (var scope = stack.WebScope())
        {
            var apps = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictApplicationManager>();
            var entry = (await apps.FindByClientIdAsync(clientId))!;
            var descriptor = new OpenIddict.Abstractions.OpenIddictApplicationDescriptor();
            await apps.PopulateAsync(descriptor, entry);
            descriptor.RedirectUris.Add(new Uri("https://elsewhere.example/callback"));
            await apps.UpdateAsync(entry, descriptor);
        }

        (await ReviewAsync(op, appId, "PENDING_REVIEW")).GetProperty("redirectUris").EnumerateArray().Should().HaveCount(2);
        (await CatalogItemAsync(use, name)).Should().NotBeNull("the approved version stays visible while the change waits");

        // Withdrawn: out of the catalog and the queue.
        (await stack.ApiAsync(pub, HttpMethod.Put, listing, body with { listed = false })).Status.Should().Be(HttpStatusCode.OK);
        (await CatalogItemAsync(use, name)).Should().BeNull();
        var (gone, goneBody) = await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/catalog-reviews/{appId}/approve");
        gone.Should().Be(HttpStatusCode.NotFound);
        goneBody.ToString().Should().Contain("catalog_review_not_found");
    }

    [Fact]
    public async Task Only_the_publisher_lists_and_only_multi_tenant_applications()
    {
        var publisher = await TenantAsync("own");
        var other = await TenantAsync("oth");
        var (single, _, _) = await AppAsync(publisher, multiTenant: false);
        var (multi, _, _) = await AppAsync(publisher, multiTenant: true);
        var pub = await stack.CookieOfAsync(publisher.Admin);
        var oth = await stack.CookieOfAsync(other.Admin);
        var body = new { listed = true, description = "x", category = "OTHER", homepageUrl = "https://x.example" };

        var (status, error) = await stack.ApiAsync(pub, HttpMethod.Put, $"/admin/v1/applications/{single}/listing", body);
        status.Should().Be(HttpStatusCode.UnprocessableEntity);
        error.ToString().Should().Contain("app_not_multitenant");
        (await stack.ApiAsync(pub, HttpMethod.Get, $"/admin/v1/applications/{single}/listing")).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(oth, HttpMethod.Put, $"/admin/v1/applications/{multi}/listing", body)).Status.Should().Be(HttpStatusCode.NotFound);

        var member = await PersonAsync(publisher, "member");
        (await stack.ApiAsync(await stack.CookieOfAsync(member), HttpMethod.Put, $"/admin/v1/applications/{multi}/listing", body)).Status
            .Should().Be(HttpStatusCode.Forbidden);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<JsonElement?> CatalogItemAsync(string cookie, string name)
    {
        var (status, page) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/applications/catalog?search=" + Uri.EscapeDataString(name));
        status.Should().Be(HttpStatusCode.OK, page.ToString());
        var items = page.GetProperty("data").GetProperty("items").EnumerateArray().Where(i => i.GetProperty("application").GetString() == name).ToList();
        return items.Count == 0 ? null : items[0];
    }

    private async Task<JsonElement> ReviewAsync(string op, Guid appId, string status)
    {
        var (code, list) = await stack.ApiAsync(op, HttpMethod.Get, "/admin/v1/platform/catalog-reviews?status=" + status);
        code.Should().Be(HttpStatusCode.OK, list.ToString());
        return list.GetProperty("data").EnumerateArray().Should().ContainSingle(i => i.GetProperty("applicationId").GetString() == appId.ToString("D")).Subject;
    }

    private async Task<TestTenant> TenantAsync(string tag)
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c135" + tag + "-" + Guid.NewGuid().ToString("N")[..8];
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

    private async Task<(Guid Id, string ClientId, string Name)> AppAsync(TestTenant t, bool multiTenant)
    {
        var clientId = "t-cat-" + Guid.NewGuid().ToString("N")[..10];
        var name = "Expense " + clientId;
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(t.Id, new ClientDefinition(clientId, name,
            ApplicationKind.Public, [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [OAuthHelper.Api, DirectoryWorld.DirectoryResource],
            [.. ApplicationRegistry.OidcScopes, "t.read", "directory.readwrite"], MultiTenant: multiTenant, Publisher: "Expense Inc"), default);
        var id = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters()
            .Where(a => a.ClientId == clientId).Select(a => a.Id).SingleAsync();
        return (id, clientId, name);
    }

    private async Task<string> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        var user = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
        return user.UserPrincipalName;
    }
}
