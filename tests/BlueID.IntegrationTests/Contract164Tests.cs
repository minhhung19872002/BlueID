using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.64 (docs/05 13.38, docs/00 D142): the data export keeps up with the tables, reviews wait while an organisation is suspended.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract164Tests(StackFixture stack)
{
    /// <summary>Entities about a person that the export shows, directly or through a list the account page has.</summary>
    private static readonly string[] Exported =
    [
        nameof(LicenseAssignment), nameof(GroupJoinRequest), nameof(LicenseRequest), nameof(Session), nameof(SignInLog), nameof(AdminRoleAssignment), nameof(AdminRoleEligibility),
        nameof(RoleActivationRequest), nameof(TermsAcceptance), nameof(FederatedIdentity), nameof(AppAssignment), nameof(AccessPackageAssignment), nameof(MfaMethod),
        nameof(KnownDevice), nameof(Consent), nameof(AppOwner), nameof(AppPassword), nameof(UserAddress), nameof(AppRoleAssignment),
    ];

    /// <summary>Entities about a person that the export leaves out, each with its reason.</summary>
    private static readonly Dictionary<string, string> LeftOut = new()
    {
        ["PasswordRecord"] = "secret", ["RecoveryCode"] = "secret", ["TemporaryAccessPass"] = "secret", ["EmailToken"] = "secret", ["PassThroughRequest"] = "secret, lives for seconds",
        ["MailMessage"] = "queue; the person has the mail", ["SessionClient"] = "part of a session", ["LogoutDelivery"] = "queue", ["ProvisionedObject"] = "copy in another application",
        ["GroupOwner"] = "shown as the groups' data", ["GroupOwnerClaim"] = "the group's housekeeping", ["UserPhoto"] = "the person's own picture, downloadable by itself",
        ["UserRisk"] = "the organisation's assessment (D142)", ["AccessReviewItem"] = "the organisation's assessment (D142)", ["LifecycleRun"] = "the organisation's process",
        ["EmergencyAccount"] = "the organisation's setting", ["LegalHold"] = "must not be told to the person", ["SupportGrant"] = "an operator's session, in the activity",
        ["SupportRequest"] = "an operator's request, not the person's data", ["SignUpRequest"] = "ends in the account itself", ["ApiRoleAssignment"] = "the organisation's setting for an API",
        ["PartnerPerson"] = "the organisation's setting; every entry is in the audit log",
    };

    [Fact]
    public void Every_table_about_a_person_is_exported_or_left_out_for_a_reason()
    {
        var about = typeof(User).Assembly.GetTypes().Where(t => t is { IsClass: true, IsAbstract: false } && t.GetProperty("UserId")?.PropertyType is { } p &&
                                                               (p == typeof(Guid) || p == typeof(Guid?))).Select(t => t.Name).ToList();
        about.Except(Exported).Except(LeftOut.Keys).Should().BeEmpty("a new table about a person belongs into ExportMyData, or into the list above with its reason");
        Exported.Concat(LeftOut.Keys).Except(about).Should().BeEmpty("the lists follow the code");
    }

    [Fact]
    public async Task The_export_has_what_the_person_asked_for_holds_and_accepted()
    {
        var t = await TenantAsync();
        var ann = await PersonAsync(t, "ann");
        var group = await GroupAsync(t, null, ann);
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var terms = new TermsOfUse { TenantId = t.Id, Name = "House rules", Text = "Be kind." };
            var package = new AccessPackage { TenantId = t.Id, Name = "Starter" };
            db.AddRange(terms, package,
                new TermsAcceptance { TenantId = t.Id, TermsId = terms.Id, UserId = ann.Id, Version = 1, AcceptedAt = DateTimeOffset.UtcNow },
                new AccessPackageAssignment { TenantId = t.Id, PackageId = package.Id, UserId = ann.Id, Status = "DENIED", Justification = "Project X" },
                new LicenseRequest { TenantId = t.Id, UserId = ann.Id, ProductSku = "MAIL_BASIC", Reason = "Mail please", RequestedAt = DateTimeOffset.UtcNow },
                new GroupJoinRequest { TenantId = t.Id, GroupId = group, UserId = ann.Id, Reason = "My team", RequestedAt = DateTimeOffset.UtcNow });
            return await db.SaveChangesAsync();
        });
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AssignAdminRoleAsync(t.Id, ann.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        }

        var (status, data) = await stack.ApiAsync(await stack.CookieOfAsync(ann.UserPrincipalName), HttpMethod.Get, "/me/v1/export");
        status.Should().Be(HttpStatusCode.OK, data.ToString());
        data.GetProperty("acceptedTerms")[0].GetProperty("terms").GetString().Should().Be("House rules");
        data.GetProperty("accessPackages")[0].GetProperty("reason").GetString().Should().Be("Project X");
        data.GetProperty("licenceRequests")[0].GetProperty("reason").GetString().Should().Be("Mail please");
        data.GetProperty("groupJoinRequests")[0].GetProperty("reason").GetString().Should().Be("My team");
        data.GetProperty("adminRoles")[0].GetProperty("role").GetString().Should().Be(AdminRoles.GlobalAdmin);
        foreach (var empty in new[] { "directLicences", "productRoles", "eligibleAdminRoles", "roleActivationRequests", "ownedApplications" })
        {
            data.GetProperty(empty).GetArrayLength().Should().Be(0);
        }
    }

    [Fact]
    public async Task A_review_waits_while_the_organisation_is_suspended_and_leaves_a_week_afterwards()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, keeper) = (await PersonAsync(t, "ann"), await PersonAsync(t, "keeper"));
        var group = await GroupAsync(t, keeper, ann);
        var started = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access-reviews",
            new { name = "Yearly", kind = "GROUP_MEMBERS", groupId = group, reviewers = "OWNERS", defaultDecision = "REMOVE", durationDays = 5, repeatMonths = 1 });
        started.Status.Should().Be(HttpStatusCode.OK, started.Body.ToString());
        var id = started.Body.GetProperty("data").GetProperty("id").GetGuid();

        await SuspendAsync(t.Id, true);
        await EndedAsync(id);
        await RunMonitorAsync();
        var waiting = await ReviewAsync(id);
        waiting.Status.Should().Be("ACTIVE", "nobody could answer");
        (await IsMemberAsync(group, ann.Id)).Should().BeTrue();

        await SuspendAsync(t.Id, false);
        await RunMonitorAsync();
        var open = await ReviewAsync(id);
        open.Status.Should().Be("ACTIVE");
        open.EndsAt.Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(7), TimeSpan.FromMinutes(5));
        open.PlannedDays.Should().NotBeNull("the next round lasts as long as this one was meant to");

        // Nobody answers in that week either: now the review ends as announced.
        await EndedAsync(id);
        await RunMonitorAsync();
        (await ReviewAsync(id)).Status.Should().Be("COMPLETED");
        (await IsMemberAsync(group, ann.Id)).Should().BeFalse();
    }

    private Task<int> RunMonitorAsync() => stack.Web.Services.GetRequiredService<AccessReviewMonitor>().RunOnceAsync(default);

    private async Task SuspendAsync(Guid tenant, bool suspended)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetTenantSuspendedAsync(tenant, suspended, null, Actor.System, default);
    }

    private Task<int> EndedAsync(Guid review) => new DirectoryWorld(stack).DbAsync(db => db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == review)
        .ExecuteUpdateAsync(s => s.SetProperty(r => r.EndsAt, DateTimeOffset.UtcNow.AddMinutes(-1))));

    private Task<AccessReview> ReviewAsync(Guid review) => new DirectoryWorld(stack).DbAsync(db => db.AccessReviews.IgnoreQueryFilters().AsNoTracking().FirstAsync(r => r.Id == review));

    private Task<bool> IsMemberAsync(Guid group, Guid user) => new DirectoryWorld(stack).DbAsync(db =>
        db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == group && m.MemberUserId == user && m.DeletedAt == null));

    private async Task<Guid> GroupAsync(TestTenant t, User? owner, params User[] members)
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var group = await w.CreateGroupAsync(t.Id, new NewGroup("Project " + Guid.NewGuid().ToString("N")[..6]), Actor.System, default);
        foreach (var m in members)
        {
            await w.AddMemberAsync(t.Id, group.Id, m.Id, null, Actor.System, default);
        }

        if (owner is not null)
        {
            await w.AddOwnerAsync(t.Id, group.Id, owner.Id, Actor.System, default);
        }

        return group.Id;
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c164-" + Guid.NewGuid().ToString("N")[..8];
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
