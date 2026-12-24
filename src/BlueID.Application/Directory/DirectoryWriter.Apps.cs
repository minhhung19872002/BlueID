using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>The tenant adds another publisher's multi-tenant application by its client_id (PROMPT 6.5).</summary>
    Task<TenantAppLink> AddExternalAppAsync(Guid tenantId, string clientId, Actor actor, CancellationToken ct);

    /// <summary>The tenant removes it: its people get no new tokens from it (authorize and refresh check the link).</summary>
    Task RemoveExternalAppAsync(Guid tenantId, Guid applicationId, Actor actor, CancellationToken ct);

    /// <summary>Creates (id null) or replaces a SAML application; inputs are validated by Features/Apps.</summary>
    /// <param name="keys">Single Logout and certificates (docs/00 D51); null keeps what is stored (none for a new application).</param>
    Task<SamlApplication> SaveSamlApplicationAsync(Guid tenantId, Guid? id, string name, string entityId, string acsUrl, SamlNameIdFormat format, string attributes,
        bool assignmentRequired, bool enabled, Actor actor, CancellationToken ct, SamlAppKeys? keys = null);

    Task DeleteSamlApplicationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>Only assigned people may sign in to this OIDC application.</summary>
    Task SetAssignmentRequiredAsync(Guid tenantId, Guid applicationId, bool required, Actor actor, CancellationToken ct);

    Task<AppAssignment> AssignAppAsync(Guid tenantId, Guid appId, Guid? userId, Guid? groupId, Actor actor, CancellationToken ct);

    Task UnassignAppAsync(Guid tenantId, Guid assignmentId, Actor actor, CancellationToken ct);

    /// <summary>Creates or changes the SCIM push of an application; null token, attributes or pushGroups = keep the stored ones.</summary>
    Task<OutboundProvisioning> SaveOutboundProvisioningAsync(Guid tenantId, Guid appId, string targetUrl, byte[]? tokenCiphertext, bool enabled, Actor actor,
        CancellationToken ct, string? attributes = null, bool? pushGroups = null);

    Task DeleteOutboundProvisioningAsync(Guid tenantId, Guid appId, Actor actor, CancellationToken ct);

    /// <summary>
    /// Contract 1.26 (BlueChat R2, docs/00 D62): the application's own API (api://{clientId}) and the Blue product resources pre-authorized for it
    /// (validated by the caller). Products hear app.preauthorization_changed.
    /// </summary>
    Task<ClientApplication> SetApplicationApiAsync(Guid tenantId, Guid applicationId, bool enabled, IReadOnlyList<ApiResource> preAuthorized, Actor actor,
        CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<ClientApplication> SetApplicationApiAsync(Guid tenantId, Guid applicationId, bool enabled, IReadOnlyList<ApiResource> preAuthorized, Actor actor,
        CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(a => a.Id == applicationId && a.TenantId == tenantId && a.DeletedAt == null && !a.FirstParty, ct)
                  ?? throw AppException.NotFound("application_not_found");
        return await InTransactionAsync(async () =>
        {
            var before = new { app.ApiEnabled, app.PreAuthorizedResources };
            app.ApiEnabled = enabled;
            app.PreAuthorizedResources = System.Text.Json.JsonSerializer.Serialize(preAuthorized.Select(r => r.Id));
            await db.SaveChangesAsync(ct);
            var api = OAuth.TabApis.IdentifierOf(app);
            await ChangeAsync(tenantId, "tenant", tenantId, "preauthorization_changed",
                new { applicationId = app.Id, clientId = app.ClientId, api, enabled, preAuthorizedResources = preAuthorized.Select(r => r.Identifier) }, ct,
                "app.preauthorization_changed");
            await audit.WriteAsync(Audit(actor, tenantId, "app.api_changed", "application", app.Id, before,
                new { enabled, api, preAuthorizedResources = preAuthorized.Select(r => r.Identifier) }), ct);
            return app;
        }, ct);
    }

    public async Task<TenantAppLink> AddExternalAppAsync(Guid tenantId, string clientId, Actor actor, CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
                      .FirstOrDefaultAsync(a => a.ClientId == clientId && a.DeletedAt == null && a.Enabled && !a.ConformanceTestClient, ct)
                  ?? throw AppException.NotFound("application_not_found");
        if (!app.MultiTenant || app.FirstParty || app.TenantId == tenantId)
        {
            // Own applications need no adding; first-party products serve every tenant; single-tenant ones stay with their publisher.
            throw AppException.Unprocessable("application_not_multi_tenant");
        }

        // Contract 1.35 (B-30): an application the tenant blocked (1.34) is not added (from the catalog or by client ID) until unblocked.
        if (await OAuth.BlockedApps.IsBlockedAsync(db, app.Id, tenantId, ct))
        {
            throw AppException.Conflict("app_blocked");
        }

        return await InTransactionAsync(async () =>
        {
            var link = new TenantAppLink { TenantId = tenantId, ApplicationId = app.Id };
            db.TenantAppLinks.Add(link);
            await SaveUniqueAsync(ct, ("ux_app_tenant_links", "application_already_added"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.external_added", "application", app.Id, null, new { app.ClientId, app.Name, app.Publisher }), ct);
            return link;
        }, ct);
    }

    public async Task RemoveExternalAppAsync(Guid tenantId, Guid applicationId, Actor actor, CancellationToken ct)
    {
        await InTransactionAsync(async () =>
        {
            var removed = await db.TenantAppLinks.IgnoreQueryFilters()
                .Where(l => l.TenantId == tenantId && l.ApplicationId == applicationId && l.DeletedAt == null)
                .ExecuteUpdateAsync(l => l.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            if (removed == 0)
            {
                throw AppException.NotFound("application_not_found");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "app.external_removed", "application", applicationId, null, null), ct);
            return true;
        }, ct);
    }

    public async Task<SamlApplication> SaveSamlApplicationAsync(Guid tenantId, Guid? id, string name, string entityId, string acsUrl, SamlNameIdFormat format,
        string attributes, bool assignmentRequired, bool enabled, Actor actor, CancellationToken ct, SamlAppKeys? keys = null) =>
        await InTransactionAsync(async () =>
        {
            var row = id is { } existing
                ? await db.SamlApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == existing && a.TenantId == tenantId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("application_not_found")
                : null;
            var before = row is null ? null : new { row.Name, row.EntityId, row.AcsUrl, row.AssignmentRequired, row.Enabled, row.SloUrl,
                SigningCertificate = Thumbprint(row.SigningCertificate), EncryptionCertificate = Thumbprint(row.EncryptionCertificate), row.EncryptionMethod };
            if (row is null)
            {
                row = new SamlApplication { TenantId = tenantId };
                db.SamlApplications.Add(row);
            }

            row.Name = name;
            row.EntityId = entityId;
            row.AcsUrl = acsUrl;
            row.NameIdFormat = format;
            row.Attributes = attributes;
            row.AssignmentRequired = assignmentRequired;
            row.Enabled = enabled;
            if (keys is not null)
            {
                row.SloUrl = keys.SloUrl;
                row.SigningCertificate = keys.SigningCertificate;
                row.EncryptionCertificate = keys.EncryptionCertificate;
                row.EncryptionMethod = keys.EncryptionMethod;
            }

            await SaveUniqueAsync(ct, ("ux_saml_applications_entity", "saml_entity_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "app.saml_created" : "app.saml_changed", "application", row.Id, before,
                new { name, entityId, acsUrl, assignmentRequired, enabled, row.SloUrl, SigningCertificate = Thumbprint(row.SigningCertificate),
                    EncryptionCertificate = Thumbprint(row.EncryptionCertificate), row.EncryptionMethod }), ct);
            return row;
        }, ct);

    public async Task DeleteSamlApplicationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.SamlApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == id && a.TenantId == tenantId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("application_not_found");
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            row.DeletedAt = now;
            await db.AppAssignments.IgnoreQueryFilters().Where(a => a.AppId == id && a.DeletedAt == null).ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.OutboundProvisionings.IgnoreQueryFilters().Where(o => o.AppId == id && o.DeletedAt == null)
                .ExecuteUpdateAsync(o => o.SetProperty(x => x.DeletedAt, now).SetProperty(x => x.TokenCiphertext, Array.Empty<byte>()), ct);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.saml_deleted", "application", id, new { row.Name, row.EntityId }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetAssignmentRequiredAsync(Guid tenantId, Guid applicationId, bool required, Actor actor, CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == applicationId && a.TenantId == tenantId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("application_not_found");
        await InTransactionAsync(async () =>
        {
            var before = app.AssignmentRequired;
            app.AssignmentRequired = required;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.assignment_required_set", "application", applicationId, new { assignmentRequired = before },
                new { assignmentRequired = required }), ct);
            return true;
        }, ct);
    }

    public async Task<AppAssignment> AssignAppAsync(Guid tenantId, Guid appId, Guid? userId, Guid? groupId, Actor actor, CancellationToken ct)
    {
        if ((userId is null) == (groupId is null))
        {
            throw new ValidationFailedException([new FieldError("member", "member_invalid")]);
        }

        await AppOfTenantAsync(tenantId, appId, ct);
        if (userId is { } u)
        {
            await FindUserAsync(tenantId, u, ct);
        }
        else
        {
            await FindGroupAsync(tenantId, groupId!.Value, ct);
        }

        return await InTransactionAsync(async () =>
        {
            var row = new AppAssignment { TenantId = tenantId, AppId = appId, UserId = userId, GroupId = groupId };
            db.AppAssignments.Add(row);
            await SaveUniqueAsync(ct, ("ux_app_assignments_user", "assignment_exists"), ("ux_app_assignments_group", "assignment_exists"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.assigned", "application", appId, null, new { userId, groupId }), ct);
            return row;
        }, ct);
    }

    public async Task UnassignAppAsync(Guid tenantId, Guid assignmentId, Actor actor, CancellationToken ct)
    {
        var row = await db.AppAssignments.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("assignment_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.unassigned", "application", row.AppId, new { row.UserId, row.GroupId }, null), ct);
            return true;
        }, ct);
    }

    public async Task<OutboundProvisioning> SaveOutboundProvisioningAsync(Guid tenantId, Guid appId, string targetUrl, byte[]? tokenCiphertext, bool enabled,
        Actor actor, CancellationToken ct, string? attributes = null, bool? pushGroups = null)
    {
        await AppOfTenantAsync(tenantId, appId, ct);
        return await InTransactionAsync(async () =>
        {
            var row = await db.OutboundProvisionings.IgnoreQueryFilters().FirstOrDefaultAsync(o => o.AppId == appId && o.DeletedAt == null, ct);
            if (row is null)
            {
                if (tokenCiphertext is null)
                {
                    throw new ValidationFailedException([new FieldError("token", "outbound_token_required")]);
                }

                row = new OutboundProvisioning { TenantId = tenantId, AppId = appId };
                db.OutboundProvisionings.Add(row);
            }

            // BUG-077: the stored token is the application's secret; it is never sent to an address it was not given for.
            if (tokenCiphertext is null && row.TargetUrl.Length > 0 && !string.Equals(row.TargetUrl, targetUrl, StringComparison.Ordinal))
            {
                throw new ValidationFailedException([new FieldError("token", "outbound_token_required_for_new_url")]);
            }

            if (row.TargetUrl.Length > 0 && !string.Equals(row.TargetUrl, targetUrl, StringComparison.Ordinal))
            {
                // BUG-167: ids belong to the application that gave them. At another address the same id can be somebody else, so everyone is looked up anew.
                await db.ProvisionedObjects.IgnoreQueryFilters().Where(o => o.ProvisioningId == row.Id).ExecuteDeleteAsync(ct);
                await db.ProvisionedGroups.IgnoreQueryFilters().Where(o => o.ProvisioningId == row.Id).ExecuteDeleteAsync(ct);
            }

            row.TargetUrl = targetUrl;
            row.Enabled = enabled;
            row.Attributes = attributes ?? row.Attributes;
            row.PushGroups = pushGroups ?? row.PushGroups;
            if (tokenCiphertext is not null)
            {
                row.TokenCiphertext = tokenCiphertext;
            }

            await SaveUniqueAsync(ct, ("ux_outbound_provisioning_app", "outbound_exists"));
            // The token itself never goes into the audit log.
            await audit.WriteAsync(Audit(actor, tenantId, "app.outbound_provisioning_set", "application", appId, null,
                new { targetUrl, enabled, newToken = tokenCiphertext is not null, attributes = System.Text.Json.Nodes.JsonNode.Parse(row.Attributes), pushGroups = row.PushGroups }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteOutboundProvisioningAsync(Guid tenantId, Guid appId, Actor actor, CancellationToken ct)
    {
        var row = await db.OutboundProvisionings.IgnoreQueryFilters().FirstOrDefaultAsync(o => o.AppId == appId && o.TenantId == tenantId && o.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("outbound_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            row.TokenCiphertext = [];
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.outbound_provisioning_deleted", "application", appId, null, null), ct);
            return true;
        }, ct);
    }

    /// <summary>An OIDC application of the tenant (registered by it) or one of its SAML applications.</summary>
    private async Task AppOfTenantAsync(Guid tenantId, Guid appId, CancellationToken ct)
    {
        var known = await db.SamlApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == appId && a.TenantId == tenantId && a.DeletedAt == null, ct) ||
                    await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == appId && a.TenantId == tenantId && a.DeletedAt == null, ct);
        if (!known)
        {
            throw AppException.NotFound("application_not_found");
        }
    }

    /// <summary>Certificates appear in the audit log by thumbprint.</summary>
    private static string? Thumbprint(string? certificate)
    {
        if (certificate is null)
        {
            return null;
        }

        using var c = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificate));
        return c.Thumbprint;
    }
}

/// <summary>A SAML application's Single Logout address and certificates (base64 DER), docs/00 D51.</summary>
public sealed record SamlAppKeys(string? SloUrl, string? SigningCertificate, string? EncryptionCertificate, SamlEncryptionMethod EncryptionMethod);
