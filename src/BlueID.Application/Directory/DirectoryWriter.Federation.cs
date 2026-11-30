using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Creates (id null) or replaces an identity provider; settings are validated by Features/Federation.</summary>
    Task<IdentityProvider> SaveIdentityProviderAsync(Guid tenantId, Guid? id, string name, IdentityProviderType type, string settings, string mapping, bool jit,
        bool trustMfa, bool enabled, Actor actor, CancellationToken ct);

    Task DeleteIdentityProviderAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>Sends a verified domain of the tenant to an identity provider (null: back to BlueID passwords).</summary>
    Task SetDomainFederationAsync(Guid tenantId, Guid domainId, Guid? providerId, Actor actor, CancellationToken ct);

    /// <summary>Remembers that a provider's subject is this BlueID user (first federated sign-in).</summary>
    Task LinkFederatedIdentityAsync(Guid tenantId, Guid providerId, string subject, Guid userId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<IdentityProvider> SaveIdentityProviderAsync(Guid tenantId, Guid? id, string name, IdentityProviderType type, string settings, string mapping,
        bool jit, bool trustMfa, bool enabled, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            IdentityProvider? row = null;
            if (id is { } existing)
            {
                row = await db.IdentityProviders.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == existing && p.TenantId == tenantId && p.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("identity_provider_not_found");
                if (row.Type != type)
                {
                    throw new ValidationFailedException([new FieldError("type", "identity_provider_type_fixed")]);
                }
            }

            var before = row is null ? null : new { row.Name, row.JitProvisioning, row.TrustMfa, row.Enabled };
            if (row is null)
            {
                row = new IdentityProvider { TenantId = tenantId, Type = type };
                db.IdentityProviders.Add(row);
            }

            row.Name = name;
            row.Settings = settings;
            row.AttributeMapping = mapping;
            row.JitProvisioning = jit;
            row.TrustMfa = trustMfa;
            row.Enabled = enabled;
            await db.SaveChangesAsync(ct);
            // The settings may hold an encrypted secret: the audit log records that they changed, not what they are.
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "federation.provider_created" : "federation.provider_changed", "identity_provider", row.Id,
                before, new { name, Type = EnumConversions.ToUpperName(type), jit, trustMfa, enabled }), ct);
            return row;
        }, ct);

    public async Task DeleteIdentityProviderAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.IdentityProviders.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId && p.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("identity_provider_not_found");
        if (await db.Domains.IgnoreQueryFilters().AnyAsync(d => d.FederationId == id && d.DeletedAt == null, ct))
        {
            throw AppException.Conflict("identity_provider_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.FederatedIdentities.IgnoreQueryFilters().Where(f => f.ProviderId == id && f.DeletedAt == null)
                .ExecuteUpdateAsync(f => f.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "federation.provider_deleted", "identity_provider", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetDomainFederationAsync(Guid tenantId, Guid domainId, Guid? providerId, Actor actor, CancellationToken ct)
    {
        var domain = await db.Domains.IgnoreQueryFilters().FirstOrDefaultAsync(d => d.Id == domainId && d.TenantId == tenantId && d.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("domain_not_found");
        if (domain.VerifiedAt is null)
        {
            throw AppException.Unprocessable("domain_not_verified");
        }

        if (providerId is { } pid && !await db.IdentityProviders.IgnoreQueryFilters().AnyAsync(p => p.Id == pid && p.TenantId == tenantId && p.DeletedAt == null, ct))
        {
            throw AppException.NotFound("identity_provider_not_found");
        }

        await InTransactionAsync(async () =>
        {
            var before = domain.FederationId;
            domain.FederationId = providerId;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_federation_set", "domain", domainId, new { providerId = before }, new { providerId }), ct);
            return true;
        }, ct);
    }

    public async Task LinkFederatedIdentityAsync(Guid tenantId, Guid providerId, string subject, Guid userId, Actor actor, CancellationToken ct)
    {
        EnsureCanSignIn(await FindUserAsync(tenantId, userId, ct));
        await InTransactionAsync(async () =>
        {
            db.FederatedIdentities.Add(new FederatedIdentity { TenantId = tenantId, ProviderId = providerId, Subject = subject, UserId = userId });
            await SaveUniqueAsync(ct, ("ux_federated_subject", "federated_identity_taken"), ("ux_federated_user", "federated_identity_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "user.federated_identity_linked", "user", userId, null, new { providerId }), ct);
            return true;
        }, ct);
    }
}
