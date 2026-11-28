using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Provisioning;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Features.Provisioning;

public sealed record ProvisioningClientDto(Guid Id, string Name, string Kind, bool Enabled, bool PassThrough, DateTimeOffset? LastUsedAt, bool Online,
    JsonElement? LastSyncReport, DateTimeOffset CreatedAt);

public sealed record ProvisioningSetupDto(IReadOnlyList<ProvisioningClientDto> Clients, string ScimBaseUrl, string AgentBaseUrl, Guid TenantId);

/// <summary>A token client as created or with a new token: the token is shown this once.</summary>
public sealed record ProvisioningTokenDto(ProvisioningClientDto Client, string Token);

public sealed record GetProvisioning : IRequest<ProvisioningSetupDto>;

/// <summary>Kind "token" (customer IdP) or "agent" (BlueID Connect, with its public JWK).</summary>
public sealed record CreateProvisioningClient(string Name, string Kind, JsonElement? PublicKeyJwk, bool PassThrough) : IRequest<ProvisioningTokenDto?>;

public sealed record UpdateProvisioningClient(Guid Id, bool? Enabled, bool? PassThrough, JsonElement? PublicKeyJwk) : IRequest<ProvisioningClientDto>;

public sealed record RotateProvisioningToken(Guid Id) : IRequest<ProvisioningTokenDto>;

public sealed record DeleteProvisioningClient(Guid Id) : IRequest<Unit>;

public sealed class ProvisioningHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, ProvisioningAuth auth, TimeProvider clock)
    : IRequestHandler<GetProvisioning, ProvisioningSetupDto>, IRequestHandler<CreateProvisioningClient, ProvisioningTokenDto?>,
      IRequestHandler<UpdateProvisioningClient, ProvisioningClientDto>, IRequestHandler<RotateProvisioningToken, ProvisioningTokenDto>,
      IRequestHandler<DeleteProvisioningClient, Unit>
{
    public async Task<ProvisioningSetupDto> Handle(GetProvisioning r, CancellationToken ct)
    {
        var rows = await db.ProvisioningClients.AsNoTracking().Where(c => c.TenantId == me.TenantId).OrderBy(c => c.Name).ThenBy(c => c.Id).ToListAsync(ct);
        return new ProvisioningSetupDto(rows.Select(Dto).ToList(), auth.Audience("scim/v2", me.TenantId), auth.Audience("agent/v1", me.TenantId), me.TenantId);
    }

    public async Task<ProvisioningTokenDto?> Handle(CreateProvisioningClient r, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        if (name.Length is 0 or > 200)
        {
            throw new ValidationFailedException([new FieldError("name", "provisioning_client_invalid")]);
        }

        if (r.Kind == "token")
        {
            var token = ProvisioningAuth.NewToken();
            var row = await writer.CreateProvisioningClientAsync(me.TenantId, name, ProvisioningKind.Token, ProvisioningAuth.Hash(token), null, false, me.Actor, ct);
            return new ProvisioningTokenDto(Dto(row), token);
        }

        if (r.Kind != "agent")
        {
            throw new ValidationFailedException([new FieldError("kind", "provisioning_client_invalid")]);
        }

        var jwk = PublicKey(r.PublicKeyJwk, r.PassThrough);
        var agent = await writer.CreateProvisioningClientAsync(me.TenantId, name, ProvisioningKind.Agent, null, jwk, r.PassThrough, me.Actor, ct);
        return new ProvisioningTokenDto(Dto(agent), "");
    }

    public async Task<ProvisioningClientDto> Handle(UpdateProvisioningClient r, CancellationToken ct)
    {
        var current = await db.ProvisioningClients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == r.Id && c.TenantId == me.TenantId, ct)
                      ?? throw AppException.NotFound("provisioning_client_not_found");
        var passThrough = r.PassThrough ?? current.PassThrough;
        string? jwk = null;
        if (r.PublicKeyJwk is { ValueKind: JsonValueKind.Object })
        {
            jwk = PublicKey(r.PublicKeyJwk, passThrough && current.Kind == ProvisioningKind.Agent);
        }
        else if (passThrough && current.Kind == ProvisioningKind.Agent && current.PublicKeyJwk is { } stored)
        {
            PublicKey(JsonDocument.Parse(stored).RootElement, true);
        }

        return Dto(await writer.UpdateProvisioningClientAsync(me.TenantId, r.Id, r.Enabled, r.PassThrough, jwk, null, me.Actor, ct));
    }

    public async Task<ProvisioningTokenDto> Handle(RotateProvisioningToken r, CancellationToken ct)
    {
        var current = await db.ProvisioningClients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == r.Id && c.TenantId == me.TenantId, ct)
                      ?? throw AppException.NotFound("provisioning_client_not_found");
        if (current.Kind != ProvisioningKind.Token)
        {
            throw AppException.Conflict("provisioning_client_has_no_token");
        }

        var token = ProvisioningAuth.NewToken();
        var row = await writer.UpdateProvisioningClientAsync(me.TenantId, r.Id, null, null, null, ProvisioningAuth.Hash(token), me.Actor, ct);
        return new ProvisioningTokenDto(Dto(row), token);
    }

    public async Task<Unit> Handle(DeleteProvisioningClient r, CancellationToken ct)
    {
        await writer.DeleteProvisioningClientAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    /// <summary>A public key only: RSA ≥ 2048 bits or EC P-256; RSA when it must also receive pass-through checks (encryption).</summary>
    public static string PublicKey(JsonElement? element, bool forPassThrough)
    {
        if (element is not { ValueKind: JsonValueKind.Object } e)
        {
            throw new ValidationFailedException([new FieldError("publicKeyJwk", "provisioning_key_invalid")]);
        }

        JsonWebKey key;
        try
        {
            key = new JsonWebKey(e.GetRawText());
        }
        catch (ArgumentException)
        {
            throw new ValidationFailedException([new FieldError("publicKeyJwk", "provisioning_key_invalid")]);
        }

        var ok = !key.HasPrivateKey && (key.Kty == JsonWebAlgorithmsKeyTypes.RSA && Base64UrlEncoder.DecodeBytes(key.N ?? "").Length * 8 >= 2048 && !string.IsNullOrEmpty(key.E) ||
                                        key.Kty == JsonWebAlgorithmsKeyTypes.EllipticCurve && key.Crv == JsonWebKeyECTypes.P256 && !forPassThrough &&
                                        !string.IsNullOrEmpty(key.X) && !string.IsNullOrEmpty(key.Y));
        if (!ok)
        {
            throw new ValidationFailedException([new FieldError("publicKeyJwk", forPassThrough ? "provisioning_key_rsa_required" : "provisioning_key_invalid")]);
        }

        // Keep only the public members.
        var clean = key.Kty == JsonWebAlgorithmsKeyTypes.RSA
            ? new Dictionary<string, string> { ["kty"] = "RSA", ["n"] = key.N!, ["e"] = key.E! }
            : new Dictionary<string, string> { ["kty"] = "EC", ["crv"] = key.Crv!, ["x"] = key.X!, ["y"] = key.Y! };
        return JsonSerializer.Serialize(clean);
    }

    private ProvisioningClientDto Dto(ProvisioningClient c) =>
        new(c.Id, c.Name, c.Kind == ProvisioningKind.Agent ? "agent" : "token", c.Enabled, c.PassThrough, c.LastUsedAt,
            c.LastUsedAt is { } t && clock.GetUtcNow() - t < PassThrough.Online,
            c.LastSyncReport is null ? null : JsonDocument.Parse(c.LastSyncReport).RootElement.Clone(), c.CreatedAt);
}
