using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.OAuth;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>
/// Contract 1.41 (docs/00 D111, docs/13 row 9g): the whole registration of an organisation's application as one JSON document. Fields that have their
/// own way to change (secret, certificates) or never change (id, client id, kind…) are read-only; the rest go through the very commands of the
/// single-purpose endpoints, so the rules are the same.
/// </summary>
public sealed record AppManifest(int ManifestVersion, Guid Id, string ClientId, string Name, string Kind, bool MultiTenant, bool RequirePar,
    string TokenSigningAlgorithm, IReadOnlyList<string> Scopes, DateTimeOffset? SecretExpiresAt, IReadOnlyList<AppManifestCertificate> Certificates,
    IReadOnlyList<string> RedirectUris, IReadOnlyList<string> PostLogoutRedirectUris, string? HomePageUrl, IReadOnlyList<string> OptionalClaims, AppManifestApi Api);

public sealed record AppManifestCertificate(string Thumbprint, DateTimeOffset NotAfter);

/// <param name="AppRoles">Contract 1.42 (docs/00 D112): the roles the organisation defines for the API (writable).</param>
public sealed record AppManifestApi(bool Enabled, string Identifier, IReadOnlyList<string> PreAuthorizedResources,
    IReadOnlyList<BlueID.Application.Directory.ApiRoleDefinition> AppRoles);

public sealed record GetAppManifest(Guid Id) : IRequest<AppManifest>;

/// <summary>Applies a manifest: writable fields left out are kept; a read-only field that differs → 400 <c>manifest_read_only</c>; all or nothing.</summary>
public sealed record SetAppManifest(Guid Id, JsonElement Manifest) : IRequest<AppManifest>;

public sealed class AppManifestHandlers(BlueIdDbContext db, ISender mediator)
    : IRequestHandler<GetAppManifest, AppManifest>, IRequestHandler<SetAppManifest, AppManifest>
{
    public const int Version = 1;

    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    private static readonly HashSet<string> Writable = new(StringComparer.Ordinal) { "redirectUris", "postLogoutRedirectUris", "homePageUrl", "optionalClaims", "api" };

    public async Task<AppManifest> Handle(GetAppManifest r, CancellationToken ct)
    {
        var app = (await mediator.Send(new ListTenantApps(), ct)).FirstOrDefault(a => a.Id == r.Id) ?? throw AppException.NotFound("application_not_found");
        var api = await mediator.Send(new GetAppApi(r.Id), ct);
        return new AppManifest(Version, app.Id, app.ClientId, app.Name, app.Kind, app.MultiTenant, app.RequirePar, app.TokenSigningAlgorithm, app.Scopes,
            app.SecretExpiresAt, [.. (app.Certificates ?? []).Select(c => new AppManifestCertificate(c.Thumbprint, c.NotAfter))], app.RedirectUris,
            app.PostLogoutRedirectUris ?? [], app.HomePageUrl, app.OptionalClaims ?? [], new AppManifestApi(api.Enabled, api.Identifier, api.PreAuthorizedResources, api.Roles));
    }

    public async Task<AppManifest> Handle(SetAppManifest r, CancellationToken ct)
    {
        if (r.Manifest.ValueKind != JsonValueKind.Object)
        {
            throw new ValidationFailedException([new FieldError("manifest", "manifest_invalid")]);
        }

        var current = await Handle(new GetAppManifest(r.Id), ct);
        var now = JsonSerializer.SerializeToElement(current, JsonSerializerOptions.Web);
        var errors = new List<FieldError>();
        foreach (var p in r.Manifest.EnumerateObject())
        {
            if (!now.TryGetProperty(p.Name, out var was))
            {
                errors.Add(new FieldError(p.Name, "manifest_property_unknown"));
            }
            else if (p.Name == "api")
            {
                // Only the identifier is read-only inside api.
                if (p.Value.ValueKind != JsonValueKind.Object ||
                    (p.Value.TryGetProperty("identifier", out var identifier) && !Same(identifier, was.GetProperty("identifier"))))
                {
                    errors.Add(new FieldError("api.identifier", "manifest_read_only"));
                }
            }
            else if (!Writable.Contains(p.Name) && !Same(p.Value, was))
            {
                errors.Add(new FieldError(p.Name, "manifest_read_only"));
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        List<string>? Strings(string name) =>
            r.Manifest.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
                ? [.. v.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : x.GetRawText())]
                : r.Manifest.TryGetProperty(name, out var n) && n.ValueKind != JsonValueKind.Null
                    ? throw new ValidationFailedException([new FieldError(name, "manifest_invalid")])
                    : null;

        var redirects = Strings("redirectUris");
        var logouts = Strings("postLogoutRedirectUris");
        var claims = Strings("optionalClaims");
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if ((redirects is not null && !redirects.SequenceEqual(current.RedirectUris)) || (logouts is not null && !logouts.SequenceEqual(current.PostLogoutRedirectUris)))
        {
            await mediator.Send(new SetAppRedirectUris(r.Id, redirects ?? [.. current.RedirectUris], logouts ?? [.. current.PostLogoutRedirectUris]), ct);
        }

        if (r.Manifest.TryGetProperty("homePageUrl", out var home))
        {
            var url = home.ValueKind == JsonValueKind.String ? home.GetString() : home.ValueKind == JsonValueKind.Null ? null
                : throw new ValidationFailedException([new FieldError("homePageUrl", "manifest_invalid")]);
            if (url != current.HomePageUrl)
            {
                await mediator.Send(new SetAppHomePage(r.Id, url), ct);
            }
        }

        if (claims is not null && !claims.Order(StringComparer.Ordinal).SequenceEqual(current.OptionalClaims.Order(StringComparer.Ordinal)))
        {
            await mediator.Send(new SetAppOptionalClaims(r.Id, claims), ct);
        }

        if (r.Manifest.TryGetProperty("api", out var api))
        {
            var enabled = api.TryGetProperty("enabled", out var e) ? e.ValueKind == JsonValueKind.True ? true : e.ValueKind == JsonValueKind.False ? false
                : throw new ValidationFailedException([new FieldError("api.enabled", "manifest_invalid")]) : current.Api.Enabled;
            var pre = api.TryGetProperty("preAuthorizedResources", out var list) && list.ValueKind == JsonValueKind.Array
                ? list.EnumerateArray().Select(x => x.GetString() ?? "").ToList() : [.. current.Api.PreAuthorizedResources];
            if (enabled != current.Api.Enabled || !pre.Order(StringComparer.Ordinal).SequenceEqual(current.Api.PreAuthorizedResources.Order(StringComparer.Ordinal)))
            {
                await mediator.Send(new SetAppApi(r.Id, enabled, pre), ct);
            }

            if (api.TryGetProperty("appRoles", out var roles))
            {
                if (roles.ValueKind != JsonValueKind.Array || roles.EnumerateArray().Any(x => x.ValueKind != JsonValueKind.Object))
                {
                    throw new ValidationFailedException([new FieldError("api.appRoles", "manifest_invalid")]);
                }

                var wanted = roles.Deserialize<List<BlueID.Application.Directory.ApiRoleDefinition>>(WebJson) ?? [];
                if (JsonSerializer.Serialize(wanted) != JsonSerializer.Serialize(current.Api.AppRoles))
                {
                    await mediator.Send(new SetAppApiRoles(r.Id, wanted), ct);
                }
            }
        }

        await tx.CommitAsync(ct);
        return await Handle(new GetAppManifest(r.Id), ct);
    }

    /// <summary>Equal JSON, where two date strings for the same instant count as equal (the API may format them differently).</summary>
    private static bool Same(JsonElement a, JsonElement b)
    {
        if (JsonElement.DeepEquals(a, b))
        {
            return true;
        }

        return (a.ValueKind, b.ValueKind) switch
        {
            (JsonValueKind.String, JsonValueKind.String) => DateTimeOffset.TryParse(a.GetString(), System.Globalization.CultureInfo.InvariantCulture,
                                                                System.Globalization.DateTimeStyles.None, out var x) &&
                                                            DateTimeOffset.TryParse(b.GetString(), System.Globalization.CultureInfo.InvariantCulture,
                                                                System.Globalization.DateTimeStyles.None, out var y) && x == y,
            (JsonValueKind.Array, JsonValueKind.Array) => a.GetArrayLength() == b.GetArrayLength() && a.EnumerateArray().Zip(b.EnumerateArray()).All(p => Same(p.First, p.Second)),
            (JsonValueKind.Object, JsonValueKind.Object) => a.EnumerateObject().Count() == b.EnumerateObject().Count() &&
                                                            a.EnumerateObject().All(p => b.TryGetProperty(p.Name, out var q) && Same(p.Value, q)),
            _ => false,
        };
    }
}
