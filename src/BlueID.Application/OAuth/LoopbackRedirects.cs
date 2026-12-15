using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;

namespace BlueID.Application.OAuth;

/// <summary>
/// Redirect URIs match exactly (docs/05 3.1) with the one exception of RFC 8252 §7.3: a native application registered
/// with a loopback IP redirect (<c>http://127.0.0.1/cb</c> or <c>http://[::1]/cb</c>) may use any port at run time, since
/// the operating system hands it a free one. Scheme, address, path and query must still be identical; "localhost" is
/// not a loopback literal and gets no exception (RFC 8252 §8.3).
/// </summary>
public sealed class BlueIdApplicationManager<TApplication>(
    IOpenIddictApplicationCache<TApplication> cache,
    ILogger<OpenIddictApplicationManager<TApplication>> logger,
    IOptionsMonitor<OpenIddictCoreOptions> options,
    IOpenIddictApplicationStore<TApplication> store,
    IServiceProvider services) : OpenIddictApplicationManager<TApplication>(cache, logger, options, store)
    where TApplication : class
{
    /// <summary>
    /// The current secret, or (docs/00 D86) the one the last rotation replaced while its overlap lasts. The current secret's end date is
    /// checked by <c>ClientSecretExpiry</c>; the previous one never outlives the current one.
    /// </summary>
    public override async ValueTask<bool> ValidateClientSecretAsync(TApplication application, string secret, CancellationToken cancellationToken = default)
    {
        if (await base.ValidateClientSecretAsync(application, secret, cancellationToken))
        {
            return true;
        }

        if (string.IsNullOrEmpty(secret) || !await HasClientTypeAsync(application, OpenIddictConstants.ClientTypes.Confidential, cancellationToken))
        {
            return false;
        }

        var lookup = services.GetService(typeof(ClientLookup)) as ClientLookup;
        var clock = services.GetService(typeof(TimeProvider)) as TimeProvider ?? TimeProvider.System;
        var row = lookup is null ? null : await lookup.ByClientIdAsync(await GetClientIdAsync(application, cancellationToken), cancellationToken);
        return row is { PreviousSecretHash: { Length: > 0 } previous, PreviousSecretExpiresAt: { } until } && until > clock.GetUtcNow()
               && await ValidateClientSecretAsync(secret, previous, cancellationToken);
    }

    public override async ValueTask<bool> ValidateRedirectUriAsync(TApplication application, string uri, CancellationToken cancellationToken = default)
    {
        if (await base.ValidateRedirectUriAsync(application, uri, cancellationToken))
        {
            return true;
        }

        if (!LoopbackRedirects.IsLoopback(uri, out var requested))
        {
            return false;
        }

        foreach (var registered in await GetRedirectUrisAsync(application, cancellationToken))
        {
            if (LoopbackRedirects.IsLoopback(registered, out var allowed) && LoopbackRedirects.SameExceptPort(requested, allowed))
            {
                return true;
            }
        }

        return false;
    }
}

public static class LoopbackRedirects
{
    /// <summary>http with the literal 127.0.0.1 or [::1], no user info, no fragment.</summary>
    public static bool IsLoopback(string value, out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttp || !string.IsNullOrEmpty(u.UserInfo) ||
            !string.IsNullOrEmpty(u.Fragment) || u.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            !IPAddress.TryParse(u.Host.Trim('[', ']'), out var ip) || !(ip.Equals(IPAddress.Loopback) || ip.Equals(IPAddress.IPv6Loopback)))
        {
            return false;
        }

        uri = u;
        return true;
    }

    public static bool SameExceptPort(Uri requested, Uri registered) =>
        string.Equals(requested.Host, registered.Host, StringComparison.Ordinal) &&
        string.Equals(requested.AbsolutePath, registered.AbsolutePath, StringComparison.Ordinal) &&
        string.Equals(requested.Query, registered.Query, StringComparison.Ordinal);
}
