using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Configuration;

namespace BlueID.Infrastructure.Security;

/// <summary>
/// The master key kept by HashiCorp Vault (or OpenBao, same API) — docs/00 D48, ASVS 6.4.1. BlueID holds only the master key
/// wrapped by a Vault Transit key (BID_MASTER_KEY_WRAPPED, "vault:v1:…") and an AppRole login (BID_VAULT_ROLE_ID, BID_VAULT_SECRET_ID).
/// At start it logs in, asks Transit to unwrap, and revokes its own token: the Transit key never leaves Vault, every unwrap is in
/// Vault's audit log, and taking the AppRole away stops the next start. The unwrapped key lives in memory only, as before.
/// </summary>
public static class VaultMasterKey
{
    public static bool Configured(IConfiguration c) => !string.IsNullOrWhiteSpace(c["BID_MASTER_KEY_WRAPPED"]);

    public static byte[] Unwrap(IConfiguration c, HttpMessageHandler? handler = null, int attempts = 30, TimeSpan? pause = null)
    {
        string Required(string name) => c[name] is { Length: > 0 } v ? v
            : throw new InvalidOperationException($"{name} is required with BID_MASTER_KEY_WRAPPED (docs/03, master key in Vault).");

        var address = Required("BID_VAULT_ADDR").TrimEnd('/');
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
        {
            throw new InvalidOperationException("BID_VAULT_ADDR must be https (plain http only to a loopback address).");
        }

        var wrapped = Required("BID_MASTER_KEY_WRAPPED");
        var roleId = Required("BID_VAULT_ROLE_ID");
        var secretId = Required("BID_VAULT_SECRET_ID");
        var transitKey = Required("BID_VAULT_TRANSIT_KEY");
        var mount = c["BID_VAULT_TRANSIT_MOUNT"] is { Length: > 0 } m ? m.Trim('/') : "transit";
        var approle = c["BID_VAULT_APPROLE_MOUNT"] is { Length: > 0 } a ? a.Trim('/') : "approle";
        using var http = new HttpClient(handler ?? Handler(c["BID_VAULT_CA_FILE"]), disposeHandler: handler is null)
        {
            BaseAddress = new Uri(address + "/"), Timeout = TimeSpan.FromSeconds(10),
        };

        // Vault may still be starting or sealed (compose, restarts): wait for it, but never retry a refusal (4xx).
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return UnwrapOnce(http, approle, roleId, secretId, mount, transitKey, wrapped);
            }
            catch (VaultUnavailableException) when (attempt < attempts)
            {
                Thread.Sleep(pause ?? TimeSpan.FromSeconds(2));
            }
            catch (VaultUnavailableException e)
            {
                throw new InvalidOperationException($"Vault at {address} did not answer after {attempts} attempts: {e.Message}");
            }
        }
    }

    private static byte[] UnwrapOnce(HttpClient http, string approle, string roleId, string secretId, string mount, string transitKey, string wrapped)
    {
        var login = Send(http, HttpMethod.Post, $"v1/auth/{approle}/login", null, new { role_id = roleId, secret_id = secretId }, "the AppRole login");
        var token = login.GetProperty("auth").GetProperty("client_token").GetString()!;
        try
        {
            var plain = Send(http, HttpMethod.Post, $"v1/{mount}/decrypt/{Uri.EscapeDataString(transitKey)}", token, new { ciphertext = wrapped }, "the Transit unwrap");
            var key = Convert.FromBase64String(plain.GetProperty("data").GetProperty("plaintext").GetString()!);
            if (key.Length != 32)
            {
                throw new InvalidOperationException("The key unwrapped by Vault is not 32 bytes: BID_MASTER_KEY_WRAPPED wraps something else.");
            }

            return key;
        }
        finally
        {
            // The token was only for this; leave nothing usable behind.
            try
            {
                using var revoke = new HttpRequestMessage(HttpMethod.Post, "v1/auth/token/revoke-self");
                revoke.Headers.Add("X-Vault-Token", token);
                http.Send(revoke).Dispose();
            }
            catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
            {
                // The key is here: a slow answer to this last courtesy must not stop the server from starting (BUG-179). The token expires by its own TTL.
            }
        }
    }

    private static JsonElement Send(HttpClient http, HttpMethod method, string path, string? token, object body, string what)
    {
        using var req = new HttpRequestMessage(method, path) { Content = JsonContent.Create(body) };
        if (token is not null)
        {
            req.Headers.Add("X-Vault-Token", token);
        }

        HttpResponseMessage res;
        try
        {
            res = http.Send(req);
        }
        catch (HttpRequestException e)
        {
            throw new VaultUnavailableException(e.Message);
        }
        catch (TaskCanceledException)
        {
            throw new VaultUnavailableException("timeout");
        }

        using (res)
        {
            var text = res.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (res.StatusCode is HttpStatusCode.ServiceUnavailable or HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout or HttpStatusCode.TooManyRequests)
            {
                throw new VaultUnavailableException($"{(int)res.StatusCode} (sealed or starting)");
            }

            if (!res.IsSuccessStatusCode)
            {
                // Vault's error text names the cause (invalid secret id, permission denied…) and never holds the key or a token.
                throw new InvalidOperationException($"Vault refused {what}: {(int)res.StatusCode} {text}");
            }

            return JsonDocument.Parse(text).RootElement.Clone();
        }
    }

    /// <summary>TLS to Vault: the system's roots, or only the CA in BID_VAULT_CA_FILE (a private Vault).</summary>
    private static HttpMessageHandler Handler(string? caFile)
    {
        if (string.IsNullOrWhiteSpace(caFile))
        {
            return new SocketsHttpHandler();
        }

        var ca = X509CertificateLoader.LoadCertificateFromFile(caFile);
        return new SocketsHttpHandler
        {
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert is null || (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                    {
                        return false;
                    }

                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(ca);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(new X509Certificate2(cert));
                },
            },
        };
    }

    private sealed class VaultUnavailableException(string message) : Exception(message);
}
