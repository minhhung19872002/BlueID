using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Connect;

/// <summary>
/// Pass-through authentication, agent side (PROMPT 6.10): long-polls BlueID (outbound HTTPS only, nothing listens in the
/// customer network), decrypts each check with the agent key, verifies it is meant for this request and this person,
/// asks the directory with a bind, and answers valid / invalid / error. Passwords are never logged or kept.
/// </summary>
public sealed class PassThroughWorker(SignedClient client, IDirectorySource directory, RSA key, ILogger<PassThroughWorker> log)
{
    public async Task RunAsync(CancellationToken ct)
    {
        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await OnceAsync(20, ct);
                failures = 0;
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // BUG-112: any failure (an unexpected answer included) costs one check, never the worker.
                failures++;
                log.LogWarning("Pass-through channel: {Error}", e.GetType().Name + ": " + e.Message);
                await Task.Delay(TimeSpan.FromSeconds(Math.Min(30, 2 * failures)), ct);
            }
        }
    }

    /// <summary>One long poll; true when a check was answered.</summary>
    public async Task<bool> OnceAsync(int waitSeconds, CancellationToken ct)
    {
        var a = await client.SendAsync(HttpMethod.Get, $"{client.AgentBase}/pass-through/next?wait={waitSeconds}", null, ct, TimeSpan.FromSeconds(waitSeconds + 15));
        if (a.Status == HttpStatusCode.NoContent)
        {
            return false;
        }

        if (a.Status != HttpStatusCode.OK || a.Body is not JsonObject task)
        {
            throw new ConnectException($"pass-through poll: {(int)a.Status}");
        }

        var id = task["id"]!.ToString();
        var result = await CheckAsync(task, id, ct);
        var answer = await client.SendAsync(HttpMethod.Post, $"{client.AgentBase}/pass-through/{id}", new JsonObject { ["result"] = result }, ct);
        if (answer.Status != HttpStatusCode.NoContent)
        {
            log.LogWarning("Pass-through answer for {Id} not accepted: {Status}", id, (int)answer.Status);
        }

        return true;
    }

    private async Task<string> CheckAsync(JsonObject task, string id, CancellationToken ct)
    {
        string? userName, password;
        try
        {
            var jwe = new JsonWebToken(task["jwe"]?.ToString() ?? throw new ArgumentException("no jwe"));
            // BUG-113: only what BlueID sends (RSA-OAEP, A256CBC-HS512); RSA1_5 and anything else are refused before decrypting.
            if (jwe.Alg != SecurityAlgorithms.RsaOAEP || jwe.Enc != SecurityAlgorithms.Aes256CbcHmacSha512)
            {
                throw new ArgumentException("unexpected JWE algorithms");
            }

            var plain = new JsonWebTokenHandler().DecryptToken(jwe, new TokenValidationParameters { TokenDecryptionKey = new RsaSecurityKey(key) });
            using var payload = JsonDocument.Parse(plain);
            var rid = payload.RootElement.GetProperty("rid").GetString();
            userName = payload.RootElement.GetProperty("upn").GetString();
            password = payload.RootElement.GetProperty("pwd").GetString();
            // The ciphertext must be for this very check and this very person.
            if (rid != id || string.IsNullOrEmpty(userName) || !string.Equals(userName, task["userName"]?.ToString(), StringComparison.Ordinal))
            {
                log.LogWarning("Pass-through check {Id} refused: its content does not match the request", id);
                return "invalid";
            }
        }
        catch (Exception e) when (e is SecurityTokenException or ArgumentException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            log.LogWarning("Pass-through check {Id} could not be decrypted: {Error}", id, e.GetType().Name);
            return "error";
        }

        var outcome = await directory.CheckPasswordAsync(userName!, task["externalId"]?.ToString(), password ?? "", ct);
        log.LogInformation("Pass-through check {Id} for {User}: {Outcome}", id, userName, outcome);
        return outcome switch
        {
            PasswordCheck.Valid => "valid",
            PasswordCheck.Invalid => "invalid",
            _ => "error",
        };
    }
}
