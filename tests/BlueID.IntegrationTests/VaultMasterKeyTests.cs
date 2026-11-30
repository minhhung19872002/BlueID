using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Infrastructure.Security;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.Extensions.Configuration;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/00 D48 (ASVS 6.4.1): the master key kept by a real Vault (Transit wrap, AppRole), not by BlueID's environment. Set up the way
/// scripts/ops/vault-master-key.py does: a non-exportable Transit key, a policy that may only decrypt, an AppRole with it.
/// </summary>
public sealed class VaultMasterKeyTests : IAsyncLifetime
{
    private const string Root = "test-root-token";
    private IContainer _vault = null!;
    private HttpClient _http = null!;
    private string _address = "";
    private string _roleId = "";
    private string _secretId = "";

    public async Task InitializeAsync()
    {
        _vault = new ContainerBuilder("hashicorp/vault:1.18.3")
            .WithEnvironment("VAULT_DEV_ROOT_TOKEN_ID", Root)
            .WithEnvironment("VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .WithEnvironment("SKIP_SETCAP", "true")
            .WithPortBinding(8200, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r => r.ForPort(8200).ForPath("/v1/sys/health")))
            .Build();
        await _vault.StartAsync();
        _address = $"http://127.0.0.1:{_vault.GetMappedPublicPort(8200)}";
        _http = new HttpClient { BaseAddress = new Uri(_address + "/v1/") };
        _http.DefaultRequestHeaders.Add("X-Vault-Token", Root);
        (await _http.PostAsJsonAsync("sys/mounts/transit", new { type = "transit" })).EnsureSuccessStatusCode();
        (await _http.PostAsJsonAsync("transit/keys/blueid-master", new { type = "aes256-gcm96", exportable = false })).EnsureSuccessStatusCode();
        (await _http.PutAsJsonAsync("sys/policies/acl/blueid-master-key",
            new { policy = "path \"transit/decrypt/blueid-master\" { capabilities = [\"update\"] }" })).EnsureSuccessStatusCode();
        (await _http.PostAsJsonAsync("sys/auth/approle", new { type = "approle" })).EnsureSuccessStatusCode();
        (await _http.PostAsJsonAsync("auth/approle/role/blueid", new { token_policies = new[] { "blueid-master-key" }, token_ttl = "5m", token_num_uses = 3 }))
            .EnsureSuccessStatusCode();
        _roleId = (await Json("auth/approle/role/blueid/role-id")).GetProperty("data").GetProperty("role_id").GetString()!;
        var secret = await _http.PostAsJsonAsync("auth/approle/role/blueid/secret-id", new { });
        _secretId = JsonDocument.Parse(await secret.Content.ReadAsStringAsync()).RootElement.GetProperty("data").GetProperty("secret_id").GetString()!;
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _vault.DisposeAsync();
    }

    [Fact]
    public async Task BlueID_unwraps_its_master_key_from_vault_and_derives_the_same_keys_as_from_the_plain_key()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var wrapped = await WrapAsync(key);
        wrapped.Should().StartWith("vault:v1:");

        var fromVault = MasterKey.Load(Config(wrapped));
        fromVault.Derive("signing-keys", 32).Should().Equal(new MasterKey(key).Derive("signing-keys", 32));
        // Data encrypted with the plain key (before moving it to Vault) stays readable.
        fromVault.Decrypt("totp", new MasterKey(key).Encrypt("totp", "secret"u8)).Should().Equal("secret"u8.ToArray());
    }

    [Fact]
    public async Task The_approle_of_BlueID_may_only_decrypt_and_a_wrong_secret_or_two_sources_are_refused()
    {
        var wrapped = await WrapAsync(RandomNumberGenerator.GetBytes(32));

        // Least privilege: BlueID's token cannot wrap (encrypt) anything.
        using var anon = new HttpClient { BaseAddress = new Uri(_address + "/v1/") };
        var login = await anon.PostAsJsonAsync("auth/approle/login", new { role_id = _roleId, secret_id = _secretId });
        var token = JsonDocument.Parse(await login.Content.ReadAsStringAsync()).RootElement.GetProperty("auth").GetProperty("client_token").GetString()!;
        using var encrypt = new HttpRequestMessage(HttpMethod.Post, "transit/encrypt/blueid-master") { Content = JsonContent.Create(new { plaintext = "AAAA" }) };
        encrypt.Headers.Add("X-Vault-Token", token);
        (await anon.SendAsync(encrypt)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        ((Action)(() => MasterKey.Load(Config(wrapped, secretId: "not-the-secret")))).Should().Throw<InvalidOperationException>().WithMessage("*refused the AppRole login*");
        ((Action)(() => MasterKey.Load(Config(wrapped, plainKey: Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))))))
            .Should().Throw<InvalidOperationException>().WithMessage("*not both*");
        ((Action)(() => MasterKey.Load(Config(wrapped, address: "http://vault.example.com:8200")))).Should().Throw<InvalidOperationException>().WithMessage("*https*");
    }

    [Fact]
    public void A_vault_that_does_not_answer_stops_the_start_with_the_reason_instead_of_hanging()
    {
        var c = Config("vault:v1:x", address: "http://127.0.0.1:1");
        ((Action)(() => VaultMasterKey.Unwrap(c, attempts: 2, pause: TimeSpan.FromMilliseconds(50)))).Should().Throw<InvalidOperationException>()
            .WithMessage("*did not answer after 2 attempts*");
    }

    private IConfiguration Config(string wrapped, string? secretId = null, string? plainKey = null, string? address = null) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["BID_MASTER_KEY"] = plainKey, ["BID_MASTER_KEY_WRAPPED"] = wrapped, ["BID_VAULT_ADDR"] = address ?? _address,
            ["BID_VAULT_ROLE_ID"] = _roleId, ["BID_VAULT_SECRET_ID"] = secretId ?? _secretId, ["BID_VAULT_TRANSIT_KEY"] = "blueid-master",
        }).Build();

    private async Task<string> WrapAsync(byte[] key)
    {
        var res = await _http.PostAsJsonAsync("transit/encrypt/blueid-master", new { plaintext = Convert.ToBase64String(key) });
        res.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("data").GetProperty("ciphertext").GetString()!;
    }

    private async Task<JsonElement> Json(string path) => JsonDocument.Parse(await _http.GetStringAsync(path)).RootElement.Clone();
}
