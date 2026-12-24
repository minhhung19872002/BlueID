using System.Net;
using BlueID.Infrastructure.Security;
using Microsoft.Extensions.Configuration;

namespace BlueID.UnitTests;

/// <summary>BUG-179: what a slow Vault may and may not do to the start of a server (the real Vault: VaultMasterKeyTests).</summary>
public sealed class VaultStartTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private sealed class Vault(string slowPath) : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            Asked.Add(path);
            if (path.EndsWith(slowPath, StringComparison.Ordinal))
            {
                throw new TaskCanceledException("HttpClient.Timeout");
            }

            var body = path.EndsWith("/login", StringComparison.Ordinal)
                ? """{"auth":{"client_token":"t"}}"""
                : "{\"data\":{\"plaintext\":\"" + Convert.ToBase64String(Key) + "\"}}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private static readonly IConfiguration Settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
    {
        ["BID_MASTER_KEY_WRAPPED"] = "vault:v1:x", ["BID_VAULT_ADDR"] = "https://vault.test", ["BID_VAULT_ROLE_ID"] = "r",
        ["BID_VAULT_SECRET_ID"] = "s", ["BID_VAULT_TRANSIT_KEY"] = "k",
    }).Build();

    [Fact]
    public void The_key_counts_even_when_vault_is_slow_to_take_the_token_back()
    {
        using var vault = new Vault("/revoke-self");
        VaultMasterKey.Unwrap(Settings, vault, attempts: 1).Should().Equal(Key);
        vault.Asked.Should().Contain(p => p.EndsWith("/revoke-self", StringComparison.Ordinal));
    }

    [Fact]
    public void A_slow_unwrap_is_tried_again_and_then_stops_the_start_with_the_reason()
    {
        using var vault = new Vault("/decrypt/k");
        ((Action)(() => VaultMasterKey.Unwrap(Settings, vault, attempts: 2, pause: TimeSpan.Zero))).Should().Throw<InvalidOperationException>()
            .WithMessage("*did not answer after 2 attempts*");
        vault.Asked.Count(p => p.EndsWith("/decrypt/k", StringComparison.Ordinal)).Should().Be(2);
    }
}
