using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlueID.AspNetCore;
using BlueID.Infrastructure.WebAuthn;
using BlueID.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.UnitTests;

/// <summary>
/// PROMPT 10 "Fuzz: bộ đọc CBOR/WebAuthn, SAML, SCIM filter, JWT" (SCIM in ScimTests, SAML in SamlTests). Fixed seeds: a failure
/// is reproducible. Every hostile input must end as the parser's own refusal — never another exception, never acceptance of
/// something it should not accept.
/// </summary>
public sealed class FuzzTests
{
    private const string RpId = "id.test";
    private const string Origin = "http://id.test";
    private static readonly RelyingParty Rp = RelyingParty.FromIssuer(Origin);

    /// <summary>BID_FUZZ_SCALE multiplies the rounds, BID_FUZZ_SEED shifts the seeds (deeper runs by hand; CI uses the fixed ones).</summary>
    internal static int Rounds(int n) => n * (int.TryParse(Environment.GetEnvironmentVariable("BID_FUZZ_SCALE"), out var k) && k > 0 ? k : 1);

    internal static Random Seeded(int seed) => new(seed + (int.TryParse(Environment.GetEnvironmentVariable("BID_FUZZ_SEED"), out var d) ? d : 0));

    /// <summary>One to three random edits; never returns the input unchanged (a replaced byte may equal the old one).</summary>
    internal static byte[] Mutate(Random rnd, byte[] input)
    {
        while (true)
        {
            var m = MutateOnce(rnd, input);
            if (!m.AsSpan().SequenceEqual(input))
            {
                return m;
            }
        }
    }

    private static byte[] MutateOnce(Random rnd, byte[] input)
    {
        var b = input.ToList();
        for (var n = rnd.Next(1, 4); n > 0 && b.Count > 0; n--)
        {
            var at = rnd.Next(b.Count);
            switch (rnd.Next(5))
            {
                case 0: b[at] = (byte)rnd.Next(256); break;
                case 1: b[at] ^= (byte)(1 << rnd.Next(8)); break;
                case 2: b.RemoveRange(at, Math.Min(b.Count - at, rnd.Next(1, 9))); break;
                case 3: b.InsertRange(at, Enumerable.Range(0, rnd.Next(1, 9)).Select(_ => (byte)rnd.Next(256))); break;
                default: b.InsertRange(at, b.Skip(at).Take(rnd.Next(1, 17)).ToList()); break;
            }
        }

        return [.. b];
    }

    [Fact]
    public void Cbor_input_fails_only_as_a_cbor_refusal()
    {
        var rnd = Seeded(20261129);
        using var key = new SoftAuthenticator();
        var (_, attestation) = key.Register(RpId, Origin, RandomNumberGenerator.GetBytes(32), "packed");
        byte[][] crafted =
        [
            [.. Enumerable.Repeat((byte)0x81, 10_000), 0x00],      // nesting far beyond the limit
            [0x9f, 0x00, 0xff], [0xbf, 0xff], [0x5f, 0xff],       // indefinite lengths
            [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // 2^64 - 1
            [0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // a byte string of 2^63 bytes
            [0x9b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00], // an array of 2^32 items
            [0xa2, 0x01, 0x01, 0x01, 0x02],                         // duplicate map key
            [0x63, 0xff, 0xfe, 0xfd],                               // invalid UTF-8
        ];
        var samples = new List<byte[]>(crafted);
        for (var i = 0; i < Rounds(20_000); i++)
        {
            samples.Add(i % 2 == 0 ? Mutate(rnd, attestation) : RandomNumberGenerator.GetBytes(rnd.Next(0, 48)));
        }

        foreach (var s in samples)
        {
            try
            {
                _ = Cbor.Decode(s);
            }
            catch (CborException)
            {
            }
        }
    }

    [Fact]
    public void WebAuthn_responses_fail_only_as_a_webauthn_refusal()
    {
        var rnd = Seeded(1129);
        using var key = new SoftAuthenticator();
        var challenge = RandomNumberGenerator.GetBytes(32);
        var (clientData, attestation) = key.Register(RpId, Origin, challenge, "packed-x5c");
        WebAuthnVerifier.VerifyRegistration(Rp, challenge, clientData, attestation, true, true).Should().NotBeNull("the unchanged response verifies");
        var (aClient, aData, aSig) = key.Assert(RpId, Origin, challenge);
        var stored = WebAuthnVerifier.VerifyRegistration(Rp, challenge, clientData, attestation, true, true).PublicKey;

        for (var i = 0; i < Rounds(5_000); i++)
        {
            var mutateClient = rnd.Next(3) == 0;
            try
            {
                WebAuthnVerifier.VerifyRegistration(Rp, challenge, mutateClient ? Mutate(rnd, clientData) : clientData,
                    mutateClient ? attestation : Mutate(rnd, attestation), true, true);
            }
            catch (WebAuthnException)
            {
            }

            var which = rnd.Next(3);
            try
            {
                var result = WebAuthnVerifier.VerifyAssertion(Rp, challenge, key.CredentialId,
                    which == 0 ? Mutate(rnd, aClient) : aClient, which == 1 ? Mutate(rnd, aData) : aData, which == 2 ? Mutate(rnd, aSig) : aSig, stored, true);
                // A changed signed byte can never verify (a changed signature encoding may still be the same signature).
                (which == 2).Should().BeTrue("a mutated client data or authenticator data verified");
                result.Should().NotBeNull();
            }
            catch (WebAuthnException)
            {
            }
        }
    }

    private sealed class FixedConfiguration(OpenIdConnectConfiguration config) : IConfigurationRetriever<OpenIdConnectConfiguration>
    {
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(string address, IDocumentRetriever retriever, CancellationToken cancel) =>
            Task.FromResult(config);
    }

    [Fact]
    public async Task Pushed_security_events_are_refused_never_thrown()
    {
        const string Issuer = "https://id.test/", Resource = "https://mail.test";
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = new ECDsaSecurityKey(ec) { KeyId = "k1" };
        var meta = new OpenIdConnectConfiguration { Issuer = Issuer };
        meta.SigningKeys.Add(signingKey);
        var options = Options.Create(new BlueIdOptions { Issuer = Issuer, Resource = Resource });
        await using var services = new ServiceCollection().BuildServiceProvider();
        using var processor = new BlueIdEventProcessor(options,
            new ConfigurationManager<OpenIdConnectConfiguration>("https://id.test/.well-known/openid-configuration", new FixedConfiguration(meta)),
            new InMemoryEventStore(TimeProvider.System), new InMemoryRevocations(options, TimeProvider.System), services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<BlueIdEventProcessor>.Instance);

        string Sign(Dictionary<string, object> claims) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims, SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.EcdsaSha256), TokenType = "secevent+jwt",
        });

        Dictionary<string, object> Valid(int seq) => new()
        {
            ["iss"] = Issuer, ["aud"] = Resource, ["jti"] = Guid.NewGuid().ToString("D"), ["iat"] = 1_795_900_000,
            ["events"] = new Dictionary<string, object> { ["urn:blueid:event:user.disabled:v1"] = new Dictionary<string, object> { ["reason"] = "admin_action" } },
            ["sub_id"] = new Dictionary<string, object> { ["format"] = "opaque", ["id"] = "8d2c0b8e-3f0a-4d8e-9c1e-111111111111" },
            ["bid_subject_type"] = "user", ["tid"] = "6b1f6a3e-1111-2222-3333-444444444444", ["bid_seq"] = seq, ["toe"] = 1_795_900_000,
        };

        (await processor.ProcessAsync(Sign(Valid(1)), default)).Should().BeNull("a well-formed SET is accepted");

        var rnd = Seeded(8417);
        object[] odd = [0, -1, long.MaxValue, 1e300, "", "x", "urn:blueid:event:", "urn:blueid:event:user.disabled:v99999999999", true,
            new Dictionary<string, object>(), new object[] { 1, "a" }, new Dictionary<string, object> { ["urn:blueid:event:a:vx"] = 1 },
            new Dictionary<string, object> { ["id"] = 5 }, new Dictionary<string, object> { ["id"] = new object[] { 1 } },
            new Dictionary<string, object> { ["urn:blueid:event:x"] = new Dictionary<string, object>() },
            new Dictionary<string, object> { ["urn:blueid:event:user.disabled:v99999999999"] = new Dictionary<string, object>() },
            new Dictionary<string, object> { ["urn:blueid:event:user.disabled:v-1"] = "x" },
            new Dictionary<string, object> { ["urn:blueid:event::v1"] = new Dictionary<string, object>() }];
        string[] names = ["events", "sub_id", "bid_subject_type", "tid", "bid_seq", "toe", "txn", "jti", "iss", "aud"];
        for (var i = 0; i < Rounds(2_000); i++)
        {
            string set;
            if (i % 4 == 0)
            {
                set = Encoding.ASCII.GetString(Mutate(rnd, Encoding.ASCII.GetBytes(Sign(Valid(i + 2)))));
            }
            else
            {
                var claims = Valid(i + 2);
                for (var k = rnd.Next(1, 3); k > 0; k--)
                {
                    var name = names[rnd.Next(names.Length)];
                    if (rnd.Next(4) == 0)
                    {
                        claims.Remove(name);
                    }
                    else
                    {
                        claims[name] = odd[rnd.Next(odd.Length)];
                    }
                }

                set = Sign(claims);
            }

            var act = async () => await processor.ProcessAsync(set, default);
            await act.Should().NotThrowAsync("a hostile SET is refused with an RFC 8935 error, never thrown: {0}", set);
        }
    }
}
