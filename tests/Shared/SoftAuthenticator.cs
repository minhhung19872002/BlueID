using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using BlueID.Infrastructure.WebAuthn;

namespace BlueID.Tests.Shared;

/// <summary>
/// A WebAuthn authenticator in software, for tests only: builds attestation objects and assertions byte by byte the
/// way the WebAuthn spec lays them out, so the server verifier can be tested with good and deliberately broken
/// responses. (The browser path is tested against Chrome's virtual authenticator: scripts/dev-webauthn-check.py.)
/// </summary>
public sealed class SoftAuthenticator : IDisposable
{
    public const byte Up = 0x01;
    public const byte Uv = 0x04;
    public const byte Be = 0x08;
    public const byte Bs = 0x10;
    public const byte At = 0x40;
    public const byte Ed = 0x80;

    public ECDsa? Ec { get; }
    public RSA? Rsa { get; }
    public byte[] CredentialId { get; init; } = RandomNumberGenerator.GetBytes(32);
    public Guid Aaguid { get; init; } = Guid.Parse("01020304-0506-0708-090a-0b0c0d0e0f10");
    public uint Counter { get; set; }

    /// <summary>An authenticator that holds a given key (the sample passkey of the seed).</summary>
    public SoftAuthenticator(ECDsa key) => Ec = key;

    public SoftAuthenticator(bool rsa = false)
    {
        if (rsa)
        {
            Rsa = RSA.Create(2048);
        }
        else
        {
            Ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }
    }

    public byte[] CoseKey => Ec is not null ? Cose.FromEcdsa(Ec) : Cose.FromRsa(Rsa!);

    public static byte[] ClientData(string type, ReadOnlySpan<byte> challenge, string origin, bool crossOrigin = false) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["type"] = type, ["challenge"] = Base64Url.Encode(challenge), ["origin"] = origin, ["crossOrigin"] = crossOrigin,
        }));

    public byte[] AuthData(string rpId, byte flags, bool attested, uint counter, byte[]? extensions = null, byte[]? trailing = null)
    {
        var ms = new MemoryStream();
        ms.Write(SHA256.HashData(Encoding.UTF8.GetBytes(rpId)));
        ms.WriteByte((byte)(flags | (attested ? At : 0) | (extensions is null ? 0 : Ed)));
        ms.Write([(byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter]);
        if (attested)
        {
            ms.Write(Aaguid.ToByteArray(bigEndian: true));
            ms.Write([(byte)(CredentialId.Length >> 8), (byte)CredentialId.Length]);
            ms.Write(CredentialId);
            ms.Write(CoseKey);
        }

        if (extensions is not null)
        {
            ms.Write(extensions);
        }

        if (trailing is not null)
        {
            ms.Write(trailing);
        }

        return ms.ToArray();
    }

    public byte[] Sign(byte[] data) => Ec is not null
        ? Ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
        : Rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    /// <summary>attestationObject with fmt none, packed (self) or packed with an x5c certificate.</summary>
    public (byte[] ClientData, byte[] AttestationObject) Register(string rpId, string origin, byte[] challenge, string fmt = "none", byte flags = Up | Uv,
        string type = "webauthn.create", bool crossOrigin = false, string? rpIdInAuthData = null, Func<byte[], byte[]>? tamper = null)
    {
        var clientData = ClientData(type, challenge, origin, crossOrigin);
        var authData = AuthData(rpIdInAuthData ?? rpId, flags, true, Counter);
        authData = tamper?.Invoke(authData) ?? authData;
        var toSign = authData.Concat(SHA256.HashData(clientData)).ToArray();
        var alg = Ec is not null ? Cose.Es256 : Cose.Rs256;
        List<KeyValuePair<object, object?>> stmt = fmt switch
        {
            "none" => [],
            "packed" => [new("alg", alg), new("sig", Sign(toSign))],
            "packed-x5c" => PackedX5c(toSign),
            "packed-badsig" => [new("alg", alg), new("sig", Sign(Encoding.ASCII.GetBytes("something else")))],
            _ => throw new ArgumentOutOfRangeException(nameof(fmt)),
        };
        var att = CborWriter.Encode(new List<KeyValuePair<object, object?>>
        {
            new("fmt", fmt.StartsWith("packed", StringComparison.Ordinal) ? "packed" : fmt), new("attStmt", stmt), new("authData", authData),
        });
        return (clientData, att);
    }

    public (byte[] ClientData, byte[] AuthData, byte[] Signature) Assert(string rpId, string origin, byte[] challenge, byte flags = Up | Uv,
        string type = "webauthn.get", uint? counter = null)
    {
        Counter = counter ?? Counter + 1;
        var clientData = ClientData(type, challenge, origin);
        var authData = AuthData(rpId, flags, false, Counter);
        return (clientData, authData, Sign(authData.Concat(SHA256.HashData(clientData)).ToArray()));
    }

    /// <summary>PublicKeyCredential.toJSON() of a registration (what the browser posts).</summary>
    public string RegistrationJson(byte[] clientData, byte[] attestationObject) => JsonSerializer.Serialize(new
    {
        id = Base64Url.Encode(CredentialId), rawId = Base64Url.Encode(CredentialId), type = "public-key",
        response = new { clientDataJSON = Base64Url.Encode(clientData), attestationObject = Base64Url.Encode(attestationObject), transports = new[] { "internal" } },
    });

    public string AssertionJson(byte[] clientData, byte[] authData, byte[] signature, byte[]? userHandle) => JsonSerializer.Serialize(new
    {
        id = Base64Url.Encode(CredentialId), rawId = Base64Url.Encode(CredentialId), type = "public-key",
        response = new
        {
            clientDataJSON = Base64Url.Encode(clientData), authenticatorData = Base64Url.Encode(authData), signature = Base64Url.Encode(signature),
            userHandle = userHandle is null ? null : Base64Url.Encode(userHandle),
        },
    });

    /// <summary>Challenge from an options object (JSON form, base64url).</summary>
    public static byte[] ChallengeOf(JsonElement publicKey) => Base64Url.Decode(publicKey.GetProperty("challenge").GetString()!);

    private List<KeyValuePair<object, object?>> PackedX5c(byte[] toSign)
    {
        using var attKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("C=VN, O=BlueID Test, OU=Authenticator Attestation, CN=Soft Authenticator", attKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var aaguid = new byte[18];
        aaguid[0] = 0x04;
        aaguid[1] = 16;
        Aaguid.ToByteArray(bigEndian: true).CopyTo(aaguid, 2);
        req.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.45724.1.1.4", aaguid, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return [new("alg", Cose.Es256), new("sig", attKey.SignData(toSign, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
            new("x5c", new List<object?> { cert.RawData })];
    }

    public void Dispose()
    {
        Ec?.Dispose();
        Rsa?.Dispose();
    }
}
