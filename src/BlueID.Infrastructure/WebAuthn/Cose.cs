using System.Security.Cryptography;

namespace BlueID.Infrastructure.WebAuthn;

/// <summary>
/// COSE public keys (RFC 9052/9053) as WebAuthn authenticators send them, turned into .NET keys. Supported: ES256
/// (EC2, P-256) and RS256 (RSA ≥ 2048 bits). EdDSA is not offered: .NET 10 has no built-in Ed25519 (PROMPT 6.1 allows
/// it only then; docs/00 D17).
/// </summary>
public static class Cose
{
    public const long Es256 = -7;
    public const long Rs256 = -257;

    /// <summary>Algorithms offered in pubKeyCredParams, most preferred first.</summary>
    public static readonly long[] Supported = [Es256, Rs256];

    private const long KtyEc2 = 2;
    private const long KtyRsa = 3;
    private const long CrvP256 = 1;

    /// <summary>Parses and checks a COSE_Key; returns its algorithm. Throws <see cref="WebAuthnException"/> when unusable.</summary>
    public static long Algorithm(ReadOnlySpan<byte> coseKey)
    {
        using var key = Load(coseKey, out var alg);
        return alg;
    }

    public static bool Verify(ReadOnlySpan<byte> coseKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        using var key = Load(coseKey, out var alg);
        return Verify(key, alg, data, signature);
    }

    public static bool Verify(AsymmetricAlgorithm key, long alg, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => key switch
    {
        // WebAuthn L2 6.5.6: ES256 signatures are ASN.1 DER Ecdsa-Sig-Value.
        ECDsa ec when alg == Es256 => ec.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence),
        RSA rsa when alg == Rs256 => rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        _ => false,
    };

    public static AsymmetricAlgorithm Load(ReadOnlySpan<byte> coseKey, out long alg)
    {
        CborMap map;
        try
        {
            map = Cbor.Decode(coseKey) as CborMap ?? throw new WebAuthnException("cose_not_a_map");
        }
        catch (CborException)
        {
            throw new WebAuthnException("cose_malformed");
        }

        try
        {
            var kty = map.Get<long>(1L);
            alg = map.Get<long>(3L);
            if (kty == KtyEc2 && alg == Es256)
            {
                if (map.Get<long>(-1L) != CrvP256)
                {
                    throw new WebAuthnException("cose_curve_unsupported");
                }

                var x = map.Get<byte[]>(-2L);
                var y = map.Get<byte[]>(-3L);
                if (x.Length != 32 || y.Length != 32)
                {
                    throw new WebAuthnException("cose_point_invalid");
                }

                try
                {
                    // ImportParameters validates that the point is on the curve.
                    return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });
                }
                catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
                {
                    // Windows CNG reports a point off the curve as PlatformNotSupportedException.
                    throw new WebAuthnException("cose_point_invalid");
                }
            }

            if (kty == KtyRsa && alg == Rs256)
            {
                var n = map.Get<byte[]>(-1L);
                var e = map.Get<byte[]>(-2L);
                if (n.Length < 256 || e.Length is 0 or > 8)
                {
                    throw new WebAuthnException("cose_rsa_too_small");
                }

                var rsa = RSA.Create();
                try
                {
                    rsa.ImportParameters(new RSAParameters { Modulus = n, Exponent = e });
                }
                catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
                {
                    rsa.Dispose();
                    throw new WebAuthnException("cose_rsa_invalid");
                }

                return rsa;
            }

            throw new WebAuthnException("cose_algorithm_unsupported");
        }
        catch (CborException)
        {
            throw new WebAuthnException("cose_malformed");
        }
    }

    /// <summary>COSE_Key of a P-256 public key (software authenticator in tests).</summary>
    public static byte[] FromEcdsa(ECDsa key)
    {
        var p = key.ExportParameters(false);
        return CborWriter.Encode(new List<KeyValuePair<object, object?>>
        {
            new(1L, KtyEc2), new(3L, Es256), new(-1L, CrvP256), new(-2L, p.Q.X!), new(-3L, p.Q.Y!),
        });
    }

    /// <summary>COSE_Key of an RSA public key (software authenticator in tests).</summary>
    public static byte[] FromRsa(RSA key)
    {
        var p = key.ExportParameters(false);
        return CborWriter.Encode(new List<KeyValuePair<object, object?>>
        {
            new(1L, KtyRsa), new(3L, Rs256), new(-1L, p.Modulus!), new(-2L, p.Exponent!),
        });
    }
}

/// <summary>A WebAuthn response that must be refused. The code goes to the sign-in log, never to the page.</summary>
public sealed class WebAuthnException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
