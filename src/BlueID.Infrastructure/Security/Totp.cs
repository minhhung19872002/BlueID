using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace BlueID.Infrastructure.Security;

/// <summary>
/// TOTP (RFC 6238) over HOTP (RFC 4226) with the HMAC of System.Security.Cryptography. BlueID issues SHA-1, 6 digits,
/// 30 seconds: the only parameters every authenticator app reads from an otpauth:// URI.
/// </summary>
public static class Totp
{
    public const int Digits = 6;
    public const int PeriodSeconds = 30;
    public const int SecretBytes = 20;

    /// <summary>Accepted clock difference, in steps, on each side of now (RFC 6238 5.2).</summary>
    public const int Window = 1;

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(SecretBytes);

    public static long StepAt(DateTimeOffset time, int period = PeriodSeconds) => time.ToUnixTimeSeconds() / period;

    /// <summary>HOTP value of one counter (RFC 4226 5.3: dynamic truncation).</summary>
    public static string Code(ReadOnlySpan<byte> secret, long counter, int digits = Digits, HashAlgorithmName? algorithm = null)
    {
        Span<byte> message = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(message, counter);
        var alg = algorithm ?? HashAlgorithmName.SHA1;
        // HMAC-SHA1 is what RFC 6238 and every authenticator app use; HMAC (not plain SHA-1) is not affected by SHA-1
        // collisions (RFC 6151 / NIST SP 800-107).
#pragma warning disable CA5350
        byte[] mac = alg == HashAlgorithmName.SHA1 ? HMACSHA1.HashData(secret, message)
#pragma warning restore CA5350
            : alg == HashAlgorithmName.SHA256 ? HMACSHA256.HashData(secret, message)
            : alg == HashAlgorithmName.SHA512 ? HMACSHA512.HashData(secret, message)
            : throw new ArgumentOutOfRangeException(nameof(algorithm));
        var offset = mac[^1] & 0x0f;
        var binary = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
        var modulo = (int)Math.Pow(10, digits);
        return (binary % modulo).ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    /// <summary>
    /// The step a code matches within the window, or null. Every candidate step is computed and compared in fixed time,
    /// so the answer time does not say which step matched.
    /// </summary>
    public static long? Match(ReadOnlySpan<byte> secret, string code, DateTimeOffset now, int period = PeriodSeconds, int digits = Digits)
    {
        var typed = Normalize(code, digits);
        if (typed is null)
        {
            return null;
        }

        var current = StepAt(now, period);
        long? found = null;
        for (var step = current - Window; step <= current + Window; step++)
        {
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Code(secret, step, digits)), Encoding.ASCII.GetBytes(typed)))
            {
                found ??= step;
            }
        }

        return found;
    }

    /// <summary>Digits only, spaces and dashes removed (people type "123 456"); null when it cannot be a code.</summary>
    public static string? Normalize(string? code, int digits = Digits)
    {
        if (string.IsNullOrEmpty(code) || code.Length > 16)
        {
            return null;
        }

        var sb = new StringBuilder(Digits);
        foreach (var c in code)
        {
            if (c is >= '0' and <= '9')
            {
                sb.Append(c);
            }
            else if (c is not (' ' or '-'))
            {
                return null;
            }
        }

        return sb.Length == digits ? sb.ToString() : null;
    }

    /// <summary>otpauth:// URI (Key Uri Format) for the QR code: issuer prefix in the label and as a parameter.</summary>
    public static string OtpAuthUri(string issuer, string account, ReadOnlySpan<byte> secret) =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={Base32.Encode(secret)}" +
        $"&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={PeriodSeconds}";
}

/// <summary>RFC 4648 base32 without padding (the alphabet authenticator apps expect for TOTP secrets).</summary>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return sb.ToString();
    }

    public static byte[] Decode(string text)
    {
        var clean = text.Replace(" ", "", StringComparison.Ordinal).TrimEnd('=').ToUpperInvariant();
        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var c in clean)
        {
            var v = Alphabet.IndexOf(c, StringComparison.Ordinal);
            if (v < 0)
            {
                throw new FormatException("Not base32.");
            }

            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((buffer >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }

        return [.. output];
    }
}
