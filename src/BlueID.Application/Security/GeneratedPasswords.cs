using System.Security.Cryptography;

namespace BlueID.Application.Security;

/// <summary>
/// Contract 1.23 (B-03): passwords BlueID makes for an administrator's reset. Four character classes, no look-alikes (0/O, 1/l/I),
/// uniform choice from the system's CSPRNG; at least 20 characters (≈ 118 bits) or the tenant's minimum length, whichever is longer.
/// </summary>
public static class GeneratedPasswords
{
    public const int Length = 20;

    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Digits = "23456789";
    private const string Symbols = "!#%+-=?@_";

    public static string New(int minLength = Length)
    {
        var length = Math.Max(Length, minLength);
        var all = Lower + Upper + Digits + Symbols;
        var chars = new char[length];
        // One of each class, the rest from all, then shuffled (Fisher-Yates with the same generator).
        chars[0] = Lower[RandomNumberGenerator.GetInt32(Lower.Length)];
        chars[1] = Upper[RandomNumberGenerator.GetInt32(Upper.Length)];
        chars[2] = Digits[RandomNumberGenerator.GetInt32(Digits.Length)];
        chars[3] = Symbols[RandomNumberGenerator.GetInt32(Symbols.Length)];
        for (var i = 4; i < length; i++)
        {
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];
        }

        for (var i = length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }
}
