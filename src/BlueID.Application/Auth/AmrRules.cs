namespace BlueID.Application.Auth;

/// <summary>RFC 8176 authentication method references of a sign-in made of several steps.</summary>
public static class AmrRules
{
    /// <summary>The values of every step, plus "mfa" when two kinds of factor were proven.</summary>
    public static string[] Combine(IEnumerable<string> first, IEnumerable<string> second)
    {
        var all = first.Concat(second).Where(v => v != "mfa").Distinct(StringComparer.Ordinal).ToList();
        var knowledge = all.Contains("pwd");
        var possession = all.Contains("otp") || all.Contains("hwk") || all.Contains("swk");
        // A passkey with user verification is two factors in one gesture (possession + PIN or biometric).
        var verifiedKey = all.Contains("hwk") && all.Contains("user");
        // Contract 1.42 (docs/00 D117): a certificate (swk) and a second, separate thing the person holds (authenticator code, security key).
        var certificateAndOther = all.Contains("swk") && (all.Contains("otp") || all.Contains("hwk"));
        if ((knowledge && possession) || verifiedKey || certificateAndOther)
        {
            all.Add("mfa");
        }

        return [.. all];
    }
}
