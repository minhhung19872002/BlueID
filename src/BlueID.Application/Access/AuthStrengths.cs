namespace BlueID.Application.Access;

/// <summary>
/// Custom authentication strengths (docs/00 D98, docs/13 row 12n): a tenant names a set of method combinations; a conditional access grant
/// requires one of them. Combinations are read from the session's amr (RFC 8176), so they are as fine as amr is: "otp" covers an authenticator
/// app, a hardware OATH token, an e-mail code and a recovery code (a tenant that wants no e-mail codes turns them off in the MFA policy).
/// </summary>
public static class AuthStrengths
{
    public const string Passkey = "passkey";
    public const string PasswordSecurityKey = "password+securityKey";
    public const string PasswordOtp = "password+otp";
    public const string TemporaryAccessPass = "temporaryAccessPass";
    public const string FederatedMfa = "federatedMfa";

    /// <summary>Combination → the amr values a session must all have.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> Combinations = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [Passkey] = ["hwk", "user"],
        [PasswordSecurityKey] = ["pwd", "hwk"],
        [PasswordOtp] = ["pwd", "otp"],
        [TemporaryAccessPass] = ["tap"],
        [FederatedMfa] = ["fed", "mfa"],
    };

    /// <summary>Phishing-resistant combinations: a strength made only of these steps up with acr phr, else mfa.</summary>
    public static readonly string[] PhishingResistant = [Passkey, PasswordSecurityKey];

    public static bool Satisfies(IReadOnlyList<string> amr, IEnumerable<string> combinations) =>
        combinations.Any(c => Combinations.TryGetValue(c, out var needed) && needed.All(amr.Contains));

    public static bool OnlyPhishingResistant(IReadOnlyCollection<string> combinations) =>
        combinations.Count > 0 && combinations.All(c => PhishingResistant.Contains(c, StringComparer.Ordinal));
}
