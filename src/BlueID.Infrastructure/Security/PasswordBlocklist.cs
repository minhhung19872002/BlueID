using System.IO.Compression;
using System.Text;

namespace BlueID.Infrastructure.Security;

/// <summary>
/// Common and breached passwords shipped with BlueID (PROMPT 6.1: no outside service is called). Source: the NCSC
/// "100k most used passwords" list from SecLists (MIT, docs/09), entries of 8+ characters, lower case NFC, plus common
/// Vietnamese and product-name choices. A password is refused when it equals an entry after the same normalisation,
/// or when it is an entry followed by digits/punctuation only ("password2026!").
/// </summary>
public static class PasswordBlocklist
{
    private static readonly Lazy<HashSet<string>> Entries = new(Load);

    public static int Count => Entries.Value.Count;

    public static bool Contains(string password)
    {
        var p = password.Normalize(NormalizationForm.FormC).ToLowerInvariant();
        if (Entries.Value.Contains(p))
        {
            return true;
        }

        // Strip a trailing run of digits and symbols: the most common way people "strengthen" a listed password.
        var end = p.Length;
        while (end > 0 && !char.IsLetter(p[end - 1]))
        {
            end--;
        }

        return end >= 8 && end < p.Length && Entries.Value.Contains(p[..end]);
    }

    private static HashSet<string> Load()
    {
        using var stream = typeof(PasswordBlocklist).Assembly.GetManifestResourceStream("BlueID.Security.common-passwords.txt.gz")
            ?? throw new InvalidOperationException("The password blocklist resource is missing.");
        using var gz = new GZipStream(stream, CompressionMode.Decompress);
        using var reader = new StreamReader(gz, Encoding.UTF8);
        var set = new HashSet<string>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 0)
            {
                set.Add(line);
            }
        }

        return set;
    }
}
