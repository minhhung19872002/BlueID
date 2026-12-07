using System.Globalization;
using BlueID.Application.Common;
using BlueID.Domain;

namespace BlueID.Application.Directory;

/// <summary>
/// Group naming policy (contract 1.28, BlueAdmin B-22, docs/00 D67): blocked words are whole words (or runs of words) of the name the caller
/// gave, case-insensitive; the prefix and suffix are added when the name does not already carry them. Not for groups synchronised by SCIM/LDAP.
/// </summary>
public static class GroupNaming
{
    public const int MaxAffix = 50;
    public const int MaxBlockedWords = 1000;
    public const int MaxBlockedWordLength = 64;
    public const int MaxName = 256;

    /// <summary>Whether the naming policy covers a group of this source (synchronised groups keep the source system's names).</summary>
    public static bool Applies(UserSource source) => source is not (UserSource.Scim or UserSource.LdapSync);

    /// <summary>The name to store for <paramref name="name"/> (already cleaned and length-checked), or a field error on displayName.</summary>
    public static string Apply(GroupPolicy policy, string name)
    {
        if (BlockedWordIn(policy.BlockedWords, name) is not null)
        {
            throw new ValidationFailedException([new FieldError("displayName", "group_name_blocked")]);
        }

        var result = name;
        if (policy.NamePrefix.Length > 0 && !result.StartsWith(policy.NamePrefix, StringComparison.OrdinalIgnoreCase))
        {
            result = policy.NamePrefix + result;
        }

        if (policy.NameSuffix.Length > 0 && !result.EndsWith(policy.NameSuffix, StringComparison.OrdinalIgnoreCase))
        {
            result += policy.NameSuffix;
        }

        if (result.Length > MaxName)
        {
            throw new ValidationFailedException([new FieldError("displayName", "group_name_policy")]);
        }

        return result;
    }

    /// <summary>The first blocked entry found in <paramref name="name"/> as whole consecutive words, or null.</summary>
    public static string? BlockedWordIn(IReadOnlyList<string> blocked, string name)
    {
        if (blocked.Count == 0)
        {
            return null;
        }

        var words = Words(name);
        foreach (var entry in blocked)
        {
            var needle = Words(entry);
            if (needle.Count == 0 || needle.Count > words.Count)
            {
                continue;
            }

            for (var i = 0; i + needle.Count <= words.Count; i++)
            {
                var all = true;
                for (var j = 0; j < needle.Count && all; j++)
                {
                    all = string.Equals(words[i + j], needle[j], StringComparison.Ordinal);
                }

                if (all)
                {
                    return entry;
                }
            }
        }

        return null;
    }

    /// <summary>Runs of letters, digits and combining marks, lower-cased (invariant), in NFC.</summary>
    public static IReadOnlyList<string> Words(string text)
    {
        var words = new List<string>();
        var current = new System.Text.StringBuilder();
        foreach (var c in text.Normalize(System.Text.NormalizationForm.FormC))
        {
            var category = CharUnicodeInfo.GetUnicodeCategory(c);
            if (char.IsLetterOrDigit(c) || category is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark)
            {
                current.Append(char.ToLowerInvariant(c));
            }
            else if (current.Length > 0)
            {
                words.Add(current.ToString());
                current.Clear();
            }
        }

        if (current.Length > 0)
        {
            words.Add(current.ToString());
        }

        return words;
    }
}
