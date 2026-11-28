using System.Globalization;
using System.Text;

namespace BlueID.Infrastructure.Text;

/// <summary>
/// Look-alike names (PROMPT 0.2): a "skeleton" in the spirit of UTS #39 — NFKC, lower case, then letters of other
/// scripts that look like Latin letters mapped to them (Cyrillic а→a, е→e, о→o; Greek ο→o, ν→v…). Two names with the same
/// skeleton but a different spelling are confusable. Deliberately narrow (docs/00 D18): diacritics are kept ("Lê" and
/// "Le" are different Vietnamese names) and same-script look-alikes (l/I, rn/m) are not folded, so real people never
/// collide. Also tells which scripts a label mixes (Latin with Cyrillic is the classic spoof).
/// </summary>
public static class Confusables
{
    private static readonly Dictionary<char, char> Map = new()
    {
        // Cyrillic
        ['а'] = 'a', ['в'] = 'b', ['е'] = 'e', ['ё'] = 'e', ['к'] = 'k', ['м'] = 'm', ['н'] = 'h', ['о'] = 'o', ['р'] = 'p', ['с'] = 'c', ['т'] = 't', ['у'] = 'y',
        ['х'] = 'x', ['ѕ'] = 's', ['і'] = 'i', ['ї'] = 'i', ['ј'] = 'j', ['һ'] = 'h', ['ԁ'] = 'd', ['ԛ'] = 'q', ['ԝ'] = 'w', ['ɡ'] = 'g', ['ь'] = 'b', ['п'] = 'n',
        // Greek
        ['α'] = 'a', ['β'] = 'b', ['ε'] = 'e', ['η'] = 'n', ['ι'] = 'i', ['κ'] = 'k', ['ν'] = 'v', ['ο'] = 'o', ['ρ'] = 'p', ['τ'] = 't', ['υ'] = 'u', ['χ'] = 'x',
        ['γ'] = 'y', ['ω'] = 'w',
        // Dotless i and other Latin letters that stand in for ASCII in spoofs
        ['ı'] = 'i', ['ɑ'] = 'a', ['ɩ'] = 'i', ['ʏ'] = 'y',
    };

    public static string Skeleton(string text)
    {
        var folded = text.Normalize(NormalizationForm.FormKC).ToLowerInvariant();
        var sb = new StringBuilder(folded.Length);
        foreach (var c in folded)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format)
            {
                continue;
            }

            sb.Append(Map.TryGetValue(c, out var m) ? m : c);
        }

        return sb.ToString();
    }

    public enum Script { Common, Latin, Cyrillic, Greek, Arabic, Hebrew, Han, Kana, Hangul, Thai, Other }

    public static Script ScriptOf(char c) => c switch
    {
        _ when char.IsAsciiDigit(c) || c is '-' or '.' or '_' or '\'' || char.IsWhiteSpace(c) => Script.Common,
        _ when c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') || c is >= 'À' and <= 'ɏ' || c is >= 'Ḁ' and <= 'ỿ' => Script.Latin,
        _ when c is >= 'Ѐ' and <= 'ԯ' => Script.Cyrillic,
        _ when c is >= 'Ͱ' and <= 'Ͽ' || c is >= 'ἀ' and <= '῿' => Script.Greek,
        _ when c is >= '؀' and <= 'ۿ' => Script.Arabic,
        _ when c is >= '֐' and <= '׿' => Script.Hebrew,
        _ when c is >= '一' and <= '鿿' || c is >= '㐀' and <= '䶿' => Script.Han,
        _ when c is >= '぀' and <= 'ヿ' => Script.Kana,
        _ when c is >= '가' and <= '힯' || c is >= 'ᄀ' and <= 'ᇿ' => Script.Hangul,
        _ when c is >= '฀' and <= '๿' => Script.Thai,
        _ => Script.Other,
    };

    /// <summary>
    /// Whether one label (a domain label, a name part) mixes scripts in a way used for spoofing. Japanese (Han + Kana)
    /// and Han + Latin are normal and allowed; Latin with Cyrillic or Greek is not.
    /// </summary>
    public static bool MixesScripts(string label)
    {
        var scripts = label.Normalize(NormalizationForm.FormC).Select(ScriptOf).Where(s => s != Script.Common).ToHashSet();
        scripts.Remove(Script.Kana);
        if (scripts.Remove(Script.Han))
        {
            scripts.Remove(Script.Latin);
            scripts.Remove(Script.Hangul);
        }

        return scripts.Count > 1;
    }
}
