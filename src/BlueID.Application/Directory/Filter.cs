using System.Globalization;
using System.Linq.Expressions;
using System.Net;
using System.Text;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// The filter language of the directory API and of dynamic group rules (docs/05 8.2): <c>attr op value</c> joined by
/// <c>and</c>/<c>or</c>, <c>not</c>, parentheses; <c>op</c> ∈ eq ne sw co gt ge lt le in; strings in double quotes
/// (<c>\"</c> and <c>\\</c> escaped). Only listed attributes are allowed. The result is one expression tree that EF
/// translates to SQL and that also runs in memory (dynamic group rules on a single user), with the same meaning: text
/// comparisons ignore case.
/// </summary>
public static class Filter
{
    public const int MaxLength = 2048;
    private const int MaxDepth = 16;
    private const int MaxTerms = 64;

    public static Expression<Func<T, bool>> Parse<T>(string text, IReadOnlyDictionary<string, FilterAttribute<T>> attributes)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxLength)
        {
            throw Invalid("empty or too long");
        }

        var p = Expression.Parameter(typeof(T), "x");
        var parser = new Parser<T>(Tokenize(text), attributes, p);
        var body = parser.ParseOr(0);
        if (!parser.AtEnd)
        {
            throw Invalid("unexpected text after the expression");
        }

        return Expression.Lambda<Func<T, bool>>(body, p);
    }

    public static AppException Invalid(string why) =>
        new(HttpStatusCode.BadRequest, "filter_invalid", new Dictionary<string, object?> { ["reason"] = why });

    /// <summary>True when the expression names <paramref name="attribute"/> (a word, not a piece of a quoted value).</summary>
    public static bool Mentions(string text, string attribute) => Tokenize(text).Any(t => t.Kind == Kind.Word && t.Text == attribute);

    private enum Kind { Word, String, LParen, RParen, Comma }

    private readonly record struct Token(Kind Kind, string Text);

    private static List<Token> Tokenize(string s)
    {
        var tokens = new List<Token>();
        for (var i = 0; i < s.Length;)
        {
            var c = s[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
            }
            else if (c is '(' or ')' or ',')
            {
                tokens.Add(new Token(c == '(' ? Kind.LParen : c == ')' ? Kind.RParen : Kind.Comma, c.ToString()));
                i++;
            }
            else if (c == '"')
            {
                var sb = new StringBuilder();
                i++;
                while (true)
                {
                    if (i >= s.Length)
                    {
                        throw Invalid("unterminated string");
                    }

                    if (s[i] == '\\' && i + 1 < s.Length && s[i + 1] is '"' or '\\')
                    {
                        sb.Append(s[i + 1]);
                        i += 2;
                    }
                    else if (s[i] == '"')
                    {
                        i++;
                        break;
                    }
                    else
                    {
                        sb.Append(s[i++]);
                    }
                }

                tokens.Add(new Token(Kind.String, sb.ToString()));
            }
            else
            {
                var start = i;
                while (i < s.Length && !char.IsWhiteSpace(s[i]) && s[i] is not ('(' or ')' or ',' or '"'))
                {
                    i++;
                }

                tokens.Add(new Token(Kind.Word, s[start..i]));
            }

            if (tokens.Count > MaxTerms * 6)
            {
                throw Invalid("too many terms");
            }
        }

        return tokens;
    }

    private sealed class Parser<T>(List<Token> tokens, IReadOnlyDictionary<string, FilterAttribute<T>> attributes, ParameterExpression p)
    {
        private int _pos;
        private int _terms;

        public bool AtEnd => _pos >= tokens.Count;

        public Expression ParseOr(int depth)
        {
            var left = ParseAnd(depth);
            while (IsWord("or"))
            {
                _pos++;
                left = Expression.OrElse(left, ParseAnd(depth));
            }

            return left;
        }

        private Expression ParseAnd(int depth)
        {
            var left = ParseUnary(depth);
            while (IsWord("and"))
            {
                _pos++;
                left = Expression.AndAlso(left, ParseUnary(depth));
            }

            return left;
        }

        private Expression ParseUnary(int depth)
        {
            if (depth > MaxDepth)
            {
                throw Invalid("too deeply nested");
            }

            if (IsWord("not"))
            {
                _pos++;
                return Expression.Not(ParseUnary(depth + 1));
            }

            if (Peek()?.Kind == Kind.LParen)
            {
                _pos++;
                var inner = ParseOr(depth + 1);
                Expect(Kind.RParen);
                return inner;
            }

            return ParseComparison();
        }

        private Expression ParseComparison()
        {
            if (++_terms > MaxTerms)
            {
                throw Invalid("too many terms");
            }

            var name = Next(Kind.Word).Text;
            if (!attributes.TryGetValue(name, out var attr))
            {
                throw Invalid($"unknown attribute '{name}'");
            }

            var op = Next(Kind.Word).Text;
            if (op == "in")
            {
                Expect(Kind.LParen);
                var values = new List<Token> { NextValue() };
                while (Peek()?.Kind == Kind.Comma)
                {
                    _pos++;
                    values.Add(NextValue());
                }

                Expect(Kind.RParen);
                if (values.Count > 100)
                {
                    throw Invalid("too many values in 'in'");
                }

                return values.Select(v => attr.Compare(p, "eq", v.Kind == Kind.String ? v.Text : Literal(v.Text)))
                    .Aggregate(Expression.OrElse);
            }

            if (op is not ("eq" or "ne" or "sw" or "co" or "gt" or "ge" or "lt" or "le"))
            {
                throw Invalid($"unknown operator '{op}'");
            }

            var value = NextValue();
            return attr.Compare(p, op, value.Kind == Kind.String ? value.Text : Literal(value.Text));
        }

        private static string? Literal(string word) => word switch
        {
            "null" => null,
            _ => word,
        };

        private Token NextValue()
        {
            var t = Peek() ?? throw Invalid("value expected");
            if (t.Kind is not (Kind.String or Kind.Word))
            {
                throw Invalid("value expected");
            }

            _pos++;
            return t;
        }

        private bool IsWord(string w) => Peek() is { Kind: Kind.Word } t && t.Text == w;

        private Token? Peek() => _pos < tokens.Count ? tokens[_pos] : null;

        private Token Next(Kind kind)
        {
            var t = Peek();
            if (t is null || t.Value.Kind != kind)
            {
                throw Invalid("unexpected end or token");
            }

            _pos++;
            return t.Value;
        }

        private void Expect(Kind kind) => Next(kind);
    }
}

/// <remarks>Number, Day and TextFlag: values kept as text (extension attributes, docs/00 D137).</remarks>
public enum FilterKind { Text, Id, Flag, Date, Choice, Number, Day, TextFlag }

/// <summary>One filterable attribute: its member access and value type.</summary>
public sealed class FilterAttribute<T>(FilterKind kind, Expression<Func<T, object?>> member, Type? enumType = null)
{
    public FilterKind Kind { get; } = kind;

    private static readonly System.Reflection.MethodInfo ToLower = typeof(string).GetMethod(nameof(string.ToLower), Type.EmptyTypes)!;
    private static readonly System.Reflection.MethodInfo StartsWith = typeof(string).GetMethod(nameof(string.StartsWith), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo ToInt64 = typeof(Convert).GetMethod(nameof(Convert.ToInt64), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo Contains = typeof(string).GetMethod(nameof(string.Contains), [typeof(string)])!;

    public Expression Compare(ParameterExpression p, string op, string? raw)
    {
        var body = new Replace(member.Parameters[0], p).Visit(member.Body)!;
        if (body is UnaryExpression { NodeType: ExpressionType.Convert } u)
        {
            body = u.Operand;
        }

        if (raw is null)
        {
            return op switch
            {
                "eq" => Expression.Equal(body, Expression.Constant(null, body.Type)),
                "ne" => Expression.NotEqual(body, Expression.Constant(null, body.Type)),
                _ => throw Filter.Invalid("null only with eq / ne"),
            };
        }

        switch (Kind)
        {
            case FilterKind.Number:
            {
                if (!long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n))
                {
                    throw Filter.Invalid($"'{raw}' is not a whole number");
                }

                var number = Expression.Call(ToInt64, body);
                var value = Expression.Constant(n);
                return OrMissing(op, body, op switch
                {
                    "eq" => Expression.Equal(number, value),
                    "ne" => Expression.NotEqual(number, value),
                    "gt" => Expression.GreaterThan(number, value),
                    "ge" => Expression.GreaterThanOrEqual(number, value),
                    "lt" => Expression.LessThan(number, value),
                    "le" => Expression.LessThanOrEqual(number, value),
                    _ => throw Filter.Invalid("operator not allowed for numbers"),
                });
            }

            case FilterKind.TextFlag:
                if (!bool.TryParse(raw, out var flag))
                {
                    throw Filter.Invalid($"'{raw}' is not true or false");
                }

                return OrMissing(op, body, Equality(op, body, Expression.Constant(flag ? "true" : "false")));
            case FilterKind.Day when op is "sw" or "co":
                throw Filter.Invalid("operator not allowed for dates");
            case FilterKind.Day when !DateOnly.TryParseExact(raw, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _):
                throw Filter.Invalid($"'{raw}' is not a date (yyyy-MM-dd)");
            // yyyy-MM-dd sorts as text.
            case FilterKind.Day:
            case FilterKind.Text:
            {
                var lowered = Expression.Call(body, ToLower);
                var value = Expression.Constant(raw.ToLowerInvariant());
                Expression test = op switch
                {
                    "eq" => Expression.Equal(lowered, value),
                    "ne" => Expression.NotEqual(lowered, value),
                    "sw" => Expression.Call(lowered, StartsWith, value),
                    "co" => Expression.Call(lowered, Contains, value),
                    "gt" => Expression.GreaterThan(Expression.Call(typeof(string), nameof(string.Compare), null, lowered, value), Expression.Constant(0)),
                    "ge" => Expression.GreaterThanOrEqual(Expression.Call(typeof(string), nameof(string.Compare), null, lowered, value), Expression.Constant(0)),
                    "lt" => Expression.LessThan(Expression.Call(typeof(string), nameof(string.Compare), null, lowered, value), Expression.Constant(0)),
                    "le" => Expression.LessThanOrEqual(Expression.Call(typeof(string), nameof(string.Compare), null, lowered, value), Expression.Constant(0)),
                    _ => throw Filter.Invalid("operator not allowed"),
                };
                return OrMissing(op, body, test);
            }

            case FilterKind.Id:
                if (!Guid.TryParse(raw, out var g))
                {
                    throw Filter.Invalid($"'{raw}' is not an id");
                }

                return Equality(op, body, Expression.Constant(g, body.Type));
            case FilterKind.Flag:
                if (!bool.TryParse(raw, out var b))
                {
                    throw Filter.Invalid($"'{raw}' is not true or false");
                }

                return Equality(op, body, Expression.Constant(b, body.Type));
            case FilterKind.Choice:
            {
                var match = Enum.GetValues(enumType!).Cast<Enum>()
                    .FirstOrDefault(v => string.Equals(UpperName(v), raw, StringComparison.OrdinalIgnoreCase))
                    ?? throw Filter.Invalid($"'{raw}' is not a known value");
                return Equality(op, body, Expression.Constant(match, body.Type));
            }

            case FilterKind.Date:
                if (!DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d))
                {
                    throw Filter.Invalid($"'{raw}' is not a date");
                }

                var dc = Expression.Constant(d.ToUniversalTime(), body.Type);
                return op switch
                {
                    "eq" => Expression.Equal(body, dc),
                    "ne" => Expression.NotEqual(body, dc),
                    "gt" => Expression.GreaterThan(body, dc),
                    "ge" => Expression.GreaterThanOrEqual(body, dc),
                    "lt" => Expression.LessThan(body, dc),
                    "le" => Expression.LessThanOrEqual(body, dc),
                    _ => throw Filter.Invalid("operator not allowed for dates"),
                };
            default:
                throw Filter.Invalid("unsupported attribute");
        }
    }

    /// <summary>"ne" also matches a missing value (Graph semantics); everything else needs a value.</summary>
    private static Expression OrMissing(string op, Expression body, Expression test) => op == "ne"
        ? Expression.OrElse(Expression.Equal(body, Expression.Constant(null, typeof(string))), test)
        : Expression.AndAlso(Expression.NotEqual(body, Expression.Constant(null, typeof(string))), test);

    private static string UpperName(Enum v) => System.Text.Json.JsonNamingPolicy.SnakeCaseUpper.ConvertName(v.ToString());

    private static Expression Equality(string op, Expression body, Expression value) => op switch
    {
        "eq" => Expression.Equal(body, value),
        "ne" => Expression.NotEqual(body, value),
        _ => throw Filter.Invalid("only eq / ne for this attribute"),
    };

    private sealed class Replace(ParameterExpression from, ParameterExpression to) : ExpressionVisitor
    {
        protected override Expression VisitParameter(ParameterExpression node) => node == from ? to : base.VisitParameter(node);
    }
}

/// <summary>The filterable attributes of users and groups (also listed in OpenAPI and docs/05 8.2).</summary>
public static class FilterAttributes
{
    public static readonly IReadOnlyDictionary<string, FilterAttribute<User>> Users = new Dictionary<string, FilterAttribute<User>>(StringComparer.Ordinal)
    {
        ["id"] = new(FilterKind.Id, u => u.Id),
        ["userPrincipalName"] = new(FilterKind.Text, u => u.UserPrincipalName),
        ["displayName"] = new(FilterKind.Text, u => u.DisplayName),
        ["givenName"] = new(FilterKind.Text, u => u.GivenName),
        ["familyName"] = new(FilterKind.Text, u => u.FamilyName),
        ["mail"] = new(FilterKind.Text, u => u.Mail),
        ["jobTitle"] = new(FilterKind.Text, u => u.JobTitle),
        ["department"] = new(FilterKind.Text, u => u.Department),
        ["office"] = new(FilterKind.Text, u => u.Office),
        ["employeeId"] = new(FilterKind.Text, u => u.EmployeeId),
        ["usageLocation"] = new(FilterKind.Text, u => u.UsageLocation),
        ["locale"] = new(FilterKind.Text, u => u.Locale),
        ["externalId"] = new(FilterKind.Text, u => u.ExternalId),
        ["managerId"] = new(FilterKind.Id, u => u.ManagerId),
        ["orgUnitId"] = new(FilterKind.Id, u => u.OrgUnitId),
        ["accountType"] = new(FilterKind.Choice, u => u.AccountType, typeof(AccountType)),
        // Contract 1.19: resource accounts by kind (people have none).
        ["resourceKind"] = new(FilterKind.Choice, u => u.ResourceKind, typeof(ResourceKind)),
        ["source"] = new(FilterKind.Choice, u => u.Source, typeof(UserSource)),
        ["status"] = new(FilterKind.Choice, u => u.Status, typeof(UserStatus)),
        ["accountEnabled"] = new(FilterKind.Flag, u => u.Status == UserStatus.Active),
        ["createdAt"] = new(FilterKind.Date, u => u.CreatedAt),
        ["updatedAt"] = new(FilterKind.Date, u => u.UpdatedAt),
    };

    public static readonly IReadOnlyDictionary<string, FilterAttribute<Group>> Groups = new Dictionary<string, FilterAttribute<Group>>(StringComparer.Ordinal)
    {
        ["id"] = new(FilterKind.Id, g => g.Id),
        ["displayName"] = new(FilterKind.Text, g => g.DisplayName),
        ["mail"] = new(FilterKind.Text, g => g.Mail),
        ["externalId"] = new(FilterKind.Text, g => g.ExternalId),
        ["type"] = new(FilterKind.Choice, g => g.Type, typeof(GroupType)),
        ["membership"] = new(FilterKind.Choice, g => g.Membership, typeof(GroupMembership)),
        ["orgUnitId"] = new(FilterKind.Id, g => g.OrgUnitId),
        ["visibility"] = new(FilterKind.Choice, g => g.Visibility, typeof(GroupVisibility)),
        ["isAssignableToRole"] = new(FilterKind.Flag, g => g.AssignableToRoles),
        ["source"] = new(FilterKind.Choice, g => g.Source, typeof(UserSource)),
        ["createdAt"] = new(FilterKind.Date, g => g.CreatedAt),
    };

    /// <summary>Attributes a dynamic group rule may use: what a person is, not who they are (no id, no dates).</summary>
    public static readonly IReadOnlyDictionary<string, FilterAttribute<User>> DynamicRule =
        Users.Where(kv => kv.Key is not ("id" or "createdAt" or "updatedAt")).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);

    /// <summary>
    /// Contract 1.59 (docs/00 D137): the attributes plus the tenant's extension attributes as <c>extensions.&lt;name&gt;</c>, typed by their
    /// definition. Never the custom security attributes (D110): a filter would tell their values to people who may not see them.
    /// </summary>
    public static async Task<IReadOnlyDictionary<string, FilterAttribute<User>>> WithExtensionsAsync(this BlueIdDbContext db, Guid tenantId,
        IReadOnlyDictionary<string, FilterAttribute<User>> attributes, string text, CancellationToken ct)
    {
        if (!text.Contains(ExtensionAttributes.FilterPrefix, StringComparison.Ordinal))
        {
            return attributes;
        }

        var all = new Dictionary<string, FilterAttribute<User>>(attributes, StringComparer.Ordinal);
        foreach (var x in await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == tenantId && !x.Security)
                     .Select(x => new { x.Name, x.Type }).ToListAsync(ct))
        {
            var name = x.Name;
            all[ExtensionAttributes.FilterPrefix + name] = new(x.Type switch
            {
                "INTEGER" => FilterKind.Number,
                "BOOLEAN" => FilterKind.TextFlag,
                "DATE" => FilterKind.Day,
                _ => FilterKind.Text,
            }, u => JsonText.Of(u.Extensions, name));
        }

        return all;
    }
}
