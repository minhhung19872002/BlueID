using System.Globalization;
using System.Linq.Expressions;
using System.Text;

namespace BlueID.Application.Scim;

/// <summary>A SCIM error (RFC 7644 3.12): HTTP status and, for 400, a scimType.</summary>
public sealed class ScimException(int status, string? scimType, string detail) : Exception(detail)
{
    public int Status { get; } = status;
    public string? ScimType { get; } = scimType;

    public static ScimException InvalidFilter(string detail) => new(400, "invalidFilter", detail);
    public static ScimException InvalidValue(string detail) => new(400, "invalidValue", detail);
    public static ScimException InvalidPath(string detail) => new(400, "invalidPath", detail);
    public static ScimException NoTarget(string detail) => new(400, "noTarget", detail);
    public static ScimException Uniqueness(string detail) => new(409, "uniqueness", detail);
    public static ScimException Mutability(string detail) => new(400, "mutability", detail);
    public static ScimException NotFound(string detail) => new(404, null, detail);
}

/// <summary>How one filterable SCIM attribute becomes an expression: given the operator ("pr" has no value).</summary>
public delegate Expression ScimComparison(ParameterExpression p, string op, string? value);

/// <summary>
/// The SCIM filter language (RFC 7644 3.4.2.2): attrPath op value, "pr", and/or/not, parentheses and value paths
/// (<c>emails[type eq "work"]</c>, flattened to <c>emails.type</c> because BlueID keeps one value per such attribute).
/// Attribute names and operators ignore case; schema URNs may prefix a path. The result is one expression tree EF turns
/// into SQL. Limits as in the directory filter: length, depth, terms.
/// </summary>
public static class ScimFilter
{
    public const int MaxLength = 2048;
    private const int MaxDepth = 16;
    private const int MaxTerms = 64;
    public const string CoreUser = "urn:ietf:params:scim:schemas:core:2.0:user:";
    public const string CoreGroup = "urn:ietf:params:scim:schemas:core:2.0:group:";
    public const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user:";
    /// <summary>Contract 1.42 (docs/00 D116): BlueID's HR extension (hire and leave dates, manager by employee number).</summary>
    public const string Hr = "urn:blueid:params:scim:schemas:extension:hr:1.0:user:";

    /// <summary>Contract 1.66 (docs/00 D145): the organisation's own extension attributes.</summary>
    public const string Organisation = "urn:blueid:params:scim:schemas:extension:organisation:1.0:user:";

    public static Expression<Func<T, bool>> Parse<T>(string text, IReadOnlyDictionary<string, ScimComparison> attributes)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxLength)
        {
            throw ScimException.InvalidFilter("The filter is empty or too long.");
        }

        var p = Expression.Parameter(typeof(T), "x");
        var parser = new Parser(Tokenize(text), attributes, p);
        var body = parser.ParseOr(0, null);
        if (!parser.AtEnd)
        {
            throw ScimException.InvalidFilter("Unexpected text after the filter.");
        }

        return Expression.Lambda<Func<T, bool>>(body, p);
    }

    /// <summary>Lower case, schema URN removed (enterprise attributes become "enterprise.x").</summary>
    public static string NormalizePath(string path)
    {
        var s = path.ToLowerInvariant();
        if (s.StartsWith(Enterprise, StringComparison.Ordinal))
        {
            return "enterprise." + s[Enterprise.Length..];
        }

        if (s.StartsWith(Hr, StringComparison.Ordinal))
        {
            return "hr." + s[Hr.Length..];
        }

        if (s.StartsWith(Organisation, StringComparison.Ordinal))
        {
            return "organisation." + s[Organisation.Length..];
        }

        if (s + ":" == Organisation)
        {
            return "organisation";
        }

        // The extension object itself: its version ("2.0", "1.0") is not a path dot.
        if (s + ":" == Enterprise)
        {
            return "enterprise";
        }

        if (s + ":" == Hr)
        {
            return "hr";
        }

        foreach (var prefix in new[] { CoreUser, CoreGroup })
        {
            if (s.StartsWith(prefix, StringComparison.Ordinal))
            {
                return s[prefix.Length..];
            }
        }

        return s;
    }

    private enum Kind { Word, String, LParen, RParen, LBracket, RBracket }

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
            else if (c is '(' or ')' or '[' or ']')
            {
                tokens.Add(new Token(c switch { '(' => Kind.LParen, ')' => Kind.RParen, '[' => Kind.LBracket, _ => Kind.RBracket }, c.ToString()));
                i++;
            }
            else if (c == '"')
            {
                // JSON string (RFC 7159 escapes).
                var sb = new StringBuilder();
                i++;
                while (true)
                {
                    if (i >= s.Length)
                    {
                        throw ScimException.InvalidFilter("Unterminated string.");
                    }

                    if (s[i] == '\\')
                    {
                        if (i + 1 >= s.Length)
                        {
                            throw ScimException.InvalidFilter("Bad escape.");
                        }

                        var e = s[i + 1];
                        if (e == 'u' && i + 5 < s.Length && int.TryParse(s.AsSpan(i + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code))
                        {
                            sb.Append((char)code);
                            i += 6;
                            continue;
                        }

                        sb.Append(e switch
                        {
                            '"' => '"', '\\' => '\\', '/' => '/', 'b' => '\b', 'f' => '\f', 'n' => '\n', 'r' => '\r', 't' => '\t',
                            _ => throw ScimException.InvalidFilter("Bad escape."),
                        });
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
                while (i < s.Length && !char.IsWhiteSpace(s[i]) && s[i] is not ('(' or ')' or '[' or ']' or '"'))
                {
                    i++;
                }

                tokens.Add(new Token(Kind.Word, s[start..i]));
            }

            if (tokens.Count > MaxTerms * 6)
            {
                throw ScimException.InvalidFilter("Too many terms.");
            }
        }

        return tokens;
    }

    private sealed class Parser(List<Token> tokens, IReadOnlyDictionary<string, ScimComparison> attributes, ParameterExpression p)
    {
        private int _pos;
        private int _terms;

        public bool AtEnd => _pos >= tokens.Count;

        public Expression ParseOr(int depth, string? prefix)
        {
            var left = ParseAnd(depth, prefix);
            while (IsWord("or"))
            {
                _pos++;
                left = Expression.OrElse(left, ParseAnd(depth, prefix));
            }

            return left;
        }

        private Expression ParseAnd(int depth, string? prefix)
        {
            var left = ParseUnary(depth, prefix);
            while (IsWord("and"))
            {
                _pos++;
                left = Expression.AndAlso(left, ParseUnary(depth, prefix));
            }

            return left;
        }

        private Expression ParseUnary(int depth, string? prefix)
        {
            if (depth > MaxDepth)
            {
                throw ScimException.InvalidFilter("Too deeply nested.");
            }

            if (IsWord("not"))
            {
                _pos++;
                if (Peek()?.Kind != Kind.LParen)
                {
                    throw ScimException.InvalidFilter("'not' must be followed by '('.");
                }

                return Expression.Not(ParseUnary(depth + 1, prefix));
            }

            if (Peek()?.Kind == Kind.LParen)
            {
                _pos++;
                var inner = ParseOr(depth + 1, prefix);
                Expect(Kind.RParen);
                return inner;
            }

            return ParseAttribute(depth, prefix);
        }

        private Expression ParseAttribute(int depth, string? prefix)
        {
            if (++_terms > MaxTerms)
            {
                throw ScimException.InvalidFilter("Too many terms.");
            }

            var path = NormalizePath(Next(Kind.Word).Text);
            if (prefix is not null)
            {
                path = prefix + "." + path;
            }

            if (Peek()?.Kind == Kind.LBracket)
            {
                if (prefix is not null)
                {
                    throw ScimException.InvalidFilter("Value paths cannot nest.");
                }

                _pos++;
                var inner = ParseOr(depth + 1, path);
                Expect(Kind.RBracket);
                return inner;
            }

            if (!attributes.TryGetValue(path, out var compare))
            {
                throw ScimException.InvalidFilter($"Attribute '{path}' cannot be filtered on.");
            }

            var op = Next(Kind.Word).Text.ToLowerInvariant();
            if (op == "pr")
            {
                return compare(p, "pr", null);
            }

            if (op is not ("eq" or "ne" or "co" or "sw" or "ew" or "gt" or "ge" or "lt" or "le"))
            {
                throw ScimException.InvalidFilter($"Unknown operator '{op}'.");
            }

            var t = Peek() ?? throw ScimException.InvalidFilter("A value is expected.");
            _pos++;
            string? value = t.Kind switch
            {
                Kind.String => t.Text,
                Kind.Word when t.Text is "null" => null,
                Kind.Word when t.Text is "true" or "false" || double.TryParse(t.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out _) => t.Text,
                _ => throw ScimException.InvalidFilter($"'{t.Text}' is not a value."),
            };
            return compare(p, op, value);
        }

        private bool IsWord(string w) => Peek() is { Kind: Kind.Word } t && string.Equals(t.Text, w, StringComparison.OrdinalIgnoreCase);

        private Token? Peek() => _pos < tokens.Count ? tokens[_pos] : null;

        private Token Next(Kind kind)
        {
            var t = Peek();
            if (t is null || t.Value.Kind != kind)
            {
                throw ScimException.InvalidFilter("Unexpected end or token.");
            }

            _pos++;
            return t.Value;
        }

        private void Expect(Kind kind) => Next(kind);
    }
}

/// <summary>Building blocks for <see cref="ScimComparison"/>s over entity members.</summary>
public static class ScimCompare
{
    private static readonly System.Reflection.MethodInfo ToLower = typeof(string).GetMethod(nameof(string.ToLower), Type.EmptyTypes)!;
    private static readonly System.Reflection.MethodInfo StartsWith = typeof(string).GetMethod(nameof(string.StartsWith), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo EndsWith = typeof(string).GetMethod(nameof(string.EndsWith), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo Contains = typeof(string).GetMethod(nameof(string.Contains), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo CompareMethod = typeof(string).GetMethod(nameof(string.Compare), [typeof(string), typeof(string)])!;

    /// <summary>A string member; caseExact as in the schema (RFC 7643 2.2), e.g. externalId and id are exact.</summary>
    public static ScimComparison Text<T>(Expression<Func<T, string?>> member, bool caseExact = false) => (p, op, value) =>
    {
        var body = Bind(member, p);
        if (op == "pr")
        {
            return Expression.AndAlso(Expression.NotEqual(body, Expression.Constant(null, typeof(string))),
                Expression.NotEqual(body, Expression.Constant("")));
        }

        if (value is null)
        {
            return op switch
            {
                "eq" => Expression.Equal(body, Expression.Constant(null, typeof(string))),
                "ne" => Expression.NotEqual(body, Expression.Constant(null, typeof(string))),
                _ => throw ScimException.InvalidFilter("null only with eq / ne."),
            };
        }

        var left = caseExact ? body : Expression.Call(body, ToLower);
        var right = Expression.Constant(caseExact ? value : value.ToLowerInvariant());
        Expression test = op switch
        {
            "eq" => Expression.Equal(left, right),
            "ne" => Expression.NotEqual(left, right),
            "co" => Expression.Call(left, Contains, right),
            "sw" => Expression.Call(left, StartsWith, right),
            "ew" => Expression.Call(left, EndsWith, right),
            "gt" => Expression.GreaterThan(Expression.Call(CompareMethod, left, right), Expression.Constant(0)),
            "ge" => Expression.GreaterThanOrEqual(Expression.Call(CompareMethod, left, right), Expression.Constant(0)),
            "lt" => Expression.LessThan(Expression.Call(CompareMethod, left, right), Expression.Constant(0)),
            "le" => Expression.LessThanOrEqual(Expression.Call(CompareMethod, left, right), Expression.Constant(0)),
            _ => throw ScimException.InvalidFilter("Operator not allowed."),
        };
        return op == "ne"
            ? Expression.OrElse(Expression.Equal(body, Expression.Constant(null, typeof(string))), test)
            : Expression.AndAlso(Expression.NotEqual(body, Expression.Constant(null, typeof(string))), test);
    };

    /// <summary>A Guid member compared with a SCIM id; an id that is not a Guid matches nothing.</summary>
    public static ScimComparison Id<T>(Expression<Func<T, Guid>> member) => (p, op, value) =>
    {
        var body = Bind(member, p);
        if (op == "pr")
        {
            return Expression.Constant(true);
        }

        if (op is not ("eq" or "ne"))
        {
            throw ScimException.InvalidFilter("Only eq / ne / pr for ids.");
        }

        var eq = Guid.TryParse(value, out var g) ? (Expression)Expression.Equal(body, Expression.Constant(g)) : Expression.Constant(false);
        return op == "eq" ? eq : Expression.Not(eq);
    };

    public static ScimComparison Flag<T>(Expression<Func<T, bool>> member) => (p, op, value) =>
    {
        var body = Bind(member, p);
        if (op == "pr")
        {
            return Expression.Constant(true);
        }

        if (op is not ("eq" or "ne") || !bool.TryParse(value, out var b))
        {
            throw ScimException.InvalidFilter("Booleans compare with eq / ne and true / false.");
        }

        var eq = Expression.Equal(body, Expression.Constant(b));
        return op == "eq" ? eq : Expression.Not(eq);
    };

    public static ScimComparison Date<T>(Expression<Func<T, DateTimeOffset>> member) => (p, op, value) =>
    {
        var body = Bind(member, p);
        if (op == "pr")
        {
            return Expression.Constant(true);
        }

        if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d))
        {
            throw ScimException.InvalidFilter($"'{value}' is not a date.");
        }

        var c = Expression.Constant(d.ToUniversalTime());
        return op switch
        {
            "eq" => Expression.Equal(body, c),
            "ne" => Expression.NotEqual(body, c),
            "gt" => Expression.GreaterThan(body, c),
            "ge" => Expression.GreaterThanOrEqual(body, c),
            "lt" => Expression.LessThan(body, c),
            "le" => Expression.LessThanOrEqual(body, c),
            _ => throw ScimException.InvalidFilter("Operator not allowed for dates."),
        };
    };

    /// <summary>An attribute with one fixed value in BlueID (e.g. emails.type is always "work").</summary>
    public static ScimComparison Constant(string fixedValue) => (_, op, value) => op switch
    {
        "pr" => Expression.Constant(true),
        "eq" => Expression.Constant(string.Equals(value, fixedValue, StringComparison.OrdinalIgnoreCase)),
        "ne" => Expression.Constant(!string.Equals(value, fixedValue, StringComparison.OrdinalIgnoreCase)),
        _ => throw ScimException.InvalidFilter("Only eq / ne / pr for this attribute."),
    };

    /// <summary>Anything else (e.g. group membership): the builder gets the operator and value and returns a predicate.</summary>
    public static ScimComparison Custom<T>(Func<string, string?, Expression<Func<T, bool>>> build) => (p, op, value) => Bind(build(op, value), p);

    private static Expression Bind(LambdaExpression member, ParameterExpression p) => new Replace(member.Parameters[0], p).Visit(member.Body)!;

    private sealed class Replace(ParameterExpression from, ParameterExpression to) : ExpressionVisitor
    {
        protected override Expression VisitParameter(ParameterExpression node) => node == from ? to : base.VisitParameter(node);
    }
}
