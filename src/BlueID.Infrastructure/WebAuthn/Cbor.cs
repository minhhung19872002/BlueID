using System.Text;

namespace BlueID.Infrastructure.WebAuthn;

public sealed class CborException(string message) : FormatException(message);

/// <summary>A decoded CBOR map; keys are <see cref="long"/> or <see cref="string"/>, never duplicated.</summary>
public sealed class CborMap
{
    private readonly Dictionary<object, object?> _items = [];

    public IReadOnlyCollection<object> Keys => _items.Keys;

    public int Count => _items.Count;

    internal void Add(object key, object? value)
    {
        if (!_items.TryAdd(key, value))
        {
            throw new CborException("Duplicate map key.");
        }
    }

    public bool TryGet(object key, out object? value) => _items.TryGetValue(key, out value);

    public T Get<T>(object key) => _items.TryGetValue(key, out var v) && v is T t ? t : throw new CborException($"Missing or mistyped key {key}.");

    public T? Optional<T>(object key) where T : class => _items.TryGetValue(key, out var v) ? v as T ?? throw new CborException($"Mistyped key {key}.") : null;
}

/// <summary>
/// Strict CBOR (RFC 8949) reader for WebAuthn: attestation objects, COSE keys, extension outputs. Only what CTAP2
/// canonical CBOR uses — integers, byte and text strings, arrays, maps, false/true/null — with definite lengths. Tags,
/// floats, indefinite lengths, duplicate keys, bad UTF-8, nesting deeper than 16 and trailing bytes are refused: a
/// parser that "copes" with odd input is where signature bypasses start (lesson 7).
/// </summary>
public static class Cbor
{
    private const int MaxDepth = 16;
    private const int MaxItems = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Decodes exactly one item that fills the whole input.</summary>
    public static object? Decode(ReadOnlySpan<byte> data)
    {
        var pos = 0;
        var v = Read(data, ref pos, 0);
        return pos != data.Length ? throw new CborException("Trailing bytes after the CBOR item.") : v;
    }

    /// <summary>Decodes one item at the start of the input; returns it and how many bytes it used.</summary>
    public static (object? Value, int Length) DecodeFirst(ReadOnlySpan<byte> data)
    {
        var pos = 0;
        var v = Read(data, ref pos, 0);
        return (v, pos);
    }

    private static object? Read(ReadOnlySpan<byte> d, ref int pos, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new CborException("CBOR nesting is too deep.");
        }

        if (pos >= d.Length)
        {
            throw new CborException("Unexpected end of CBOR data.");
        }

        var initial = d[pos++];
        var major = initial >> 5;
        var info = initial & 0x1f;
        if (major == 7)
        {
            return info switch
            {
                20 => false,
                21 => true,
                22 => null,
                _ => throw new CborException("Unsupported CBOR simple value or float."),
            };
        }

        var arg = Argument(d, ref pos, info);
        switch (major)
        {
            case 0:
                return arg <= long.MaxValue ? (long)arg : throw new CborException("Integer out of range.");
            case 1:
                return arg <= long.MaxValue ? -1 - (long)arg : throw new CborException("Integer out of range.");
            case 2:
                return Take(d, ref pos, arg).ToArray();
            case 3:
                try
                {
                    return StrictUtf8.GetString(Take(d, ref pos, arg));
                }
                catch (DecoderFallbackException)
                {
                    throw new CborException("Text string is not valid UTF-8.");
                }

            case 4:
            {
                var count = Count(arg);
                var list = new List<object?>(count);
                for (var i = 0; i < count; i++)
                {
                    list.Add(Read(d, ref pos, depth + 1));
                }

                return list;
            }

            case 5:
            {
                var count = Count(arg);
                var map = new CborMap();
                for (var i = 0; i < count; i++)
                {
                    var key = Read(d, ref pos, depth + 1);
                    if (key is not (long or string))
                    {
                        throw new CborException("Map keys must be integers or text.");
                    }

                    map.Add(key, Read(d, ref pos, depth + 1));
                }

                return map;
            }

            default:
                throw new CborException("CBOR tags are not supported.");
        }
    }

    private static ulong Argument(ReadOnlySpan<byte> d, ref int pos, int info)
    {
        if (info < 24)
        {
            return (ulong)info;
        }

        var size = info switch
        {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => throw new CborException("Indefinite lengths and reserved values are not supported."),
        };
        var bytes = Take(d, ref pos, (ulong)size);
        ulong v = 0;
        foreach (var b in bytes)
        {
            v = (v << 8) | b;
        }

        return v;
    }

    private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> d, ref int pos, ulong length)
    {
        if (length > (ulong)(d.Length - pos))
        {
            throw new CborException("CBOR length runs past the end of the data.");
        }

        var s = d.Slice(pos, (int)length);
        pos += (int)length;
        return s;
    }

    private static int Count(ulong n) => n <= MaxItems ? (int)n : throw new CborException("Too many CBOR items.");
}

/// <summary>Minimal canonical CBOR writer (tests and the software authenticator of the WebAuthn tests).</summary>
public static class CborWriter
{
    public static byte[] Encode(object? value)
    {
        var ms = new MemoryStream();
        Write(ms, value);
        return ms.ToArray();
    }

    private static void Write(MemoryStream s, object? v)
    {
        switch (v)
        {
            case null: s.WriteByte(0xf6); break;
            case bool b: s.WriteByte(b ? (byte)0xf5 : (byte)0xf4); break;
            case int i: WriteInt(s, i); break;
            case long l: WriteInt(s, l); break;
            case byte[] bytes: Head(s, 2, (ulong)bytes.Length); s.Write(bytes); break;
            case string str:
                var u = Encoding.UTF8.GetBytes(str);
                Head(s, 3, (ulong)u.Length);
                s.Write(u);
                break;
            case IReadOnlyList<KeyValuePair<object, object?>> map:
                Head(s, 5, (ulong)map.Count);
                foreach (var (k, val) in map)
                {
                    Write(s, k);
                    Write(s, val);
                }

                break;
            case System.Collections.IEnumerable list:
                var items = list.Cast<object?>().ToList();
                Head(s, 4, (ulong)items.Count);
                foreach (var item in items)
                {
                    Write(s, item);
                }

                break;
            default: throw new ArgumentException($"Cannot encode {v.GetType().Name}.");
        }
    }

    private static void WriteInt(MemoryStream s, long v)
    {
        if (v >= 0)
        {
            Head(s, 0, (ulong)v);
        }
        else
        {
            Head(s, 1, (ulong)(-1 - v));
        }
    }

    private static void Head(MemoryStream s, int major, ulong arg)
    {
        var m = (byte)(major << 5);
        if (arg < 24)
        {
            s.WriteByte((byte)(m | (byte)arg));
        }
        else if (arg <= byte.MaxValue)
        {
            s.WriteByte((byte)(m | 24));
            s.WriteByte((byte)arg);
        }
        else if (arg <= ushort.MaxValue)
        {
            s.WriteByte((byte)(m | 25));
            s.WriteByte((byte)(arg >> 8));
            s.WriteByte((byte)arg);
        }
        else if (arg <= uint.MaxValue)
        {
            s.WriteByte((byte)(m | 26));
            for (var i = 3; i >= 0; i--)
            {
                s.WriteByte((byte)(arg >> (8 * i)));
            }
        }
        else
        {
            s.WriteByte((byte)(m | 27));
            for (var i = 7; i >= 0; i--)
            {
                s.WriteByte((byte)(arg >> (8 * i)));
            }
        }
    }
}
