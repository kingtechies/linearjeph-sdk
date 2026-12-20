using System.Text;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>
/// Canonical JSON used by the audit chain (docs CONTRACT-v2 section D) and the policy bundle signature (section R):
/// keys sorted recursively by Unicode code point, no spaces, UTF-8, non-ASCII not escaped, integers only.
/// </summary>
public static class CanonicalJson
{
    public static string Serialize(JsonNode? node)
    {
        var sb = new StringBuilder();
        Write(sb, node);
        return sb.ToString();
    }

    public static byte[] SerializeUtf8(JsonNode? node) => Encoding.UTF8.GetBytes(Serialize(node));

    private static void Write(StringBuilder sb, JsonNode? n)
    {
        switch (n)
        {
            case null: sb.Append("null"); break;
            case JsonObject o:
                sb.Append('{');
                var first = true;
                foreach (var kv in o.OrderBy(k => k.Key, CodePointComparer.Instance))
                {
                    if (!first) sb.Append(',');
                    first = false;
                    Str(sb, kv.Key);
                    sb.Append(':');
                    Write(sb, kv.Value);
                }
                sb.Append('}');
                break;
            case JsonArray a:
                sb.Append('[');
                for (var i = 0; i < a.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    Write(sb, a[i]);
                }
                sb.Append(']');
                break;
            case JsonValue v:
                if (v.TryGetValue<string>(out var s)) { Str(sb, s); break; }
                if (v.TryGetValue<bool>(out var b)) { sb.Append(b ? "true" : "false"); break; }
                if (v.TryGetValue<long>(out var l)) { sb.Append(l.ToString(System.Globalization.CultureInfo.InvariantCulture)); break; }
                if (v.TryGetValue<int>(out var i32)) { sb.Append(i32.ToString(System.Globalization.CultureInfo.InvariantCulture)); break; }
                if (v.TryGetValue<System.Text.Json.JsonElement>(out var je))
                {
                    switch (je.ValueKind)
                    {
                        case System.Text.Json.JsonValueKind.String: Str(sb, je.GetString()!); return;
                        case System.Text.Json.JsonValueKind.True: sb.Append("true"); return;
                        case System.Text.Json.JsonValueKind.False: sb.Append("false"); return;
                        case System.Text.Json.JsonValueKind.Null: sb.Append("null"); return;
                        case System.Text.Json.JsonValueKind.Number:
                            if (je.TryGetInt64(out var jl)) { sb.Append(jl.ToString(System.Globalization.CultureInfo.InvariantCulture)); return; }
                            break;
                    }
                }
                throw new ArgumentException("canonical JSON allows integers only (no floats)");
            default: throw new ArgumentException("unsupported JSON node");
        }
    }

    // Matches Python json.dumps(ensure_ascii=False): escape quote, backslash and C0 controls only.
    private static void Str(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }
}

/// <summary>Orders strings by Unicode code point (not UTF-16 unit), as the contract requires.</summary>
internal sealed class CodePointComparer : IComparer<string>
{
    public static readonly CodePointComparer Instance = new();

    private static int Key(char c) => c >= 0xE000 ? c - 0x800 : c >= 0xD800 ? c + 0x2000 : c;

    public int Compare(string? x, string? y)
    {
        x ??= ""; y ??= "";
        var n = Math.Min(x.Length, y.Length);
        for (var i = 0; i < n; i++)
        {
            if (x[i] == y[i]) continue;
            return Key(x[i]).CompareTo(Key(y[i]));
        }
        return x.Length.CompareTo(y.Length);
    }
}
