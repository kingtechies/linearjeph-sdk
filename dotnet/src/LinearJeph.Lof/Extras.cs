using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace LinearJeph.Lof;

/// <summary>Refuses non-integer JSON numbers in money fields (keys ending _kobo, or named amount/balance/fee).</summary>
public static class MoneyGuard
{
    private static bool IsMoneyKey(string k) =>
        k.EndsWith("_kobo", StringComparison.Ordinal) || k is "amount" or "balance" or "fee" or "total";

    /// <summary>Throws <see cref="ArgumentException"/> when a money field holds a fraction or exponent.</summary>
    public static void AssertNoFloatMoney(JsonNode? node, string path = "$")
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var kv in o)
                {
                    if (IsMoneyKey(kv.Key) && kv.Value is JsonValue v && IsFloat(v))
                        throw new ArgumentException($"{path}.{kv.Key}: money must be integer kobo, never a float or decimal");
                    AssertNoFloatMoney(kv.Value, path + "." + kv.Key);
                }
                break;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++) AssertNoFloatMoney(a[i], $"{path}[{i}]");
                break;
        }
    }

    private static bool IsFloat(JsonValue v)
    {
        if (v.TryGetValue<double>(out _) && !(v.TryGetValue<long>(out _))) return true;
        if (v.TryGetValue<decimal>(out _) && !(v.TryGetValue<long>(out _))) return true;
        if (v.TryGetValue<JsonElement>(out var je) && je.ValueKind == JsonValueKind.Number) return !je.TryGetInt64(out _);
        return false;
    }
}

/// <summary>System.Text.Json converter for kobo fields: reads only integer JSON numbers and writes integers.</summary>
public sealed class KoboJsonConverter : JsonConverter<long>
{
    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.Number) throw new JsonException("kobo must be an integer JSON number");
        if (!reader.TryGetInt64(out var v)) throw new JsonException("kobo must be an integer (no fraction or exponent)");
        return v;
    }

    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options) => writer.WriteNumberValue(value);
}

/// <summary>
/// Reflection audit for money stored as float, double or decimal. Use it in a unit test over your entity assembly:
/// money is integer kobo (long). A property is flagged when its type is float/double/decimal and its name looks monetary.
/// </summary>
public static class MoneyAudit
{
    private static readonly Regex MoneyName = new(@"(amount|balance|price|fee|total|kobo|naira|charge|cost|wallet|fund)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public sealed record Finding(string Type, string Member, string ClrType);

    public static IReadOnlyList<Finding> FindFloatMoney(Assembly asm)
    {
        var res = new List<Finding>();
        foreach (var t in asm.GetTypes())
        {
            if (!t.IsClass && !t.IsValueType) continue;
            foreach (var p in t.GetProperties(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.DeclaredOnly))
            {
                var pt = Nullable.GetUnderlyingType(p.PropertyType) ?? p.PropertyType;
                if ((pt == typeof(double) || pt == typeof(float) || pt == typeof(decimal)) && MoneyName.IsMatch(p.Name))
                    res.Add(new Finding(t.FullName ?? t.Name, p.Name, pt.Name));
            }
        }
        return res;
    }
}

/// <summary>Scrubs PII and secrets from text before it reaches logs. Idempotent.</summary>
public static class PiiRedactor
{
    private static readonly (Regex Re, string Repl)[] Rules =
    {
        (new Regex(@"\bljk_[A-Za-z0-9_\-]{8,}", RegexOptions.CultureInvariant), "ljk_[redacted]"),
        (new Regex(@"\bwhsec_[A-Za-z0-9_\-]{8,}", RegexOptions.CultureInvariant), "whsec_[redacted]"),
        (new Regex(@"\blofbk_[A-Za-z0-9_\-]{20,}", RegexOptions.CultureInvariant), "lofbk_[redacted]"),
        (new Regex(@"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*", RegexOptions.CultureInvariant), "[jwt-redacted]"),
        (new Regex(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", RegexOptions.CultureInvariant), "[email-redacted]"),
        (new Regex(@"(?<![\d])(?:\+?234|0)[789]\d{9}(?![\d])", RegexOptions.CultureInvariant), "[phone-redacted]"),
        (new Regex(@"(?<!\d)\d{13,19}(?!\d)", RegexOptions.CultureInvariant), "[card-redacted]"),
        (new Regex(@"(?<!\d)\d{11}(?!\d)", RegexOptions.CultureInvariant), "[id-redacted]"),
        (new Regex(@"(?<!\d)\d{10}(?!\d)", RegexOptions.CultureInvariant), "[acct-redacted]"),
    };

    public static string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var s = text;
        foreach (var (re, repl) in Rules) s = re.Replace(s, repl);
        return s;
    }
}
