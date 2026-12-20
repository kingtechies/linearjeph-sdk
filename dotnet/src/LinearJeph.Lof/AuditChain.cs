using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace LinearJeph.Lof;

/// <summary>Tamper-evident audit chain (CONTRACT-v2 section D). Local verification of events returned by the API.</summary>
public static class AuditChain
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    /// <summary>hash = hex(SHA256(prevHash + "\n" + canonical_json({seq, at, actor, action, target, data}))).</summary>
    public static string ComputeHash(string prevHash, long seq, string at, string actor, string action, string target, JsonNode? data)
    {
        var body = new JsonObject
        {
            ["seq"] = seq,
            ["at"] = at,
            ["actor"] = actor,
            ["action"] = action,
            ["target"] = target,
            ["data"] = data?.DeepClone() ?? new JsonObject(),
        };
        var bytes = Encoding.UTF8.GetBytes(prevHash + "\n" + CanonicalJson.Serialize(body));
        return Enc.Hex(SHA256.HashData(bytes));
    }

    public sealed record VerifyResult(bool Ok, long? FirstBadSeq, string? HeadHash, long? HeadSeq);

    /// <summary>
    /// Recomputes the chain over events (objects with seq, at, actor, action, target, data, hash, prev_hash).
    /// A partial export may start at any seq: its first prev_hash is trusted as the anchor unless seq is 1,
    /// where it must be the genesis value. Pass <paramref name="anchorPrevHash"/> to pin a known anchor.
    /// </summary>
    public static VerifyResult VerifyChain(IEnumerable<JsonNode> events, string? anchorPrevHash = null)
    {
        string? prev = anchorPrevHash;
        long? lastSeq = null;
        string? head = null;
        foreach (var e in events)
        {
            var seq = e["seq"]?.GetValue<long>() ?? -1;
            if (prev is null) prev = seq == 1 ? Genesis : e["prev_hash"]?.GetValue<string>() ?? "";
            if (lastSeq is not null && seq != lastSeq + 1) return new VerifyResult(false, seq, head, lastSeq);
            if (seq == 1 && prev != Genesis) return new VerifyResult(false, seq, head, lastSeq);
            var claimedPrev = e["prev_hash"]?.GetValue<string>();
            string expected;
            try
            {
                expected = ComputeHash(prev, seq, e["at"]?.GetValue<string>() ?? "", e["actor"]?.GetValue<string>() ?? "",
                    e["action"]?.GetValue<string>() ?? "", e["target"]?.GetValue<string>() ?? "", e["data"]);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException)
            {
                return new VerifyResult(false, seq, head, lastSeq);
            }
            var claimed = e["hash"]?.GetValue<string>();
            if (claimedPrev != prev || claimed != expected) return new VerifyResult(false, seq, head, lastSeq);
            prev = expected;
            head = expected;
            lastSeq = seq;
        }
        return new VerifyResult(true, null, head, lastSeq);
    }
}
