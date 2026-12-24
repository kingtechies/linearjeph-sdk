using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace LinearJeph.Prophecy;

/// <summary>A term used in a result and what it means.</summary>
public sealed record OracleWord(string Term = "", string Meaning = "");

/// <summary>A result in everyday words. Trust says how far to rely on it.</summary>
public sealed record OraclePlain(string What = "", string Means = "", string Next = "", string Trust = "", OracleWord[]? Words = null);

/// <summary>What every oracle tool returns. Unknown fields are ignored here and kept in <see cref="Raw"/>.</summary>
public sealed record OracleResult
{
    public string Tool { get; init; } = "";
    public string Title { get; init; } = "";
    /// <summary>evidence, framework or tradition.</summary>
    public string Basis { get; init; } = "";
    public string Note { get; init; } = "";
    public string Version { get; init; } = "";
    /// <summary>Null when the server sends none.</summary>
    public OraclePlain? Plain { get; init; }
    public string Summary { get; init; } = "";
    public JsonArray? Sections { get; init; }
    public JsonArray? Actions { get; init; }
    public JsonArray? Sources { get; init; }
    public string Confidence { get; init; } = "";
    public JsonArray? Limits { get; init; }
    public JsonObject? Data { get; init; }
    /// <summary>The whole answer, including fields added after this release.</summary>
    [JsonIgnore] public JsonObject Raw { get; init; } = new();
}
