using System.Text.Json.Nodes;
using LinearJeph.Lof;
using LinearJeph.Prophecy;
using Xunit;

namespace LinearJeph.Lof.Tests;

public class ProphecyTests
{
    private const string Key = "ljp_sk_" + "secret";
    private static ProphecyClient Make(FakeServer s) =>
        new(Key, s.Url) { MaxRetries = 2, Sleeper = (_, _) => Task.CompletedTask };

    [Fact] public async Task UnknownToolAndFieldsAndDates()
    {
        using var s = new FakeServer { Handler = (_, _) => (200, "{\"tool\":\"future.tool\",\"version\":\"1.9.0\",\"new_field\":{\"x\":1},\"plain\":{\"what\":\"W\",\"means\":\"M\",\"next\":\"N\",\"trust\":\"T\",\"later\":1,\"words\":[{\"term\":\"a\",\"meaning\":\"b\",\"later\":2}]},\"sections\":[{\"kind\":\"new_kind\",\"later\":1}]}", null) };
        using var c = Make(s);
        var at = new DateTimeOffset(2027, 1, 31, 14, 30, 5, 123, TimeSpan.FromHours(1));
        var r = await c.OracleAsync("future.tool", new Dictionary<string, object> { ["at"] = new object[] { at }, ["on"] = new DateOnly(2027, 1, 31) }, save: true);
        Assert.Equal("T", r.Plain!.Trust);
        Assert.Equal("a", r.Plain.Words![0].Term);
        Assert.Equal("new_kind", r.Sections![0]!["kind"]!.GetValue<string>());
        Assert.True(r.Raw.ContainsKey("new_field"));
        var seen = s.Requests.Single();
        Assert.Equal("/api/v1/prophecy/sdk/oracle", seen.Path);
        Assert.Equal("Bearer " + Key, seen.Headers["Authorization"]);
        var want = JsonNode.Parse("{\"tool\":\"future.tool\",\"save\":true,\"input\":{\"at\":[\"2027-01-31T14:30:05+01:00\"],\"on\":\"2027-01-31\"}}");
        Assert.True(JsonNode.DeepEquals(want, JsonNode.Parse(seen.Body)), seen.Body);
    }

    [Fact] public async Task QuantumPhysicsAndTopic()
    {
        using var s = new FakeServer { Handler = (_, _) => (200, "{\"summary\":\"s\"}", null) };
        using var c = Make(s);
        await c.OracleAsync(ToolKeys.QuantumSimilarDays);
        await c.OracleAsync(ToolKeys.PhysicsFlow);
        await c.AskTopicAsync("runway");
        Assert.Equal("quantum.similar_days", JsonNode.Parse(s.Requests[0].Body)!["tool"]!.GetValue<string>());
        Assert.Equal("physics.flow", JsonNode.Parse(s.Requests[1].Body)!["tool"]!.GetValue<string>());
        Assert.Equal("{\"topic\":\"runway\"}", JsonNode.Parse(s.Requests[2].Body)!["input"]!.ToJsonString());
    }

    [Fact] public async Task AskReportRefreshLiveTools()
    {
        using var s = new FakeServer { Handler = (_, _) => (200, "{\"summary\":\"s\"}", null) };
        using var c = Make(s);
        Assert.Null((await c.AskAsync("Should I raise my price?")).Plain);
        await c.ReportAsync("revenue");
        await c.RefreshAsync();
        await c.LiveAsync();
        await c.OracleToolsAsync();
        Assert.Equal("start.ask", JsonNode.Parse(s.Requests[0].Body)!["tool"]!.GetValue<string>());
        Assert.Equal("Should I raise my price?", JsonNode.Parse(s.Requests[0].Body)!["input"]!["question"]!.GetValue<string>());
        Assert.Equal("?section=revenue", s.Requests[1].Query);
        Assert.Equal(("POST", "{}"), (s.Requests[2].Method, s.Requests[2].Body));
        Assert.Equal("/api/v1/prophecy/sdk/live", s.Requests[3].Path);
        Assert.Null(s.Requests[4].Headers["Authorization"]);
    }

    [Theory]
    [InlineData(400, 1)]
    [InlineData(402, 1)]
    [InlineData(429, 3)]
    public async Task Errors(int status, int calls)
    {
        using var s = new FakeServer { Handler = (_, _) => (status, "{\"error\":{\"code\":\"some_code\",\"message\":\"Question: is required.\"}}", null) };
        using var c = Make(s);
        var e = await Assert.ThrowsAsync<LofException>(() => c.AskAsync("private-words"));
        Assert.Equal((status, "some_code", "Question: is required."), (e.Status, e.Code, e.Message));
        Assert.Equal(calls, s.Requests.Count);
    }

    [Theory]
    [InlineData(400, "echo private-words")]
    [InlineData(200, "<html>private-words")]
    public async Task BadBodyNeverEchoesInput(int status, string body)
    {
        using var s = new FakeServer { Handler = (_, _) => (status, body, null) };
        using var c = Make(s);
        var e = await Assert.ThrowsAsync<LofException>(() => c.AskAsync("private-words"));
        Assert.DoesNotContain("private", e.Message);
    }

    [Fact] public async Task DecisionsIdempotencyAndTraditions()
    {
        var fail = 0;
        using var s = new FakeServer { Handler = (_, _) => (fail-- > 0 ? 503 : 200, "{\"decision\":{\"id\":7,\"new\":1}}", null) };
        using var c = Make(s);
        async Task<List<string?>> Once(Func<Task> call)
        {
            s.Requests.Clear();
            fail = 1;
            await call();
            return s.Requests.Select(r => r.Headers["Idempotency-Key"]).ToList();
        }
        var d = new Dictionary<string, object?> { ["review_on"] = new DateTimeOffset(2027, 1, 31, 23, 0, 0, TimeSpan.FromHours(1)) };
        var a = await Once(() => c.CreateDecisionAsync(d));
        Assert.Equal("{\"review_on\":\"2027-01-31\"}", s.Requests[0].Body);
        var b = await Once(() => c.CreateDecisionAsync(d));
        Assert.Equal((2, a[0]), (a.Count, a[1]));
        Assert.NotEqual(a[0], b[0]);
        var saved = await Once(() => c.OracleAsync("x.y", save: true));
        Assert.NotNull(saved[0]);
        Assert.Equal(saved[0], saved[1]);
        Assert.Equal(new[] { "mine-1", "mine-1" }, await Once(() => c.CreateDecisionAsync(d, "mine-1")));
        Assert.Equal(new[] { "mine-2", "mine-2" }, await Once(() => c.OracleAsync("x.y", save: true, idempotencyKey: "mine-2")));
        Assert.All(await Once(() => c.OracleAsync("x.y", idempotencyKey: "mine-3")), Assert.Null);
        await Once(() => c.AskAsync("q", new[] { "tarot" }));
        Assert.Equal("tarot", JsonNode.Parse(s.Requests[0].Body)!["input"]!["traditions"]![0]!.GetValue<string>());
        await Once(() => c.DecisionsAsync("due"));
        Assert.Equal(("/api/v1/prophecy/sdk/decisions", "?status=due"), (s.Requests[0].Path, s.Requests[0].Query));
        await Once(() => c.UpdateDecisionAsync(7, new Dictionary<string, object?> { ["actual"] = 3 }));
        Assert.Equal(("PATCH", "/api/v1/prophecy/sdk/decisions/7", "{\"actual\":3}"), (s.Requests[0].Method, s.Requests[0].Path, s.Requests[0].Body));
        await Assert.ThrowsAsync<ArgumentException>(() => c.CreateDecisionAsync(d, "a b"));
        await Assert.ThrowsAsync<ArgumentException>(() => c.CreateDecisionAsync(d, new string('a', 201)));
        await Assert.ThrowsAsync<ArgumentException>(async () => await c.UpdateDecisionAsync(0, d));
    }

    [Fact] public void Guards()
    {
        Assert.Throws<ArgumentException>(() => new ProphecyClient(" "));
        Assert.Throws<ArgumentException>(() => new ProphecyClient(Key, "http://example.com"));
    }
}
