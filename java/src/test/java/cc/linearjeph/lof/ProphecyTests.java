package cc.linearjeph.lof;

import static cc.linearjeph.lof.TestRunner.check;
import static cc.linearjeph.lof.TestRunner.eq;

import cc.linearjeph.prophecy.OracleResult;
import cc.linearjeph.prophecy.ProphecyClient;
import cc.linearjeph.prophecy.ToolKeys;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

final class ProphecyTests {
    private record Seen(String method, String uri, String auth, String body, String key) {}

    static void run() throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        int[] status = {200};
        int[] fail = {0};
        String[] reply = {"{\"tool\":\"future.tool\",\"version\":\"1.9.0\",\"new_field\":{\"x\":1},\"plain\":{\"what\":\"W\",\"means\":\"M\","
                + "\"next\":\"N\",\"trust\":\"T\",\"later\":1,\"words\":[{\"term\":\"a\",\"meaning\":\"b\",\"later\":2}]},"
                + "\"sections\":[{\"kind\":\"new_kind\",\"later\":1}]}"};
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", x -> {
            seen.add(new Seen(x.getRequestMethod(), x.getRequestURI().toString(), x.getRequestHeaders().getFirst("Authorization"),
                    new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), x.getRequestHeaders().getFirst("Idempotency-Key")));
            byte[] out = reply[0].getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(fail[0]-- > 0 ? 503 : status[0], out.length);
            x.getResponseBody().write(out);
            x.close();
        });
        srv.start();
        try {
            ProphecyClient c = new ProphecyClient("ljp_sk_secret", "http://127.0.0.1:" + srv.getAddress().getPort())
                    .maxRetries(2).baseDelay(Duration.ofMillis(1));
            OracleResult r = c.oracle("future.tool", Map.of("at", List.of(OffsetDateTime.parse("2027-01-31T14:30:05.5+01:00"),
                    LocalDate.parse("2027-01-31"))), true);
            eq("prophecy plain trust", "T", r.plain().orElseThrow().trust());
            eq("prophecy words", "a", r.plain().orElseThrow().words().get(0).term());
            check("prophecy unknown field kept", r.raw().containsKey("new_field"));
            eq("prophecy path", "/api/v1/prophecy/sdk/oracle", seen.get(0).uri());
            eq("prophecy auth", "Bearer ljp_sk_secret", seen.get(0).auth());
            eq("prophecy body", Map.of("tool", "future.tool", "save", true, "input",
                    Map.of("at", List.of("2027-01-31T14:30:05+01:00", "2027-01-31"))), Json.readObject(seen.get(0).body()));

            reply[0] = "{\"summary\":\"s\"}";
            check("prophecy no plain", c.ask("Should I raise my price?").plain().isEmpty());
            eq("prophecy ask body", Map.of("tool", ToolKeys.START_ASK, "input", Map.of("question", "Should I raise my price?")),
                    Json.readObject(seen.get(1).body()));
            c.report("revenue");
            c.refresh();
            c.live();
            c.oracleTools();
            int before = seen.size();
            c.oracle(ToolKeys.QUANTUM_SIMILAR_DAYS, Map.of());
            c.oracle(ToolKeys.PHYSICS_FLOW, Map.of());
            c.askTopic("runway");
            eq("prophecy quantum key", "quantum.similar_days", Json.readObject(seen.get(before).body()).get("tool"));
            eq("prophecy physics key", "physics.flow", Json.readObject(seen.get(before + 1).body()).get("tool"));
            eq("prophecy topic body", Map.of("tool", ToolKeys.START_ASK, "input", Map.of("topic", "runway")),
                    Json.readObject(seen.get(before + 2).body()));
            eq("prophecy report uri", "/api/v1/prophecy/sdk/report?section=revenue", seen.get(2).uri());
            eq("prophecy refresh", "POST {}", seen.get(3).method() + " " + seen.get(3).body());
            eq("prophecy live", "/api/v1/prophecy/sdk/live", seen.get(4).uri());
            eq("prophecy tools sends no key", null, seen.get(5).auth());

            reply[0] = "{\"decision\":{\"id\":7,\"new\":1}}";
            java.util.function.Function<Runnable, List<String>> once = call -> {
                seen.clear();
                fail[0] = 1;
                call.run();
                return seen.stream().map(Seen::key).toList();
            };
            Map<String, Object> d = Map.of("review_on", OffsetDateTime.parse("2027-01-31T23:00:00+01:00"));
            List<String> a = once.apply(() -> c.createDecision(d));
            eq("prophecy decision day", "{\"review_on\":\"2027-01-31\"}", seen.get(0).body());
            List<String> b = once.apply(() -> c.createDecision(d));
            check("prophecy key reused", a.size() == 2 && a.get(0) != null && a.get(0).equals(a.get(1)) && !a.get(0).equals(b.get(0)));
            List<String> s = once.apply(() -> c.oracle("x.y", Map.of(), true));
            check("prophecy save key", s.get(0) != null && s.get(0).equals(s.get(1)));
            eq("prophecy own key", List.of("mine-1", "mine-1"), once.apply(() -> c.createDecision(d, "mine-1")));
            eq("prophecy own oracle key", List.of("mine-2", "mine-2"), once.apply(() -> c.oracle("x.y", Map.of(), true, "mine-2")));
            check("prophecy no key without save", once.apply(() -> c.oracle("x.y", Map.of(), false, "mine-3")).stream().allMatch(k -> k == null));
            once.apply(() -> c.ask("q", List.of("tarot")));
            eq("prophecy traditions", List.of("tarot"), TestRunner.map(Json.readObject(seen.get(0).body()).get("input")).get("traditions"));
            once.apply(() -> c.decisions("due"));
            eq("prophecy list", "/api/v1/prophecy/sdk/decisions?status=due", seen.get(0).uri());
            once.apply(() -> c.updateDecision(7, Map.of("actual", 3)));
            eq("prophecy update", "PATCH /api/v1/prophecy/sdk/decisions/7 {\"actual\":3}",
                    seen.get(0).method() + " " + seen.get(0).uri() + " " + seen.get(0).body());
            TestRunner.throwsOf("prophecy bad key", IllegalArgumentException.class, () -> c.createDecision(d, "a b"));
            TestRunner.throwsOf("prophecy long key", IllegalArgumentException.class, () -> c.createDecision(d, "a".repeat(201)));
            TestRunner.throwsOf("prophecy bad id", IllegalArgumentException.class, () -> c.updateDecision(0, Map.of()));

            for (int[] want : new int[][] {{400, 1}, {402, 1}, {429, 3}}) {
                seen.clear();
                status[0] = want[0];
                reply[0] = "{\"error\":{\"code\":\"some_code\",\"message\":\"Question: is required.\"}}";
                try {
                    c.ask("private-words");
                    check("prophecy " + want[0] + " throws", false);
                } catch (LofException e) {
                    eq("prophecy error " + want[0], want[0] + " some_code Question: is required.",
                            e.status() + " " + e.code() + " " + e.getMessage());
                }
                eq("prophecy attempts " + want[0], want[1], seen.size());
            }
            for (String[] bad : new String[][] {{"400", "echo private-words"}, {"200", "<html>private-words"}}) {
                status[0] = Integer.parseInt(bad[0]);
                reply[0] = bad[1];
                try {
                    c.ask("private-words");
                    check("prophecy bad body throws", false);
                } catch (LofException e) {
                    check("prophecy error hides input", !e.getMessage().contains("private"));
                }
            }
            TestRunner.throwsOf("prophecy needs key", IllegalArgumentException.class, () -> new ProphecyClient(" "));
            TestRunner.throwsOf("prophecy https only", IllegalArgumentException.class, () -> new ProphecyClient("k", "http://example.com"));
        } finally {
            srv.stop(0);
        }
    }
}
