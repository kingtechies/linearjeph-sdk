const test = require("node:test");
const assert = require("node:assert");
const lof = require("../lof.cjs");
const { Client, ROUTES } = require("../products.cjs");

const KEY = "ljk_" + "test1234_" + "x".repeat(32);
function mk(respond) {
  const calls = [];
  const fetch = async (url, init) => {
    const u = new URL(url); const call = { method: init.method, path: u.pathname.replace("/api/v1/", ""), query: Object.fromEntries(u.searchParams), body: init.body ? JSON.parse(init.body) : undefined, headers: init.headers };
    calls.push(call);
    const r = respond ? respond(call) : { ok: true };
    const isText = typeof r === "string";
    return { ok: true, status: 200, headers: new Map([["content-type", isText ? "text/plain" : "application/json"]]), text: async () => (isText ? r : JSON.stringify(r)), arrayBuffer: async () => Buffer.from(isText ? r : JSON.stringify(r)) };
  };
  const c = new Client({ apiKey: KEY, fetch, backoffMs: 1 });
  return { lof: c.lof, calls };
}
const rejects = (p, code) => assert.rejects(p, (e) => e.code === code);

test("v1 methods keep working and reports is both the v1 call and a namespace", async () => {
  const { lof: l, calls } = mk();
  await l.reports(); assert.equal(calls[0].path, "lof/consortium/reports");
  await l.reports.list(); assert.equal(calls[1].path, "lof/reports");
  assert.equal(typeof l.reports.str, "function"); assert.equal(typeof l.assess, "function");
});

test("cases: list, get, assign, note, resolve with validation", async () => {
  const { lof: l, calls } = mk();
  await l.cases.list({ status: "open", limit: 5 }); assert.deepEqual([calls[0].path, calls[0].query], ["lof/cases", { status: "open", limit: "5" }]);
  await l.cases.get("case_1"); assert.equal(calls[1].path, "lof/cases/case_1");
  await l.cases.assign("case_1", "a@example.ng"); assert.deepEqual(calls[2].body, { assignee_email: "a@example.ng" });
  await l.cases.note("case_1", "called customer"); assert.equal(calls[3].path, "lof/cases/case_1/notes");
  await l.cases.resolve("case_1", { resolution: "confirmed_fraud", note: "n", report_to_consortium: true, category: "mule" });
  assert.deepEqual(calls[4].body, { resolution: "confirmed_fraud", note: "n", report_to_consortium: true, category: "mule" });
  assert.ok(calls[4].headers["Idempotency-Key"], "writes carry an idempotency key");
  await rejects(l.cases.assign("c", "not-an-email"), "invalid");
  await rejects(l.cases.resolve("c", { resolution: "maybe" }), "invalid");
  await rejects(l.cases.get("../../etc"), "invalid");
  await rejects(l.cases.note("c", " "), "invalid");
});

test("reports: str, ctr, download text/xml and format check", async () => {
  const { lof: l, calls } = mk((c) => (c.path.endsWith("download") ? "<report/>" : { id: "r1" }));
  await l.reports.str({ case_ids: ["c1"], narrative: "n" }); assert.equal(calls[0].path, "lof/reports/str");
  await l.reports.ctr({ from: "2026-12-01", to: "2026-12-20" }); assert.equal(calls[1].path, "lof/reports/ctr");
  assert.equal(await l.reports.download("r1", "xml"), "<report/>"); assert.deepEqual(calls[2].query, { format: "xml" });
  await rejects(l.reports.download("r1", "pdf"), "invalid");
  await rejects(l.reports.str({ case_ids: [] }), "invalid");
});

test("webhooks: https only and no private hosts; secret verification alias", async () => {
  const { lof: l, calls } = mk();
  await l.webhooks.create({ url: "https://hooks.example.ng/in", events: ["case.opened"] }); assert.equal(calls[0].path, "lof/webhooks");
  for (const u of ["http://example.ng/x", "https://localhost/x", "https://127.0.0.1/x", "https://10.0.0.1/x", "https://[::1]/x", "https://svc.internal/x", "nope"]) await rejects(l.webhooks.create({ url: u, events: [] }), "invalid_url");
  await rejects(l.webhooks.create({ url: "https://example.ng/x", events: ["bogus"] }), "invalid");
  await l.webhooks.deliveries("w1"); await l.webhooks.test("w1"); await l.webhooks.delete("w1"); await l.webhooks.list();
  assert.deepEqual(calls.slice(1).map((c) => c.method + " " + c.path), ["GET lof/webhooks/w1/deliveries", "POST lof/webhooks/w1/test", "DELETE lof/webhooks/w1", "GET lof/webhooks"]);
  const secret = "whsec_" + "a".repeat(30), body = '{"id":"e1"}', now = 1_800_000_000;
  const header = lof.extras.signWebhook(secret, body, now);
  assert.equal(l.webhooks.verify(secret, body, header, now + 5), true);
  assert.equal(l.webhooks.verify(secret, body + " ", header, now + 5), false);
  assert.equal(l.webhooks.verify(secret, body, header, now + 1000), false);
});

test("screen and screenLists", async () => {
  const { lof: l, calls } = mk();
  await l.screen("Alhaji Musa Bello", "person", "1970-01-01", "NG", 90);
  assert.deepEqual(calls[0].body, { name: "Alhaji Musa Bello", kind: "person", dob: "1970-01-01", country: "NG", threshold: 90 });
  await l.screen({ name: "Acme Ltd", kind: "entity" }); assert.equal(calls[1].body.kind, "entity");
  await rejects(l.screen("x", "alien"), "invalid"); await rejects(l.screen("", "person"), "invalid"); await rejects(l.screen("x", "person", null, null, 101), "invalid");
  await l.screenLists.create({ name: "internal", entries: [{ name: "A B" }] }); await l.screenLists.list(); await l.screenLists.delete("7"); await l.screen.status();
  assert.deepEqual(calls.slice(2).map((c) => c.method + " " + c.path), ["POST lof/screen/lists", "GET lof/screen/lists", "DELETE lof/screen/lists/7", "GET lof/screen/status"]);
});

test("vault: PAN refusal, token shape, detokenize needs a reason", async () => {
  const { lof: l, calls } = mk();
  await l.vault.tokenize("bvn", "22212345678"); assert.deepEqual(calls[0].body, { kind: "bvn", value: "22212345678" });
  await rejects(l.vault.tokenize("free_text", "4111 1111 1111 1111"), "pan_refused");
  await rejects(l.vault.tokenize("free_text", "4111-1111-1111-1111"), "pan_refused");
  await l.vault.tokenize("account", "4111111111111112"); // fails Luhn, so not a PAN
  await rejects(l.vault.tokenize("passport", "x"), "invalid_kind");
  await rejects(l.vault.detokenize("lofv_ABCDEFGHIJKLMNOP", ""), "invalid");
  await rejects(l.vault.detokenize("bad", "support case 1"), "invalid_token");
  await l.vault.detokenize("lofv_ABCDEFGHIJKLMNOP", "support case 1234"); assert.equal(calls.at(-1).path, "lof/vault/detokenize");
  await l.vault.delete("lofv_ABCDEFGHIJKLMNOP"); assert.equal(calls.at(-1).method, "DELETE");
  await l.vault.stats(); assert.equal(calls.at(-1).path, "lof/vault/stats");
});

test("audit: append rejects floats, export parses JSON lines, verifyChain is local and synchronous", async () => {
  const { lof: l, calls } = mk((c) => (c.path.endsWith("export") ? '{"seq":1}\n{"seq":2}\n' : { seq: 1 }));
  await l.audit.append({ actor: "a", action: "x", target: "t", data: { n: 1 } }); assert.equal(calls[0].path, "lof/audit/events");
  await rejects(l.audit.append({ actor: "a", action: "x", data: { amount: 1.5 } }), "invalid");
  await rejects(l.audit.append({ actor: "a" }), "invalid");
  assert.deepEqual(await l.audit.export({ from_seq: 1 }), [{ seq: 1 }, { seq: 2 }]);
  const e1 = lof.auditChain.next(null, { at: "t1", actor: "a", action: "x", target: "t", data: {} });
  const e2 = lof.auditChain.next(e1, { at: "t2", actor: "b", action: "y", target: "t", data: { k: "ü" } });
  const before = calls.length;
  const r = l.audit.verifyChain([e1, e2]);          // not a promise
  assert.equal(r.ok, true); assert.equal(calls.length, before);
  assert.equal(l.audit.verifyChain([e1, { ...e2, data: { k: "u" } }]).first_bad_seq, 2);
});

test("rules, bot, net, ai and wall paths and validation", async () => {
  const { lof: l, calls } = mk();
  const seen = () => calls.at(-1).method + " " + calls.at(-1).path;
  await l.rules.list(); assert.equal(seen(), "GET lof/rules");
  await l.rules.create({ name: "r", when: {}, then: {} }); assert.equal(seen(), "POST lof/rules");
  await l.rules.update(3, { name: "r2" }); assert.equal(seen(), "PUT lof/rules/3");
  await l.rules.delete(3); assert.equal(seen(), "DELETE lof/rules/3");
  await l.rules.test({ when: {} }, { event: "login" }); assert.equal(seen(), "POST lof/rules/test");
  await l.bot.classify({ ip: "1.1.1.1", user_agent: "x", headers: {} }); assert.equal(seen(), "POST lof/bot/classify");
  await l.bot.verify("lofc_abc.def", { ip: "1.1.1.1" }); assert.equal(seen(), "POST lof/bot/verify");
  await rejects(l.bot.verify("abc"), "invalid_token");
  await l.bot.sitekeys.create({ name: "web", origins: ["https://a.example.ng"] }); assert.equal(seen(), "POST lof/bot/sitekeys");
  await l.bot.sitekeys.list(); await l.bot.sitekeys.delete(2); assert.equal(seen(), "DELETE lof/bot/sitekeys/2");
  await l.net.lookup(["1.1.1.1"]); assert.equal(seen(), "POST lof/net/lookup");
  await rejects(l.net.lookup([]), "invalid"); await rejects(l.net.lookup(Array(101).fill("1.1.1.1")), "invalid");
  await l.net.observe({ account_ref: "u1", ip: "1.1.1.1" }); assert.equal(seen(), "POST lof/net/observe");
  await rejects(l.net.observe({ ip: "1.1.1.1" }), "invalid");
  await l.net.graph({ account_ref: "u1", hours: 24 }); assert.deepEqual(calls.at(-1).query, { account_ref: "u1", hours: "24" });
  await l.net.indicators.list(); await l.net.indicators.create({ type: "ip", value: "1.1.1.1" }); assert.equal(seen(), "POST lof/net/indicators");
  await l.ai.inspect({ direction: "input", text: "hi" }); assert.equal(seen(), "POST lof/ai/inspect");
  await rejects(l.ai.inspect({ direction: "sideways", text: "x" }), "invalid");
  await l.ai.toolGuard({ tool: "transfer", args: { amount_kobo: 5 }, user_ref: "u1" }); assert.equal(seen(), "POST lof/ai/tool-guard");
  await rejects(l.ai.toolGuard({}), "invalid");
  await l.wall.routes.create({ pattern: "/api/*", methods: ["POST"], rules: {} }); assert.equal(seen(), "POST lof/net/routes");
  await rejects(l.wall.routes.create({}), "invalid");
  await l.wall.bans.create({ kind: "ip", value: "1.1.1.1", action: "block" }); assert.equal(seen(), "POST lof/net/bans");
  await rejects(l.wall.bans.create({ kind: "mood", value: "x" }), "invalid"); await rejects(l.wall.bans.create({ kind: "ip", value: "x", action: "nuke" }), "invalid");
  await l.wall.bans.delete(4); await l.wall.blocks.list(); await l.wall.blocks.lift(9); assert.equal(seen(), "DELETE lof/net/blocks/9");
  await l.wall.createBundleKey(); assert.equal(seen(), "POST lof/net/bundle-key");
  await l.wall.events([{ ip: "1.1.1.1", path: "/x", status: 404, ua: "u", at: "t" }]); assert.equal(seen(), "POST lof/net/events");
});

test("wall.bundle verifies the signature and refuses a forged bundle", async () => {
  const key = "lofbk_" + "Q".repeat(43), b = { version: 3, routes: [], bans: [] };
  const { lof: l } = mk(() => ({ ...b, signature: lof.bundle.sign(b, key) }));
  assert.equal((await l.wall.bundle(key)).version, 3);
  await rejects(l.wall.bundle("lofbk_" + "R".repeat(43)), "bundle_signature");
});

test("every v2 route is declared in ROUTES and v2 methods refuse browsers", async () => {
  for (const k of ["lof.cases.resolve", "lof.reports.str", "lof.vault.detokenize", "lof.audit.verify", "lof.wall.bundle", "lof.ai.toolGuard", "lof.net.graph", "lof.bot.classify"]) assert.ok(ROUTES[k], k);
  assert.ok(Object.keys(ROUTES).filter((k) => k.startsWith("lof.")).length >= 60);
  const { lof: l } = mk();
  global.window = {};
  try { await rejects(l.cases.list(), "browser"); await rejects(l.vault.stats(), "browser"); await rejects(l.wall.routes.list(), "browser"); } finally { delete global.window; }
});
