const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const net = require("node:net");
const lof = require("../lof.cjs");

const KEY = "lofbk_" + "K".repeat(43);
const NOW = 1_800_000_000;
const B = (over = {}) => ({ version: 1, issued_at: NOW, routes: [], bans: [], allow: [], intel: { tor_cidrs: [], datacenter_cidrs_compact: [], indicators: [] }, ...over });
const route = (id, pattern, rules, methods = []) => ({ id, pattern, methods, rules });
const ev = (bundle, ctx) => lof.bundle.evaluate(bundle, { method: "GET", path: "/", now: NOW, ...ctx });

// ---------------------------------------------------------------------------------------------- evaluator, section O order
test("evaluate: no bundle and no matching route allow", () => {
  assert.equal(lof.bundle.evaluate(null, { method: "GET", path: "/" }).action, "allow");
  assert.equal(ev(B({ routes: [route("r", "/api/*", {})] }), { path: "/other" }).reason, "no_route");
});

test("evaluate: first matching route in bundle order wins, methods filter", () => {
  const b = B({ routes: [route("a", "/api/transfers/*", { country_deny: ["KP"] }, ["POST"]), route("b", "/api/**", { country_deny: ["NG"] })] });
  assert.equal(ev(b, { method: "POST", path: "/api/transfers/1", country: "NG" }).action, "allow", "route a matched (NG not denied there)");
  assert.equal(ev(b, { method: "GET", path: "/api/transfers/1", country: "NG" }).reason, "country_deny", "GET skips a, falls to b");
  assert.equal(lof.bundle.matchRoute(b, "post", "/API/Transfers/1").id, "a");
});

test("evaluate: ip allow and deny lists with CIDRs, v4 and v6", () => {
  const b = B({ routes: [route("r", "/admin/**", { ip_allow: ["10.0.0.0/8", "2001:db8::/32"] }), route("s", "/pay/**", { ip_deny: ["203.0.113.0/24", "2001:db8:bad::/48"] })] });
  assert.equal(ev(b, { path: "/admin/x", ip: "10.1.2.3" }).action, "allow");
  assert.equal(ev(b, { path: "/admin/x", ip: "2001:db8::5" }).action, "allow");
  assert.equal(ev(b, { path: "/admin/x", ip: "8.8.8.8" }).reason, "ip_not_allowed");
  assert.equal(ev(b, { path: "/admin/x" }).reason, "ip_not_allowed", "unknown ip is not on the allow list");
  assert.equal(ev(b, { path: "/pay/x", ip: "203.0.113.77" }).reason, "ip_deny");
  assert.equal(ev(b, { path: "/pay/x", ip: "::ffff:203.0.113.77" }).reason, "ip_deny", "v4-mapped form cannot dodge a v4 CIDR");
  assert.equal(ev(b, { path: "/pay/x", ip: "2001:db8:bad::1" }).reason, "ip_deny");
  assert.equal(ev(b, { path: "/pay/x", ip: "8.8.8.8" }).action, "allow");
});

test("evaluate: geo, ASN, Tor and datacenter", () => {
  const b = B({ routes: [route("r", "/x", { country_allow: ["ng", "gh"], asn_deny: [666], block_tor: true, block_datacenter: true })], intel: { tor_cidrs: ["198.51.100.0/24"], datacenter_cidrs_compact: ["192.0.2.0/24"] } });
  assert.equal(ev(b, { path: "/x", country: "NG" }).action, "allow");
  assert.equal(ev(b, { path: "/x", country: "RU" }).reason, "country_not_allowed");
  assert.equal(ev(b, { path: "/x" }).reason, "country_not_allowed", "unknown country fails an allow list (server rule)");
  assert.equal(ev(b, { path: "/x", country: "NG", asn: 666 }).reason, "asn_deny");
  assert.equal(ev(b, { path: "/x", country: "NG", ip: "198.51.100.8" }).reason, "tor");
  assert.equal(ev(b, { path: "/x", country: "NG", ip: "192.0.2.8" }).reason, "datacenter");
});

test("evaluate: AI agent and bot policies need a classification first", () => {
  const b = B({ routes: [route("a", "/ai", { ai_agents: "block" }), route("c", "/ch", { ai_agents: "challenge" }), route("v", "/bots", { bots: "allow_verified" }), route("k", "/blk", { bots: "block" }), route("h", "/chal", { bots: "challenge" })] });
  assert.deepEqual([ev(b, { path: "/ai" }).action, ev(b, { path: "/ai" }).need], ["pending", "bot"]);
  assert.equal(ev(b, { path: "/ai", bot: { verdict: "ai_agent" } }).reason, "ai_agent_block");
  assert.equal(ev(b, { path: "/ai", bot: { verdict: "human" } }).action, "allow");
  assert.equal(ev(b, { path: "/ch", bot: { verdict: "ai_agent" } }).action, "challenge");
  assert.equal(ev(b, { path: "/ch", bot: { verdict: "ai_agent" }, challengePassed: true }).action, "challenge", "the server has no pass-through for ai_agents challenge");
  assert.equal(ev(b, { path: "/bots", bot: { verdict: "verified_bot" } }).action, "allow");
  assert.equal(ev(b, { path: "/bots", bot: { verdict: "bot" } }).action, "block");
  assert.equal(ev(b, { path: "/bots", bot: { verdict: "suspicious" } }).action, "challenge");
  assert.equal(ev(b, { path: "/blk", bot: { verdict: "verified_bot" } }).action, "block");
  assert.equal(ev(b, { path: "/blk", bot: { verdict: "likely_human" } }).action, "allow");
  assert.equal(ev(b, { path: "/chal", bot: { verdict: "bot" } }).action, "challenge");
});

test("evaluate: rate limit per ip and per account, hours, body size", () => {
  const limiter = new lof.bundle.RateLimiter();
  const b = B({ routes: [route("r", "/pay", { rate: { per_ip: 2, per_account: 3, window_s: 60 }, hours: { tz: "Africa/Lagos", allow: [["08:00", "20:00"]] }, max_body_kb: 4 })] });
  const noon = Date.UTC(2026, 11, 21, 11, 0) / 1000;              // 12:00 in Lagos (UTC+1)
  const night = Date.UTC(2026, 11, 21, 22, 30) / 1000;            // 23:30 in Lagos
  const c = { path: "/pay", ip: "1.2.3.4", account: "u1", now: noon, limiter };
  assert.equal(ev(b, c).action, "allow"); assert.equal(ev(b, c).action, "allow");
  const third = ev(b, c);
  assert.equal(third.action, "rate_limited"); assert.ok(third.retryAfter >= 1);
  assert.equal(ev(b, { ...c, ip: "5.6.7.8" }).action, "allow");
  assert.equal(ev(b, { ...c, ip: "5.6.7.9" }).reason, "rate_account", "account budget (3) exhausted across ips");
  assert.equal(ev(b, { path: "/pay", now: night, ip: "9.9.9.9", account: "u9", limiter }).reason, "outside_hours");
  const big = ev(b, { path: "/pay", now: noon, bodyKb: 5, ip: "9.9.9.8", account: "u8", limiter });
  assert.equal(big.reason, "body_too_large"); assert.equal(big.status, 413);
});

test("evaluate: overnight hour windows and unknown time zones", () => {
  const b = B({ routes: [route("r", "/x", { hours: { tz: "UTC", allow: [["22:00", "06:00"]] } }), route("z", "/z", { hours: { tz: "Not/AZone", allow: [["01:00", "02:00"]] } })] });
  const at = (h) => Date.UTC(2026, 11, 21, h, 0) / 1000;
  assert.equal(ev(b, { path: "/x", now: at(23) }).action, "allow");
  assert.equal(ev(b, { path: "/x", now: at(3) }).action, "allow");
  assert.equal(ev(b, { path: "/x", now: at(12) }).reason, "outside_hours");
  assert.equal(ev(b, { path: "/z", now: at(1.5) }).action, "allow", "a bad tz falls back to UTC");
  assert.equal(ev(b, { path: "/z", now: at(12) }).reason, "outside_hours");
});

test("evaluate: WAF, challenge and assess steps in order", () => {
  const b = B({ routes: [route("r", "/m", { waf: "block", require_challenge: true, assess_event: "transfer" })] });
  const p1 = ev(b, { path: "/m", challengePassed: true });
  assert.deepEqual([p1.action, p1.need], ["pending", "waf"]);
  assert.equal(ev(b, { path: "/m", waf: { score: 90 } }).reason, "waf_block");
  assert.equal(ev(b, { path: "/m", waf: { score: 0 }, challengePassed: false }).action, "challenge");
  const ok = ev(b, { path: "/m", waf: { score: 0 }, challengePassed: true });
  assert.equal(ok.action, "allow"); assert.equal(ok.assess_event, "transfer");
  const rep = ev(B({ routes: [route("r", "/m", { waf: "report" })] }), { path: "/m", waf: { score: 90 } });
  assert.equal(rep.action, "allow"); assert.equal(rep.reason, "report:waf");
});

test("evaluate: bans by every kind, scope, expiry, review, and the allow-list always wins", () => {
  const ban = (kind, value, extra = {}) => ({ id: kind + value, kind, value, scope: null, action: "block", expires_at: null, ...extra });
  const b = B({ routes: [route("r1", "/a", {}), route("r2", "/b", {})], bans: [ban("ip", "1.1.1.1"), ban("cidr", "2.2.0.0/16"), ban("country", "KP"), ban("asn", "AS64500"), ban("device", "dev1"), ban("account", "acc1"), ban("identifier", "lofh1_x"), ban("user_agent", "*sqlmap*"), ban("ja3", "abc"), ban("ip", "3.3.3.3", { scope: ["r2"] }), ban("ip", "4.4.4.4", { expires_at: NOW - 1 }), ban("ip", "5.5.5.5", { action: "review" }), ban("ip", "6.6.6.6", { action: "challenge" })], allow: [{ kind: "account", value: "staff1" }] });
  const hit = (c) => ev(b, { path: "/a", ...c });
  assert.equal(hit({ ip: "1.1.1.1" }).reason, "ban_block");
  assert.equal(hit({ ip: "2.2.9.9" }).reason, "ban_block");
  assert.equal(hit({ country: "kp" }).reason, "ban_block");
  assert.equal(hit({ asn: 64500 }).reason, "ban_block");
  assert.equal(hit({ device: "dev1" }).reason, "ban_block");
  assert.equal(hit({ account: "acc1" }).reason, "ban_block");
  assert.equal(hit({ identifiers: ["lofh1_x"] }).reason, "ban_block");
  assert.equal(hit({ ua: "Mozilla SQLMap/1.7" }).reason, "ban_block");
  assert.equal(hit({ ja: "abc" }).reason, "ban_block");
  assert.equal(hit({ ip: "3.3.3.3" }).action, "allow", "ban scoped to route r2 does not apply on r1");
  assert.equal(ev(b, { path: "/b", ip: "3.3.3.3" }).action, "block");
  assert.equal(hit({ ip: "4.4.4.4" }).action, "allow", "expired");
  assert.equal(hit({ ip: "5.5.5.5" }).review, true);
  assert.equal(hit({ ip: "6.6.6.6" }).action, "challenge");
  assert.equal(hit({ ip: "6.6.6.6", challengePassed: true }).action, "challenge", "a challenge ban is not lifted by challenge_passed");
  assert.equal(hit({ account: "staff1", ip: "1.1.1.1" }).action, "allow", "allow-list beats a ban");
  assert.equal(ev(B({ bans: [ban("ip", "1.1.1.1")] }), { path: "/nowhere", ip: "1.1.1.1" }).action, "block", "bans apply even where no route matches");
});

test("evaluate: indicators in the bundle block IPs until they expire", () => {
  const b = B({ intel: { indicators: [{ type: "cidr", value: "9.9.0.0/16" }, { type: "ip", value: "7.7.7.7", expires_at: NOW - 5 }, { type: "domain", value: "x.example" }] } });
  assert.equal(ev(b, { ip: "9.9.1.1" }).reason, "indicator");
  assert.equal(ev(b, { ip: "7.7.7.7" }).action, "allow");
});

// ---------------------------------------------------------------------------------------------- bundle client
function bundleFetch(state) {
  return async (url, init) => {
    state.calls = (state.calls || 0) + 1;
    state.lastHeaders = init.headers;
    if (state.error) throw new Error("network down");
    if (state.status) return { ok: false, status: state.status, text: async () => "" };
    if (init.headers["If-None-Match"] && init.headers["If-None-Match"] === state.etag) return { ok: false, status: 304, headers: new Map(), text: async () => "" };
    const b = state.bundle;
    return { ok: true, status: 200, headers: new Map([["etag", state.etag]]), text: async () => JSON.stringify(b) };
  };
}
const signed = (b, k = KEY) => ({ ...b, signature: lof.bundle.sign(b, k) });

test("bundle client: verifies, caches for ttl, revalidates with ETag", async () => {
  let t = 0; const st = { bundle: signed(B({ version: 1 })), etag: '"v1"' };
  const warns = [];
  const c = lof.bundle.client({ baseUrl: "https://x.test", apiKey: "ljk_x", key: KEY, fetch: bundleFetch(st), now: () => t, onWarn: (m) => warns.push(m) });
  assert.equal((await c.get()).version, 1); assert.equal(st.calls, 1);
  t = 30000; await c.get(); assert.equal(st.calls, 1, "cached inside 60 s");
  t = 61000; assert.equal((await c.get()).version, 1); assert.equal(st.calls, 2);
  assert.equal(st.lastHeaders["If-None-Match"], '"v1"', "sends the ETag");
  st.bundle = signed(B({ version: 2 })); st.etag = '"v2"';
  t = 130000; assert.equal((await c.get()).version, 2);
  assert.deepEqual(warns, []);
});

test("bundle client: bad signature and version rollback are ignored, last good kept", async () => {
  let t = 0; const st = { bundle: signed(B({ version: 5 })), etag: '"a"' }; const warns = [];
  const c = lof.bundle.client({ baseUrl: "https://x.test", apiKey: "ljk_x", key: KEY, fetch: bundleFetch(st), now: () => t, onWarn: (m) => warns.push(m) });
  assert.equal((await c.get()).version, 5);
  st.etag = '"b"'; st.bundle = { ...signed(B({ version: 6 })), signature: "0".repeat(64) };
  t = 61000; assert.equal((await c.get()).version, 5);
  assert.ok(warns.some((m) => /signature/.test(m)));
  st.bundle = signed(B({ version: 4 })); st.etag = '"c"'; t = 200000;
  assert.equal((await c.get()).version, 5, "rollback refused");
  assert.ok(warns.some((m) => /backwards/.test(m)));
  const wrongKey = lof.bundle.client({ baseUrl: "https://x.test", apiKey: "ljk_x", key: "lofbk_" + "Z".repeat(43), fetch: bundleFetch({ bundle: signed(B()), etag: "e" }), onWarn() {} });
  assert.equal(await wrongKey.get(), null, "never use an unverified bundle");
  assert.throws(() => lof.bundle.client({ key: "nope" }), /bundle key/);
});

test("bundle client: fetch errors back off, serve stale up to staleMs, then null", async () => {
  let t = 0; const st = { bundle: signed(B({ version: 1 })), etag: '"a"' };
  const c = lof.bundle.client({ baseUrl: "https://x.test", apiKey: "ljk_x", key: KEY, fetch: bundleFetch(st), now: () => t, staleMs: 600000, onWarn() {} });
  await c.get(); st.error = true;
  t = 61000; assert.equal((await c.get()).version, 1, "stale copy"); const calls = st.calls;
  t = 62000; await c.get(); assert.equal(st.calls, calls, "backoff: no hammering");
  t = 700000; assert.equal(await c.get(), null, "too stale");
  const cold = lof.bundle.client({ baseUrl: "https://x.test", apiKey: "ljk_x", key: KEY, fetch: bundleFetch({ error: true }), onWarn() {} });
  assert.equal(await cold.get(), null);
});

// ---------------------------------------------------------------------------------------------- guard (express over a real server)
function backend(over = {}) {
  const st = { calls: [], classify: () => ({ verdict: "human", bot_score: 1 }), assess: () => ({ decision: "allow" }), verify: () => ({ valid: false }), bundle: signed(B()), events: [], ...over };
  st.fetch = async (url, init) => {
    const u = new URL(url), p = u.pathname.replace("/api/v1/lof/", "");
    st.calls.push(p);
    if (st.down) throw new Error("down");
    const ok = (v) => ({ ok: true, status: 200, headers: new Map(), text: async () => JSON.stringify(v) });
    if (p === "net/policy-bundle") return { ok: true, status: 200, headers: new Map(), text: async () => JSON.stringify(st.bundle) };
    const body = JSON.parse(init.body);
    if (p === "bot/classify") { st.lastClassify = body; return ok(await st.classify(body)); }
    if (p === "bot/verify") return ok(await st.verify(body));
    if (p === "assess") { st.lastAssess = body; return ok(await st.assess(body)); }
    if (p === "net/events") { st.events.push(...body.events); return ok({ accepted: body.events.length }); }
    throw new Error("unexpected " + p);
  };
  return st;
}
async function serve(guardOpts, st, extra) {
  const g = lof.guard.create({ apiKey: "ljk_x", baseUrl: "https://x.test", bundleKey: KEY, fetch: st.fetch, onWarn() {}, ...guardOpts });
  const srv = http.createServer((req, res) => g.express()(req, res, () => { res.setHeader("Content-Type", "application/json"); let b = ""; req.on("data", (d) => { b += d; }); req.on("end", () => res.end(JSON.stringify({ ok: true, lof: req.lof && { id: req.lof.requestId, route: req.lof.route, review: req.lof.review } }))); }));
  if (extra) extra(srv, g);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const call = (path, o = {}) => new Promise((resolve, reject) => {
    const r = http.request({ host: "127.0.0.1", port, path, method: o.method || "GET", headers: o.headers || {} }, (res) => { let b = ""; res.on("data", (d) => { b += d; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: b })); });
    r.on("error", reject); if (o.body) r.write(o.body); r.end();
  });
  return { g, srv, call, close: async () => { await g.close(); srv.closeAllConnections && srv.closeAllConnections(); await new Promise((r) => srv.close(r)); } };
}

test("guard: allows normal traffic, stamps LOF-Request-Id and security headers", async () => {
  const st = backend(); const s = await serve({}, st);
  try {
    const r = await s.call("/api/ping");
    assert.equal(r.status, 200);
    assert.match(r.headers["lof-request-id"], /^lofreq_[0-9a-f]{18}$/);
    assert.equal(r.headers["x-content-type-options"], "nosniff");
    assert.match(r.headers["content-security-policy"], /nonce-/);
    assert.equal(JSON.parse(r.body).lof.id, r.headers["lof-request-id"]);
  } finally { await s.close(); }
});

test("guard: a ban from the signed bundle blocks with 403, a request id and no rule details", async () => {
  const st = backend({ bundle: signed(B({ bans: [{ id: "b", kind: "user_agent", value: "*badbot*", scope: null, action: "block", expires_at: null }] })) });
  const s = await serve({}, st);
  try {
    const r = await s.call("/x", { headers: { "user-agent": "BadBot/1.0" } });
    assert.equal(r.status, 403);
    const j = JSON.parse(r.body); assert.equal(j.error.code, "blocked"); assert.equal(j.error.request_id, r.headers["lof-request-id"]);
    assert.doesNotMatch(r.body, /ban|badbot/i);
    assert.equal((await s.call("/x", { headers: { "user-agent": "curl/8" } })).status, 200);
  } finally { await s.close(); }
});

test("guard: route rules, challenge, 429 with Retry-After, 413", async () => {
  const st = backend({ bundle: signed(B({ routes: [route("c", "/secure/**", { require_challenge: true }), route("r", "/limited", { rate: { per_ip: 1, window_s: 60 } })] })) });
  const s = await serve({}, st);
  try {
    const ch = await s.call("/secure/x"); assert.equal(ch.status, 401); assert.equal(ch.headers["lof-challenge"], "required");
    st.verify = () => ({ valid: true });
    assert.equal((await s.call("/secure/x", { headers: { "lof-challenge-token": "lofc_abc.def" } })).status, 200);
    assert.equal((await s.call("/limited")).status, 200);
    const rl = await s.call("/limited"); assert.equal(rl.status, 429); assert.ok(Number(rl.headers["retry-after"]) >= 1);
    const big = await s.call("/up", { method: "POST", headers: { "content-length": String(2 * 1024 * 1024) } });
    assert.equal(big.status, 413);
  } finally { await s.close(); }
});

test("guard: global per-IP rate limit and per-route cost budget", async () => {
  const st = backend();
  const s = await serve({ rateLimit: { perIp: 3, windowS: 60 } }, st);
  try { const codes = []; for (let i = 0; i < 5; i++) codes.push((await s.call("/a")).status); assert.deepEqual(codes, [200, 200, 200, 429, 429]); } finally { await s.close(); }
  const s2 = await serve({ rateLimit: false, costBudget: lof.extras.costBudget({ capacity: 10, refillPerS: 0, costs: { "/export/**": 6 }, default: 1 }) }, st);
  try { assert.equal((await s2.call("/export/a")).status, 200); const r = await s2.call("/export/b"); assert.equal(r.status, 429); assert.equal((await s2.call("/cheap")).status, 200); } finally { await s2.close(); }
});

test("guard: WAF report-only by default, block mode optional, route waf block", async () => {
  const st = backend({ bundle: signed(B({ routes: [route("w", "/strict", { waf: "block" })] })) });
  const findings = [];
  const s = await serve({ onWafFinding: (w) => findings.push(w.score) }, st);
  try {
    assert.equal((await s.call("/q?x=" + encodeURIComponent("<script>alert(1)</script>"))).status, 200, "report-only");
    assert.ok(findings.length >= 1);
    assert.equal((await s.call("/strict?x=" + encodeURIComponent("1' OR '1'='1"))).status, 403);
  } finally { await s.close(); }
  const s2 = await serve({ waf: { mode: "block" } }, backend());
  try { assert.equal((await s2.call("/q?x=" + encodeURIComponent("../../etc/passwd"))).status, 403); } finally { await s2.close(); }
});

test("guard: CSRF on unsafe methods only", async () => {
  const secret = "c".repeat(40), sid = "sess1", tok = lof.csrf.issue(sid, secret);
  const s = await serve({ csrf: { secret, getSessionId: (r) => r.headers["x-sid"], cookieName: "csrf" } }, backend());
  try {
    assert.equal((await s.call("/x")).status, 200);
    assert.equal((await s.call("/x", { method: "POST", headers: { "x-sid": sid } })).status, 403);
    assert.equal((await s.call("/x", { method: "POST", headers: { "x-sid": sid, cookie: "csrf=" + tok, "x-csrf-token": tok } })).status, 200);
    assert.equal((await s.call("/x", { method: "POST", headers: { "x-sid": "other", cookie: "csrf=" + tok, "x-csrf-token": tok } })).status, 403);
  } finally { await s.close(); }
});

test("guard: bot classify on configured routes, sensitive headers never sent", async () => {
  const st = backend({ classify: (b) => ({ verdict: /curl/.test(b.user_agent) ? "bot" : "human" }) });
  const s = await serve({ bot: { routes: ["/login"] } }, st);
  try {
    assert.equal((await s.call("/login", { headers: { "user-agent": "Mozilla/5.0", cookie: "s=1", authorization: "Bearer zzz", "x-api-key": "k" } })).status, 200);
    const sent = st.lastClassify;
    assert.equal(sent.headers.cookie, undefined); assert.equal(sent.headers.authorization, undefined); assert.equal(sent.headers["x-api-key"], undefined);
    assert.ok(Array.isArray(sent.header_order) && sent.header_order.includes("user-agent"));
    assert.equal((await s.call("/login", { headers: { "user-agent": "curl/8" } })).status, 403);
    st.calls.length = 0; await s.call("/other"); assert.ok(!st.calls.includes("bot/classify"), "only configured routes are classified");
  } finally { await s.close(); }
});

test("guard: assess on configured routes maps deny, step_up and review", async () => {
  const st = backend({ assess: () => ({ decision: st.next }) });
  const s = await serve({ assess: { routes: [{ pattern: "/transfers/*", methods: ["POST"], event: "transfer" }] }, getAccount: (r) => r.headers["x-user"] }, st);
  try {
    st.next = "allow"; assert.equal((await s.call("/transfers/1", { method: "POST", headers: { "x-user": "u1" } })).status, 200);
    assert.equal(st.lastAssess.event, "transfer"); assert.equal(st.lastAssess.user_ref, "u1"); assert.match(st.lastAssess.event_id, /^lofreq_/);
    st.next = "deny"; const d = await s.call("/transfers/1", { method: "POST" }); assert.equal(d.status, 403); assert.equal(JSON.parse(d.body).error.code, "declined");
    st.next = "step_up"; assert.equal((await s.call("/transfers/1", { method: "POST" })).status, 401);
    st.next = "review"; const rv = await s.call("/transfers/1", { method: "POST" }); assert.equal(rv.status, 200); assert.equal(JSON.parse(rv.body).lof.review, true);
    st.calls.length = 0; await s.call("/transfers/1"); assert.ok(!st.calls.includes("assess"), "GET is not an assess route");
  } finally { await s.close(); }
});

test("guard: assess_event from the bundle route also triggers assess", async () => {
  const st = backend({ bundle: signed(B({ routes: [route("m", "/pay", { assess_event: "bill_payment" })] })), assess: () => ({ decision: "deny" }) });
  const s = await serve({}, st);
  try { assert.equal((await s.call("/pay")).status, 403); assert.equal(st.lastAssess.event, "bill_payment"); } finally { await s.close(); }
});

test("guard: fail-open by default (bundle, classify and assess down), fail-closed on request", async () => {
  const st = backend({ down: true }); const warns = [];
  const s = await serve({ onWarn: (m) => warns.push(m), bot: { routes: ["/**"] }, assess: { routes: [{ pattern: "/**", event: "login" }] } }, st);
  try { assert.equal((await s.call("/x")).status, 200); assert.ok(warns.length >= 1); } finally { await s.close(); }
  const s2 = await serve({ failClosed: true }, backend({ down: true }));
  try { const r = await s2.call("/x"); assert.equal(r.status, 503); assert.equal(JSON.parse(r.body).error.code, "unavailable"); } finally { await s2.close(); }
  const st3 = backend({ down: false, classify: () => { throw new Error("boom"); } });
  const s3 = await serve({ failClosed: true, bot: { routes: ["/**"] } }, st3);
  try { assert.equal((await s3.call("/x")).status, 503); } finally { await s3.close(); }
});

test("guard: trustProxy decides which X-Forwarded-For hop is the client", async () => {
  const st = backend({ bundle: signed(B({ bans: [{ id: "b", kind: "ip", value: "6.6.6.6", scope: null, action: "block", expires_at: null }] })) });
  const hdr = { "x-forwarded-for": "6.6.6.6, 10.0.0.1" };
  const plain = await serve({}, st);
  try { assert.equal((await plain.call("/x", { headers: hdr })).status, 200, "untrusted XFF is ignored (cannot be spoofed to evade or frame)"); } finally { await plain.close(); }
  const hops = await serve({ trustProxy: 2 }, st);
  try { assert.equal((await hops.call("/x", { headers: hdr })).status, 403, "two trusted hops (socket peer and the 10.0.0.1 proxy) -> the entry before them"); } finally { await hops.close(); }
  const cidr = await serve({ trustProxy: ["127.0.0.0/8", "10.0.0.0/8"] }, st);
  try { assert.equal((await cidr.call("/x", { headers: hdr })).status, 403); assert.equal((await cidr.call("/x", { headers: { "x-forwarded-for": "7.7.7.7, 6.6.6.6" } })).status, 403, "walks right to left past trusted hops; first untrusted is the client"); assert.equal((await cidr.call("/x", { headers: { "x-forwarded-for": "6.6.6.6, 7.7.7.7" } })).status, 200, "attacker-prepended entry is not the client"); } finally { await cidr.close(); }
});

test("guard: events are batched to net/events through a bounded queue", async () => {
  const st = backend();
  const s = await serve({ events: { batchSize: 3, flushMs: 50 } }, st);
  try {
    for (let i = 0; i < 3; i++) await s.call("/probe/" + i + "?secret=1", { headers: { "user-agent": "scanner" } });
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(st.events.length, 3);
    assert.deepEqual(Object.keys(st.events[0]).sort(), ["at", "ip", "method", "path", "status", "ua"]);
    assert.equal(st.events[0].path, "/probe/0", "query string never leaves the process");
  } finally { await s.close(); }
});

test("guard: the event queue drops (and counts) instead of growing without bound", async () => {
  const sent = []; const q = new lof.guard.EventQueue({ maxQueue: 5, batchSize: 100, flushMs: 100000, send: async (b) => sent.push(...b) });
  for (let i = 0; i < 20; i++) q.push({ i });
  assert.equal(q.q.length, 5); assert.equal(q.dropped, 15);
  await q.close(); assert.equal(sent.length, 5);
  const failing = new lof.guard.EventQueue({ maxQueue: 5, batchSize: 100, send: async () => { throw new Error("down"); } });
  failing.push({ a: 1 }); await failing.close(); assert.equal(failing.dropped, 1);
});

test("guard: tarpit delays confirmed bots then denies, and is capped", async () => {
  const st = backend({ classify: () => ({ verdict: "bot" }), bundle: signed(B({ routes: [route("b", "/t", { bots: "block" })] })) });
  const s = await serve({ tarpit: { enabled: true, minMs: 120, maxMs: 121 } }, st);
  try { const t0 = Date.now(); const r = await s.call("/t"); assert.equal(r.status, 403); assert.ok(Date.now() - t0 >= 100); } finally { await s.close(); }
  const s2 = await serve({ tarpit: { enabled: true, minMs: 5000, maxMs: 5001, maxConcurrent: 0 } }, st);
  try { const t0 = Date.now(); assert.equal((await s2.call("/t")).status, 403); assert.ok(Date.now() - t0 < 1000, "cap reached: fast deny"); } finally { await s2.close(); }
});

test("guard: slow request bodies are cut off (Slowloris style)", async () => {
  const st = backend();
  const s = await serve({ slowRequest: { bodyTimeoutMs: 300, graceMs: 100 } }, st);
  try {
    const port = s.srv.address().port;
    const closed = await new Promise((resolve) => {
      const sock = net.connect(port, "127.0.0.1", () => { sock.write("POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nabc"); });
      sock.on("data", () => {}); sock.on("close", () => resolve(true)); sock.on("error", () => resolve(true));
      setTimeout(() => resolve(false), 3000);
    });
    assert.equal(closed, true);
  } finally { await s.close(); }
});

test("hardenServer sets header, request and keep-alive timeouts", () => {
  const srv = lof.guard.hardenServer(http.createServer(), { headersTimeoutMs: 7000 });
  assert.equal(srv.headersTimeout, 7000); assert.equal(srv.requestTimeout, 60000); assert.equal(srv.maxHeadersCount, 100);
});

// ---------------------------------------------------------------------------------------------- other adapters
test("fastify plugin: hooks denies, headers and events (fake fastify)", async () => {
  const st = backend({ bundle: signed(B({ bans: [{ id: "b", kind: "ip", value: "9.9.9.9", scope: null, action: "block", expires_at: null }] })) });
  const g = lof.guard.create({ apiKey: "ljk_x", baseUrl: "https://x.test", bundleKey: KEY, fetch: st.fetch, onWarn() {}, getIp: (r) => r.headers["x-ip"], events: { batchSize: 1, flushMs: 10 } });
  const hooks = {}; const plugin = g.fastify();
  assert.equal(plugin[Symbol.for("skip-override")], true);
  await plugin({ addHook: (n, f) => { hooks[n] = f; } });
  const mkReply = () => { const r = { sent: null, h: {}, code(c) { r.status = c; return r; }, header(k, v) { r.h[k] = v; return r; }, send(b) { r.sent = b; return r; } }; return r; };
  const req = (ip) => ({ method: "GET", url: "/a?x=1", query: {}, headers: { "x-ip": ip, "user-agent": "t" }, raw: { rawHeaders: ["x-ip", ip], socket: { remoteAddress: "127.0.0.1" } } });
  const rep = mkReply(); const bad = req("9.9.9.9");
  await hooks.onRequest(bad, rep);
  assert.equal(rep.status, 403); assert.equal(JSON.parse(rep.sent).error.code, "blocked"); assert.ok(rep.h["LOF-Request-Id"]);
  const ok = mkReply(); const good = req("1.2.3.4");
  assert.equal(await hooks.onRequest(good, ok), undefined); assert.equal(ok.sent, null); assert.equal(ok.h["X-Content-Type-Options"], "nosniff");
  const evil = mkReply(); good.body = { q: "<script>alert(1)</script>" };
  const wafG = lof.guard.create({ apiKey: "ljk_x", bundleKey: KEY, fetch: st.fetch, waf: { mode: "block" }, onWarn() {}, getIp: () => "1.1.1.1" }); const h2 = {}; await wafG.fastify()({ addHook: (n, f) => { h2[n] = f; } });
  await h2.preValidation(good, evil); assert.equal(evil.status, 403);
  await hooks.onResponse(good, { statusCode: 200 }); await g.close();
  assert.ok(st.events.some((e) => e.ip === "1.2.3.4" && e.status === 200));
});

test("nest guard: plain class, throws an HttpException-shaped error on deny", async () => {
  const st = backend({ bundle: signed(B({ bans: [{ id: "b", kind: "ip", value: "9.9.9.9", scope: null, action: "block", expires_at: null }] })) });
  const g = lof.guard.create({ apiKey: "ljk_x", baseUrl: "https://x.test", bundleKey: KEY, fetch: st.fetch, onWarn() {}, getIp: (r) => r.headers["x-ip"] });
  const guard = new g.NestGuard();
  const ctx = (ip, hdrs = {}) => { const res = { h: {}, setHeader(k, v) { this.h[k] = v; } }; const req = { method: "GET", url: "/a", headers: { "x-ip": ip, ...hdrs }, query: {} }; return { res, req, c: { switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }) } }; };
  const a = ctx("1.1.1.1"); assert.equal(await guard.canActivate(a.c), true); assert.ok(a.res.h["LOF-Request-Id"]); assert.ok(a.req.lof.requestId);
  const b = ctx("9.9.9.9");
  await assert.rejects(guard.canActivate(b.c), (e) => e.statusCode === 403 && e.getStatus() === 403 && e.getResponse().error.code === "blocked" && !!b.res.h["LOF-Request-Id"]);
  assert.equal(typeof lof.guard.create, "function");
});

test("next.js wrapper: App Router Request in, Response out; deny never calls the handler", async () => {
  const st = backend({ bundle: signed(B({ bans: [{ id: "b", kind: "ip", value: "9.9.9.9", scope: null, action: "block", expires_at: null }] })), assess: () => ({ decision: "allow" }) });
  const g = lof.guard.create({ apiKey: "ljk_x", baseUrl: "https://x.test", bundleKey: KEY, fetch: st.fetch, onWarn() {}, getIp: (r) => r.headers["x-forwarded-for"], waf: { mode: "block" }, events: { batchSize: 1, flushMs: 10 } });
  let called = 0;
  const handler = g.next(async (req) => { called++; return new Response(JSON.stringify({ ok: true, id: req.lof.requestId }), { status: 201, headers: { "content-type": "application/json" } }); });
  const r = await handler(new Request("https://app.test/api/x", { headers: { "x-forwarded-for": "1.1.1.1" } }));
  assert.equal(r.status, 201); assert.match(r.headers.get("lof-request-id"), /^lofreq_/); assert.equal(called, 1);
  const denied = await handler(new Request("https://app.test/api/x", { headers: { "x-forwarded-for": "9.9.9.9" } }));
  assert.equal(denied.status, 403); assert.equal(called, 1);
  const body = JSON.stringify({ q: "<script>alert(1)</script>" });
  const waf = await handler(new Request("https://app.test/api/x", { method: "POST", body, headers: { "x-forwarded-for": "1.1.1.1", "content-type": "application/json", "content-length": String(body.length) } }));
  assert.equal(waf.status, 403, "WAF reads a cloned JSON body"); assert.equal(called, 1);
  await g.close(); assert.ok(st.events.some((e) => e.status === 201));
});
