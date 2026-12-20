const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const lof = require("../lof.cjs");
const X = lof.extras;

// ---------------------------------------------------------------------------------------------- idempotency
test("idempotency: replay returns the stored response, different request is 422, in-flight is 409", async () => {
  const idem = X.idempotency({ ttl: 60 });
  let runs = 0; const fn = async () => { runs++; return { status: 201, body: { id: "tx_" + runs } }; };
  const a = await idem.execute("key-12345678", "fp1", fn);
  assert.deepEqual([a.status, a.replayed, a.body.id], [201, false, "tx_1"]);
  const b = await idem.execute("key-12345678", "fp1", fn);
  assert.deepEqual([b.status, b.replayed, b.body.id, runs], [201, true, "tx_1", 1]);
  const c = await idem.execute("key-12345678", "fp2", fn); assert.equal(c.status, 422); assert.equal(c.body.error.code, "idempotency_key_reuse");
  let release; const slow = () => new Promise((r) => { release = () => r({ status: 200, body: {} }); });
  const first = idem.execute("key-slowslow", "f", slow);
  await new Promise((r) => setImmediate(r));
  const dup = await idem.execute("key-slowslow", "f", slow); assert.equal(dup.status, 409);
  release(); await first;
  await assert.rejects(idem.execute("short", "f", fn), (e) => e.code === "invalid_idempotency_key");
});

test("idempotency: 5xx and thrown errors are not stored, so the client can retry", async () => {
  const idem = X.idempotency(); let n = 0;
  const r1 = await idem.execute("key-aaaaaaaa", "f", async () => { n++; return { status: 503, body: {} }; });
  const r2 = await idem.execute("key-aaaaaaaa", "f", async () => { n++; return { status: 200, body: { ok: 1 } }; });
  assert.deepEqual([r1.status, r2.status, n], [503, 200, 2]);
  await assert.rejects(idem.execute("key-bbbbbbbb", "f", async () => { throw new Error("db"); }));
  assert.equal((await idem.execute("key-bbbbbbbb", "f", async () => ({ status: 200, body: {} }))).replayed, false);
});

test("idempotency: express middleware on a money route replays instead of paying twice", async () => {
  const idem = X.idempotency(); let paid = 0;
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (d) => { b += d; }); req.on("end", () => {
      req.body = b ? JSON.parse(b) : undefined;
      idem.express()(req, res, () => { paid++; res.statusCode = 201; res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ paid })); });
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const call = (body, key) => new Promise((resolve) => { const r = http.request({ port: srv.address().port, method: "POST", path: "/pay", headers: { "content-type": "application/json", ...(key ? { "idempotency-key": key } : {}) } }, (res) => { let t = ""; res.on("data", (d) => { t += d; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: t })); }); r.end(JSON.stringify(body)); });
  try {
    assert.equal((await call({ a: 1 })).status, 400, "key required");
    const one = await call({ a: 1 }, "pay-key-0001"); const two = await call({ a: 1 }, "pay-key-0001");
    assert.deepEqual([one.status, two.status, one.body, two.body, paid], [201, 201, '{"paid":1}', '{"paid":1}', 1]);
    assert.equal(two.headers["idempotent-replayed"], "true");
    assert.equal((await call({ a: 2 }, "pay-key-0001")).status, 422);
  } finally { srv.closeAllConnections(); await new Promise((r) => srv.close(r)); }
});

// ---------------------------------------------------------------------------------------------- cost budget
test("costBudget: expensive routes drain the bucket faster, refill over time, per caller", () => {
  let t = 0;
  const b = X.costBudget({ capacity: 10, refillPerS: 1, costs: { "/export/**": 6, "/search": 3 }, default: 1, now: () => t });
  assert.equal(b.costOf("/export/a/b"), 6); assert.equal(b.costOf("/SEARCH"), 3); assert.equal(b.costOf("/x"), 1);
  assert.equal(b.charge("u1", "/export/1").allowed, true);
  const no = b.charge("u1", "/export/2"); assert.equal(no.allowed, false); assert.equal(no.retryAfter, 2);
  assert.equal(b.charge("u2", "/export/1").allowed, true, "separate bucket per caller");
  t = 2000; assert.equal(b.charge("u1", "/export/2").allowed, true);
  const tiny = X.costBudget({ capacity: 5, costs: { "/huge": 50 } }); assert.equal(tiny.charge("k", "/huge").allowed, false);
});

// ---------------------------------------------------------------------------------------------- security.txt
test("securityTxt: required fields, default expiry under a year, line-injection refusal", () => {
  const s = X.securityTxt({ contact: ["mailto:security@example.ng", "https://example.ng/report"], now: 1_800_000_000, policy: "https://example.ng/policy", preferredLanguages: "en", encryption: "https://example.ng/pgp.txt" });
  assert.match(s.text, /^Contact: mailto:security@example\.ng\nContact: https:\/\/example\.ng\/report\nExpires: 20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ\n/);
  assert.match(s.text, /Policy: https:\/\/example\.ng\/policy/);
  const exp = Date.parse(/Expires: (\S+)/.exec(s.text)[1]);
  assert.ok(exp - 1_800_000_000_000 < 365 * 86400 * 1000 && exp > 1_800_000_000_000);
  assert.throws(() => X.securityTxt({}), /Contact/);
  assert.throws(() => X.securityTxt({ contact: "ftp://x" }), /Contact/);
  assert.throws(() => X.securityTxt({ contact: "mailto:a@b.co", policy: "https://x\nContact: mailto:evil@x" }), /single line/);
  assert.throws(() => X.securityTxt({ contact: "mailto:a@b.co", expires: "garbage" }), /Expires/);
});

test("securityTxt: middleware serves /.well-known/security.txt only", async () => {
  const s = X.securityTxt({ contact: "mailto:security@example.ng" });
  const mw = s.express(); const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b; } };
  let nexted = 0;
  mw({ url: "/.well-known/security.txt", method: "GET" }, res, () => nexted++);
  assert.equal(res.statusCode, 200); assert.match(res.headers["Content-Type"], /text\/plain/); assert.match(res.body, /^Contact:/);
  mw({ url: "/other", method: "GET" }, res, () => nexted++); mw({ url: "/.well-known/security.txt", method: "POST" }, res, () => nexted++);
  assert.equal(nexted, 2);
});

// ---------------------------------------------------------------------------------------------- outbound webhooks
test("signWebhook matches the verifier and rejects weak secrets", () => {
  const secret = "whsec_" + "b".repeat(32), body = '{"x":1}';
  const h = X.signWebhook(secret, body, 1_800_000_000);
  assert.match(h, /^t=1800000000,v1=[0-9a-f]{64}$/);
  assert.equal(lof.crypto.verifyWebhook(secret, body, h, 1_800_000_010), true);
  assert.equal(lof.crypto.verifyWebhook(secret, body, h, 1_800_001_000), false);
  assert.throws(() => X.signWebhook("short", body), (e) => e.code === "weak_secret");
});

test("sendWebhook: signed delivery through the SSRF guard, retries 5xx, never follows to private hosts", async () => {
  const got = []; let fail = 1;
  const srv = http.createServer((req, res) => { let b = ""; req.on("data", (d) => { b += d; }); req.on("end", () => { got.push({ sig: req.headers["x-signature"], b }); if (fail-- > 0) { res.statusCode = 503; return res.end(); } res.statusCode = 204; res.end(); }); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r)); const port = srv.address().port;
  const secret = "whsec_" + "c".repeat(32);
  const opts = { secret, schemes: ["http"], ports: [port], allowPrivate: true, resolver: async () => [{ address: "127.0.0.1", family: 4 }], backoffMs: 1 };
  try {
    const r = await X.sendWebhook(`http://cust.example.ng:${port}/hook`, { id: "e1", type: "paid" }, opts);
    assert.deepEqual([r.ok, r.status, r.attempts], [true, 204, 2]);
    assert.equal(lof.crypto.verifyWebhook(secret, got[1].b, got[1].sig), true);
    await assert.rejects(X.sendWebhook("https://169.254.169.254/x", { a: 1 }, { secret }), (e) => e.code === "ssrf_blocked");
    fail = 99; const down = await X.sendWebhook(`http://cust.example.ng:${port}/hook`, {}, { ...opts, attempts: 2 });
    assert.deepEqual([down.ok, down.status, down.attempts], [false, 503, 2]);
  } finally { srv.closeAllConnections(); await new Promise((r) => srv.close(r)); }
});

// ---------------------------------------------------------------------------------------------- redaction
test("redact: key-named secrets, tokens, JWTs, cards (Luhn), BVN, phones and emails", () => {
  const jwt = lof.jwt.sign({ a: 1 }, "k".repeat(32), { now: 1 });
  const out = X.redact({
    password: "hunter2", apiKey: "ljk_abcdefgh12345678", token: 12345, authorization: "Bearer abcdefghijkl", note: "card 4111 1111 1111 1111 paid", nonCard: "order 4111 1111 1111 1112",
    bvn: "22212345678", phone: "08031234567", intl: "call +2348031234567 now", who: "ada.obi@example.ng", jwt, amount_kobo: 250000, ts: 1800000000, account_number: "0123456789", nested: { pin: "1234", list: [{ secret: "x" }] },
  });
  assert.equal(out.password, "[redacted]"); assert.equal(out.apiKey, "[redacted]"); assert.equal(out.token, "[redacted]"); assert.equal(out.authorization, "[redacted]");
  assert.equal(out.note, "card [card ****1111] paid"); assert.equal(out.nonCard, "order 4111 1111 1111 1112", "fails Luhn so it is left alone");
  assert.equal(out.bvn, "222*****678"); assert.equal(out.phone, "+234803****567"); assert.match(out.intl, /\+234803\*\*\*\*567/);
  assert.equal(out.who, "a***@example.ng"); assert.equal(out.jwt, "[jwt]");
  assert.equal(out.amount_kobo, 250000); assert.equal(out.ts, 1800000000, "numbers that are not secrets survive");
  assert.equal(out.account_number, "012****789"); assert.equal(out.nested.pin, "[redacted]"); assert.equal(out.nested.list[0].secret, "[redacted]");
  assert.doesNotMatch(JSON.stringify(out), /hunter2|ljk_abcdefgh|ada\.obi|22212345678|08031234567/);
});

test("redact: free text secrets, errors, cycles, depth and the input is not mutated", () => {
  assert.equal(X.redactString("key ljk_" + "A".repeat(20) + " end"), "key [api-key] end");
  assert.equal(X.redactString("Authorization: Bearer abc.def.ghi-jkl"), "Authorization: Bearer [redacted]");
  assert.equal(X.redactString("bundle lofbk_" + "Z".repeat(43)), "bundle [bundle-key]");
  const e = X.redact(new Error("failed for 22212345678")); assert.equal(e.message, "failed for 222*****678");
  const a = { n: 1 }; a.self = a; assert.equal(X.redact(a).self, "[circular]");
  let deep = {}; const root = deep; for (let i = 0; i < 40; i++) { deep.x = {}; deep = deep.x; }
  assert.doesNotThrow(() => X.redact(root));
  const input = { password: "p", list: [1, 2] }; X.redact(input); assert.equal(input.password, "p");
  assert.equal(X.redact(null), null); assert.equal(X.redact(undefined), undefined); assert.equal(X.redact(5n), 5n);
});

test("redactingFormatter emits one JSON line with PII removed", () => {
  const f = X.redactingFormatter({ now: () => "2026-12-20T00:00:00Z" });
  const line = f("info", "login by ada@example.ng", { bvn: "22212345678", ip: "1.2.3.4", password: "x" });
  const j = JSON.parse(line);
  assert.deepEqual(j, { ts: "2026-12-20T00:00:00Z", level: "info", msg: "login by a***@example.ng", bvn: "222*****678", ip: "1.2.3.4", password: "[redacted]" });
  assert.equal(line.includes("\n"), false);
});
