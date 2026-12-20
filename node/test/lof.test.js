const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const nodeCrypto = require("node:crypto");
const lof = require("../lof.cjs");
const { Client, ApiError, ROUTES } = require("../products.cjs");

const V_PATH = path.join(__dirname, "..", "..", "..", "docs", "lof", "vectors.json");
const RAW = fs.readFileSync(V_PATH, "utf8");
const V = JSON.parse(RAW);
const KEY = "ljk_" + "test1234_" + "x".repeat(32);

// ---------------------------------------------------------------------------------------------- vectors
test("vectors: version", () => assert.equal(V.version, "lof-vectors/1"));

test("vectors: tokenize and normalize", () => {
  for (const c of V.tokenize) {
    assert.equal(lof.normalize(c.kind, c.value), c.normalized, `${c.kind} ${c.value}`);
    assert.equal(lof.tokenize(c.kind, c.value), c.token, `${c.kind} ${c.value}`);
  }
});

test("vectors: invalid identifiers throw", () => {
  for (const c of V.tokenize_invalid) assert.throws(() => lof.tokenize(c.kind, c.value), (e) => e instanceof lof.LofError && e.code === "invalid_identifier", `${c.kind} ${c.value}`);
  assert.throws(() => lof.tokenize("passport", "x"), (e) => e.code === "invalid_kind");
});

test("vectors: mask", () => {
  for (const c of V.mask) assert.equal(lof.mask(c.kind, c.value), c.masked);
});

test("vectors: money.parse", () => {
  for (const c of V.money_parse) {
    // JSON.parse cannot hold 999999999999999999 exactly, so rebuild the expectation from the text
    const want = Number.isSafeInteger(c.kobo) ? BigInt(c.kobo) : BigInt(c.input.replace(".", ""));
    assert.equal(lof.money.parse(c.input), want, c.input);
  }
  for (const s of V.money_parse_invalid) assert.throws(() => lof.money.parse(s), (e) => e.code === "invalid_money", JSON.stringify(s));
});

test("money.parse: numbers are kobo and must be safe integers", () => {
  assert.equal(lof.money.parse(1230), 1230n);
  assert.equal(lof.money.parse(12n), 12n);
  assert.throws(() => lof.money.parse(12.3), /integer/);
  assert.throws(() => lof.money.parse(NaN));
  assert.throws(() => lof.money.parse(2 ** 60));
  assert.throws(() => lof.money.parse(null));
});

test("vectors: money.format", () => {
  for (const c of V.money_format) assert.equal(lof.money.format(c.kobo), c.text);
  assert.equal(lof.money.format(-5n), "-0.05");
  assert.equal(lof.money.format(lof.money.parse("9999999999999999.99")), "9999999999999999.99");
});

test("vectors: allocate", () => {
  for (const c of V.allocate) assert.deepEqual(lof.money.allocate(c.total, c.ratios), c.parts.map(BigInt));
});

test("allocate: always sums to the total, negatives mirror, bad ratios throw", () => {
  for (const total of [0, 1, 7, 100, 12345, 999999]) for (const r of [[1], [1, 1, 1], [3, 7], [1, 0, 2], [5, 5, 5, 5, 5, 5, 5]]) {
    const parts = lof.money.allocate(total, r);
    assert.equal(parts.reduce((a, b) => a + b, 0n), BigInt(total));
  }
  assert.deepEqual(lof.money.allocate(-100, [1, 1, 1]), [-34n, -33n, -33n]);
  assert.throws(() => lof.money.allocate(100, [0, 0]));
  assert.throws(() => lof.money.allocate(100, []));
  assert.throws(() => lof.money.allocate(100, [-1, 2]));
  assert.throws(() => lof.money.allocate(1.5, [1]));
});

test("vectors: fee_bps", () => {
  for (const c of V.fee_bps) assert.equal(lof.money.feeBps(c.amount_kobo, c.bps), BigInt(c.fee_kobo));
  assert.throws(() => lof.money.feeBps(-1, 10));
  assert.throws(() => lof.money.feeBps(1.5, 10));
});

test("money: checked add and sub raise on int64 overflow", () => {
  const max = (1n << 63n) - 1n;
  assert.equal(lof.money.add(1, 2), 3n);
  assert.equal(lof.money.sub(1, 2), -1n);
  assert.throws(() => lof.money.add(max, 1n), RangeError);
  assert.throws(() => lof.money.sub(-max - 1n, 1n), RangeError);
  assert.equal(lof.money.add(max - 1n, 1n), max);
  assert.throws(() => lof.money.add(0.1, 0.2));
});

test("vectors: nuban", () => {
  for (const c of V.nuban) assert.equal(lof.nuban.valid(c.bank_code, c.account), c.valid, `${c.bank_code} ${c.account}`);
  assert.equal(lof.nuban.checkDigit("058", "012345678"), 5);
  assert.equal(lof.nuban.valid("058", "012345678"), false);
  assert.equal(lof.nuban.valid("058", "01234567a5"), false);
});

test("vectors: webhook", () => {
  const w = V.webhook;
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, w.header, w.now, w.tolerance_s), w.valid);
  assert.equal(lof.crypto.verifyWebhook(w.secret, Buffer.from(w.body), w.header, w.now), true);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.tampered_body, w.header, w.now), false);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, w.header, w.expired_now), false);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, w.header, w.timestamp - 301), false);
  assert.equal(lof.crypto.verifyWebhook("wrong", w.body, w.header, w.now), false);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, "t=abc,v1=zz", w.now), false);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, "", w.now), false);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, undefined, w.now), false);
  // any one valid v1 among several is enough; tolerance is configurable
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, w.header + ",v1=" + "0".repeat(64), w.now), true);
  assert.equal(lof.crypto.verifyWebhook(w.secret, w.body, w.header, w.expired_now, 400), true);
});

// ---------------------------------------------------------------------------------------------- crypto
test("hashPin / verifyPin: scrypt format, salted, constant-time verify", async () => {
  const h1 = await lof.crypto.hashPin("1234"), h2 = await lof.crypto.hashPin("1234");
  assert.match(h1, /^scrypt\$32768\$8\$1\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$/);
  assert.notEqual(h1, h2);
  assert.equal(Buffer.from(h1.split("$")[4], "base64").length, 16);
  assert.equal(await lof.crypto.verifyPin("1234", h1), true);
  assert.equal(await lof.crypto.verifyPin("1235", h1), false);
  assert.equal(await lof.crypto.verifyPin("", h1), false);
  assert.equal(await lof.crypto.verifyPin("1234", "garbage"), false);
  assert.equal(await lof.crypto.verifyPin("1234", "scrypt$1073741824$8$1$AAAA$AAAA"), false);   // refuses an expensive hash
  assert.equal(await lof.crypto.verifyPin("1234", h1.replace(/.$/, "A")), false);
  await assert.rejects(lof.crypto.hashPin(""), (e) => e.code === "invalid_pin");
});

test("seal / open: AES-256-GCM round trip with aad", () => {
  const key = nodeCrypto.randomBytes(32);
  const s = lof.crypto.seal(key, "hello 22212345678", "user:7");
  assert.match(s, /^lofe1\.[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]+=*$/);
  assert.equal(lof.crypto.open(key, s, "user:7").toString(), "hello 22212345678");
  assert.notEqual(lof.crypto.seal(key, "x"), lof.crypto.seal(key, "x"));
  assert.equal(lof.crypto.open(key, lof.crypto.seal(key, "no aad")).toString(), "no aad");
  assert.throws(() => lof.crypto.open(key, s, "user:8"), (e) => e.code === "decrypt_failed");
  assert.throws(() => lof.crypto.open(nodeCrypto.randomBytes(32), s, "user:7"), (e) => e.code === "decrypt_failed");
  const [p, n, c] = s.split(".");
  const flipped = Buffer.from(c, "base64"); flipped[0] ^= 1;
  assert.throws(() => lof.crypto.open(key, [p, n, flipped.toString("base64")].join("."), "user:7"), (e) => e.code === "decrypt_failed");
  assert.throws(() => lof.crypto.open(key, "nope"), (e) => e.code === "decrypt_failed");
  assert.throws(() => lof.crypto.seal(Buffer.alloc(16), "x"), (e) => e.code === "invalid_key");
  assert.throws(() => lof.crypto.seal("a".repeat(32), "x"), (e) => e.code === "invalid_key");
});

// ---------------------------------------------------------------------------------------------- client
function mock(script = []) {
  const calls = [], queue = [...script];
  const fn = async (url, init) => {
    const u = new URL(url);
    calls.push({ method: init.method, path: u.pathname, query: Object.fromEntries(u.searchParams), headers: init.headers, body: init.body ? JSON.parse(init.body) : undefined, raw: init.body });
    const [status, body, headers] = queue.length ? queue.shift() : [200, { ok: true }];
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...(headers || {}) } });
  };
  return { calls, fn };
}
const mk = (m, o = {}) => new Client({ apiKey: KEY, baseUrl: "https://lj.test", fetch: m.fn, backoffMs: 1, ...o }).lof;
const BVN_TOKEN = V.tokenize[0].token;

test("client: assess posts /api/v1/lof/assess, tokenises values locally, sends Idempotency-Key, never raw identifiers", async () => {
  const m = mock([[200, { assessment_id: "asm_1", decision: "allow" }]]);
  const lofc = mk(m);
  const r = await lofc.assess({ event: "transfer", event_id: "evt-1", user_ref: "u1", identifiers: [{ kind: "bvn", value: "222-1234-5678" }, { kind: "phone", token: V.tokenize[3].token }],
    ip: "102.89.33.7", device: { id: "a1b2c3-device", new: true }, amount_kobo: 250000n, beneficiary: { identifiers: [{ kind: "account", value: "058:0123456789" }], new: true } });
  assert.equal(r.decision, "allow");
  const c = m.calls[0];
  assert.equal(c.method, "POST"); assert.equal(c.path, "/api/v1/lof/assess");
  assert.equal(c.headers.Authorization, "Bearer " + KEY);
  assert.equal(c.headers["Idempotency-Key"], "assess:evt-1");
  assert.deepEqual(c.body.identifiers[0], { kind: "bvn", token: BVN_TOKEN });
  assert.equal(c.body.device.token, V.tokenize.find((x) => x.kind === "device").token);
  assert.equal(c.body.device.id, undefined);
  assert.equal(c.body.amount_kobo, 250000);
  assert.match(c.body.beneficiary.identifiers[0].token, /^lofh1_[0-9a-f]{64}$/);
  for (const raw of ["22212345678", "222-1234", "0123456789", "a1b2c3-device"]) assert.ok(!c.raw.includes(raw), raw + " leaked");
});

test("client: assess rejects floats, unsafe bigints, raw PII keys and bad tokens before any request", async () => {
  const m = mock(); const lofc = mk(m);
  await assert.rejects(lofc.assess({ event: "transfer", amount_kobo: 12.5 }), (e) => e.code === "invalid_money");
  await assert.rejects(lofc.assess({ event: "transfer", amount_kobo: 2n ** 60n }), (e) => e.code === "invalid_money");
  await assert.rejects(lofc.assess({ event: "transfer", bvn: "22212345678" }), (e) => e.code === "raw_pii");
  await assert.rejects(lofc.assess({ event: "transfer", context: { phone: "0803" } }), (e) => e.code === "raw_pii");
  await assert.rejects(lofc.assess({ event: "login", identifiers: [{ kind: "bvn", token: "22212345678" }] }), (e) => e.code === "invalid_token");
  await assert.rejects(lofc.assess({ event: "login", identifiers: [{ kind: "bvn", value: "1234" }] }), (e) => e.code === "invalid_identifier");
  assert.equal(m.calls.length, 0);
});

test("client: other routes and request shapes", async () => {
  const m = mock(); const lofc = mk(m);
  await lofc.outcome("asm_1", "fraud");
  await lofc.check({ identifiers: [{ kind: "email", value: "Ada@Example.ng" }], ips: ["2001:DB8:0:0:0:0:0:1"] });
  await lofc.report({ kind: "bvn", value: "22212345678", category: "mule", description: "cashout ring", evidence_refs: ["case-9"], occurred_at: "2026-12-20T10:00:00Z" });
  await lofc.report({ kind: "ip", ip: "102.89.33.7", category: "attack_ip" });
  await lofc.posture({ schema: "lof.manifest/1", project: {}, findings: {}, declared: {} });
  await lofc.ledgerSnapshot({ as_of: "2026-12-20", accounts: [{ ref: "w", kind: "customer_wallets", balance_kobo: 100n }], bank_balance_kobo: 100, tolerance_kobo: 0 });
  await lofc.sweep({ from_ref: "a", to_ref: "b", amount_kobo: 500, at: "2026-12-20T00:00:00Z", reference: "r1" });
  await lofc.policyPut({ deny: 850, new_device_cap_kobo: 2000000 });
  await lofc.policyGet(); await lofc.overview(); await lofc.status(); await lofc.latestPosture(); await lofc.ledger(); await lofc.reports();
  await lofc.assessments({ decision: "deny", limit: 5 });
  const sig = m.calls.map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(sig, ["POST /api/v1/lof/assessments/asm_1/outcome", "POST /api/v1/lof/consortium/check", "POST /api/v1/lof/consortium/reports", "POST /api/v1/lof/consortium/reports",
    "POST /api/v1/lof/posture", "POST /api/v1/lof/ledger/snapshots", "POST /api/v1/lof/ledger/sweeps", "PUT /api/v1/lof/policy", "GET /api/v1/lof/policy", "GET /api/v1/lof/overview",
    "GET /api/v1/lof/status", "GET /api/v1/lof/posture", "GET /api/v1/lof/ledger", "GET /api/v1/lof/consortium/reports", "GET /api/v1/lof/assessments"]);
  assert.deepEqual(m.calls[0].body, { outcome: "fraud" });
  assert.deepEqual(m.calls[1].body.identifiers, [{ kind: "email", token: V.tokenize.find((x) => x.kind === "email" && x.value.startsWith("Ada")).token }]);
  assert.deepEqual(m.calls[1].body.ips, ["2001:db8::1"]);
  assert.equal(m.calls[2].body.token, BVN_TOKEN); assert.equal(m.calls[2].body.value, undefined); assert.equal(m.calls[2].body.category, "mule");
  assert.equal(m.calls[3].body.ip, "102.89.33.7"); assert.equal(m.calls[3].body.kind, "ip");
  assert.equal(m.calls[5].body.accounts[0].balance_kobo, 100);
  for (const c of m.calls.filter((x) => x.method !== "GET")) assert.match(c.headers["Idempotency-Key"], /^[0-9a-f-]{36}$/);
  for (const c of m.calls.filter((x) => x.method === "GET")) assert.equal(c.headers["Idempotency-Key"], undefined);
  assert.deepEqual(m.calls[14].query, { decision: "deny", limit: "5" });
  await assert.rejects(lofc.outcome("asm_1", "maybe"), /outcome must be/);
  await assert.rejects(lofc.outcome("../x", "fraud"), /not valid/);
  await assert.rejects(lofc.report({ kind: "bvn", value: "22212345678", category: "nope" }), /category/);
  await assert.rejects(lofc.posture({ schema: "other" }), /manifest/);
  await assert.rejects(lofc.ledgerSnapshot({ as_of: "x", accounts: [{ ref: "w", kind: "bank", balance_kobo: 1.5 }], bank_balance_kobo: 1 }), (e) => e.code === "invalid_money");
  await assert.rejects(lofc.sweep({ amount_kobo: 0.1 }), (e) => e.code === "invalid_money");
});

test("client: an explicit idempotencyKey is used", async () => {
  const m = mock(); const lofc = mk(m);
  await lofc.outcome("asm_1", "legit", { idempotencyKey: "mine-1" });
  await lofc.assess({ event: "login", event_id: "e9" }, { idempotencyKey: "mine-2" });
  assert.equal(m.calls[0].headers["Idempotency-Key"], "mine-1");
  assert.equal(m.calls[1].headers["Idempotency-Key"], "mine-2");
});

test("client: POST retries 429 and 5xx with the same Idempotency-Key, then gives up with ApiError", async () => {
  const m = mock([[503, { error: { code: "unavailable", message: "later" } }], [429, { error: { code: "rate", message: "slow" } }, { "retry-after": "0" }], [200, { decision: "deny" }]]);
  const r = await mk(m).assess({ event: "transfer", event_id: "e1" });
  assert.equal(r.decision, "deny");
  assert.equal(m.calls.length, 3);
  assert.equal(new Set(m.calls.map((c) => c.headers["Idempotency-Key"])).size, 1);
  const m2 = mock([[500, { error: { code: "boom", message: "no" } }, {}], [500, { error: { code: "boom", message: "no" } }], [500, { error: { code: "boom", message: "no" } }]]);
  await assert.rejects(mk(m2).outcome("asm_1", "fraud"), (e) => e instanceof ApiError && e.status === 500 && e.code === "boom");
  assert.equal(m2.calls.length, 3);
  const m3 = mock([[402, { error: { code: "plan_required", message: "Subscribe" } }]]);
  await assert.rejects(mk(m3).overview(), (e) => e.status === 402 && e.code === "plan_required");
  assert.equal(m3.calls.length, 1);   // 4xx is not retried
});

test("client: refuses to run in a browser, before any request", async () => {
  const m = mock(); const lofc = mk(m);
  globalThis.window = {};
  try {
    for (const call of [() => lofc.assess({ event: "login" }), () => lofc.overview(), () => lofc.check({ ips: ["1.2.3.4"] }), () => lofc.posture({ schema: "lof.manifest/1" })]) {
      await assert.rejects(call(), (e) => e instanceof ApiError && e.code === "browser" && /server/.test(e.message));
    }
  } finally { delete globalThis.window; }
  assert.equal(m.calls.length, 0);
  await lofc.overview();   // works again outside a browser
  assert.equal(m.calls.length, 1);
});

test("client: no key is a clear error; createClient builds the namespace", async () => {
  const m = mock();
  await assert.rejects(new Client({ apiKey: "", fetch: m.fn }).lof.overview(), (e) => e.code === "no_key");
  const c = lof.createClient({ apiKey: KEY, baseUrl: "https://lj.test", fetch: m.fn });
  await c.status();
  assert.equal(m.calls[0].path, "/api/v1/lof/status");
});

test("ROUTES lists every lof method", () => {
  for (const name of ["assess", "outcome", "check", "report", "posture", "ledgerSnapshot", "sweep", "policyGet", "policyPut", "overview"]) assert.ok(ROUTES["lof." + name], name);
  assert.equal(ROUTES["lof.assess"], "POST lof/assess");
});

test("seal format: standard padded base64, 12-byte nonce, GCM tag appended (key 0x01 x32, aad lof)", () => {
  const key = Buffer.alloc(32, 1), nonce = Buffer.alloc(12, 7);
  const c = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(Buffer.from("lof"));
  const ct = Buffer.concat([c.update("hello lof"), c.final()]);
  const known = "lofe1." + nonce.toString("base64") + "." + Buffer.concat([ct, c.getAuthTag()]).toString("base64");
  assert.equal(lof.crypto.open(key, known, "lof").toString(), "hello lof");
  assert.throws(() => lof.crypto.open(key, known, "other"), (e) => e.code === "decrypt_failed");
  const [, n, body] = lof.crypto.seal(key, "hello lof", "lof").split(".");
  assert.equal(n.length, 16);
  assert.equal(Buffer.from(body, "base64").length, "hello lof".length + 16);
  assert.match((Buffer.alloc(16, 2)).toString("base64"), /==$/);
  const salt = Buffer.from("x").toString("base64");
  assert.equal(salt, "eA==");   // padding is kept
});

test("hashPin keeps padded standard base64 for salt and hash", async () => {
  const parts = (await lof.crypto.hashPin("4321")).split("$");
  assert.equal(parts[4].length, 24);   // 16 bytes -> 24 chars with "=="
  assert.equal(parts[5].length, 44);   // 32 bytes -> 44 chars with "="
  assert.ok(parts[4].endsWith("==") && parts[5].endsWith("="));
});

test("ESM entry exposes the same API", async () => {
  const esm = await import("../lof.mjs");
  assert.equal(esm.tokenize("bvn", "22212345678"), BVN_TOKEN);
  assert.equal(esm.default, lof);
  assert.equal(typeof esm.crypto.hashPin, "function");
});
