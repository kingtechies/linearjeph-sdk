const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const lof = require("../lof.cjs");

const HS = "x".repeat(32) + "-test-secret";
const NOW = 1_800_000_000;
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const code = (c) => (e) => e instanceof lof.LofError && e.code === c;

// ---------------------------------------------------------------------------------------------- JWT
test("jwt: sign and verify round trip for HS256, RS256, ES256 and EdDSA", () => {
  const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }), ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), ed = crypto.generateKeyPairSync("ed25519");
  const cases = [["HS256", HS, HS], ["RS256", rsa.privateKey, rsa.publicKey], ["ES256", ec.privateKey, ec.publicKey], ["EdDSA", ed.privateKey, ed.publicKey]];
  for (const [alg, priv, pub] of cases) {
    const t = lof.jwt.sign({ sub: "u1" }, priv, { alg, expiresIn: 60, now: NOW });
    const r = lof.jwt.verify(t, pub, { algorithms: [alg], now: NOW + 1 });
    assert.equal(r.payload.sub, "u1"); assert.equal(r.alg, alg);
  }
});

test("jwt: algorithms allowlist is mandatory and none is never accepted", () => {
  const t = lof.jwt.sign({ sub: "u" }, HS, { expiresIn: 60, now: NOW });
  assert.throws(() => lof.jwt.verify(t, HS, {}), code("jwt_options"));
  assert.throws(() => lof.jwt.verify(t, HS, { algorithms: [] }), code("jwt_options"));
  assert.throws(() => lof.jwt.verify(t, HS, { algorithms: ["none"] }), code("jwt_options"));
  assert.throws(() => lof.jwt.verify(t, HS, { algorithms: ["HS512"] }), code("jwt_options"));
  const none = b64({ alg: "none" }) + "." + b64({ exp: NOW + 60 }) + ".";
  assert.throws(() => lof.jwt.verify(none, HS, { algorithms: ["HS256"], now: NOW }), code("jwt_alg_not_allowed"));
});

test("jwt: a public key can never act as an HMAC secret (alg confusion)", () => {
  const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = rsa.publicKey.export({ type: "spki", format: "pem" });
  const h = b64({ alg: "HS256", typ: "JWT" }), p = b64({ exp: NOW + 60 });
  const forged = h + "." + p + "." + crypto.createHmac("sha256", pem).update(h + "." + p).digest("base64url");
  assert.throws(() => lof.jwt.verify(forged, rsa.publicKey, { algorithms: ["RS256", "HS256"], now: NOW }), code("jwt_key_mismatch"));
  // a PEM *string* is an HMAC secret, so RS256 with a string key is refused too
  const good = lof.jwt.sign({ sub: "u" }, rsa.privateKey, { expiresIn: 60, now: NOW });
  assert.throws(() => lof.jwt.verify(good, pem, { algorithms: ["RS256"], now: NOW }), code("jwt_key_mismatch"));
});

test("jwt: weak keys, crit, b64:false, oversize and malformed tokens are rejected", () => {
  assert.throws(() => lof.jwt.sign({ a: 1 }, "short", {}), code("jwt_weak_key"));
  const h = b64({ alg: "HS256", crit: ["x"], x: 1 }), p = b64({ exp: NOW + 60 });
  const mac = (h2, p2) => crypto.createHmac("sha256", HS).update(h2 + "." + p2).digest("base64url");
  assert.throws(() => lof.jwt.verify(h + "." + p + "." + mac(h, p), HS, { algorithms: ["HS256"], now: NOW }), code("jwt_crit"));
  const h2 = b64({ alg: "HS256", b64: false });
  assert.throws(() => lof.jwt.verify(h2 + "." + p + "." + mac(h2, p), HS, { algorithms: ["HS256"], now: NOW }), code("jwt_crit"));
  assert.throws(() => lof.jwt.verify("a".repeat(9000), HS, { algorithms: ["HS256"] }), code("jwt_too_large"));
  assert.throws(() => lof.jwt.verify("a.b", HS, { algorithms: ["HS256"] }), code("jwt_malformed"));
  assert.throws(() => lof.jwt.verify("a.b.c.d", HS, { algorithms: ["HS256"] }), code("jwt_malformed"));
  assert.throws(() => lof.jwt.verify("!!.@@.##", HS, { algorithms: ["HS256"] }), code("jwt_malformed"));
  assert.throws(() => lof.jwt.verify(null, HS, { algorithms: ["HS256"] }), code("jwt_malformed"));
});

test("jwt: time claims, leeway cap, issuer, audience and maxAge", () => {
  const t = lof.jwt.sign({ aud: ["a", "b"] }, HS, { expiresIn: 60, notBefore: 10, issuer: "iss1", now: NOW });
  const o = { algorithms: ["HS256"] };
  assert.throws(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 5 }), code("jwt_not_yet_valid"));
  assert.doesNotThrow(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 5, leeway: 10 }));
  assert.throws(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 20, leeway: 61 }), code("jwt_options"));
  assert.throws(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 61 }), code("jwt_expired"));
  assert.doesNotThrow(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 20, issuer: ["iss1", "iss2"], audience: "b" }));
  assert.throws(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 20, audience: "zzz" }), code("jwt_claim"));
  assert.throws(() => lof.jwt.verify(t, HS, { ...o, now: NOW + 40, maxAge: 30 }), code("jwt_max_age"));
  const future = lof.jwt.sign({}, HS, { expiresIn: 600, now: NOW + 500 });
  assert.throws(() => lof.jwt.verify(future, HS, { ...o, now: NOW }), code("jwt_not_yet_valid"));
  const noexp = lof.jwt.sign({}, HS, { now: NOW });
  assert.throws(() => lof.jwt.verify(noexp, HS, { ...o, now: NOW }), code("jwt_claim"));
  assert.doesNotThrow(() => lof.jwt.verify(noexp, HS, { ...o, now: NOW, requireExp: false }));
});

test("jwt: kid rotation picks the right key and fails closed", () => {
  const k1 = "1".repeat(40), k2 = "2".repeat(40);
  const t2 = lof.jwt.sign({ s: 1 }, k2, { kid: "k2", expiresIn: 60, now: NOW });
  const o = { algorithms: ["HS256"], now: NOW };
  assert.equal(lof.jwt.verify(t2, { k1, k2 }, o).kid, "k2");
  assert.equal(lof.jwt.verify(t2, [{ kid: "k1", key: k1 }, { kid: "k2", key: k2 }], o).payload.s, 1);
  assert.throws(() => lof.jwt.verify(t2, { k1 }, o), code("jwt_unknown_kid"));
  const nokid = lof.jwt.sign({ s: 1 }, k1, { expiresIn: 60, now: NOW });
  assert.throws(() => lof.jwt.verify(nokid, { k1, k2 }, o), code("jwt_unknown_kid"));
  assert.throws(() => lof.jwt.verify(t2, { k1: k2 }, { ...o }), code("jwt_unknown_kid"), "k2-signed token under another kid label");
});

test("jwt: a JWK public key and a pinned key alg work", () => {
  const ed = crypto.generateKeyPairSync("ed25519");
  const t = lof.jwt.sign({ s: 1 }, ed.privateKey, { kid: "e1", expiresIn: 60, now: NOW });
  const jwk = { ...ed.publicKey.export({ format: "jwk" }), kid: "e1" };
  assert.equal(lof.jwt.verify(t, jwk, { algorithms: ["EdDSA"], now: NOW }).kid, "e1");
  assert.throws(() => lof.jwt.verify(t, [{ kid: "e1", key: ed.publicKey, alg: "ES256" }], { algorithms: ["EdDSA"], now: NOW }), code("jwt_key_mismatch"));
});

// ---------------------------------------------------------------------------------------------- session / cookie
test("session: sign, verify, expiry, tamper and secret rotation", () => {
  const s1 = "s".repeat(40), s2 = "t".repeat(40);
  const tok = lof.session.sign("abc", s1, 60, { now: NOW });
  assert.equal(lof.session.verify(tok, s1, { now: NOW + 59 }).value, "abc");
  assert.throws(() => lof.session.verify(tok, s1, { now: NOW + 60 }), code("session_expired"));
  assert.throws(() => lof.session.verify(tok.replace("lofs1.", "lofs1.A"), s1, { now: NOW }), code("session_invalid"));
  assert.throws(() => lof.session.verify(tok, s2, { now: NOW }), code("session_invalid"));
  assert.equal(lof.session.verify(tok, [s2, s1], { now: NOW }).value, "abc");
  assert.throws(() => lof.session.sign("abc", "short", 60), code("weak_secret"));
  assert.throws(() => lof.session.sign("", s1, 60), code("invalid"));
  assert.throws(() => lof.session.verify("garbage", s1), code("session_invalid"));
});

test("cookie: __Host- rules, defaults and injection refusal", () => {
  const c = lof.cookie.build("sid", "a b;c", { hostPrefix: true, maxAge: 60 });
  assert.match(c, /^__Host-sid=a%20b%3Bc; Max-Age=60; Path=\/; Secure; HttpOnly; SameSite=Lax$/);
  assert.throws(() => lof.cookie.build("sid", "v", { hostPrefix: true, domain: "example.ng" }), code("invalid_cookie"));
  assert.throws(() => lof.cookie.build("sid", "v", { hostPrefix: true, path: "/app" }), code("invalid_cookie"));
  assert.throws(() => lof.cookie.build("sid", "v", { hostPrefix: true, secure: false }), code("invalid_cookie"));
  assert.throws(() => lof.cookie.build("sid", "v", { sameSite: "None", secure: false }), code("invalid_cookie"));
  assert.throws(() => lof.cookie.build("bad name", "v"), code("invalid_cookie"));
  assert.throws(() => lof.cookie.build("sid", "v", { path: "/;evil" }), code("invalid_cookie"));
  assert.match(lof.cookie.build("sid", "v", { sameSite: "strict" }), /SameSite=Strict/);
  assert.match(lof.cookie.clear("sid"), /Max-Age=0/);
  assert.deepEqual({ ...lof.cookie.parse("a=1; b=%20x; a=2; junk") }, { a: "1", b: " x" });
});

// ---------------------------------------------------------------------------------------------- refresh rotation
test("refresh: rotation issues a new token and the old one is single use", async () => {
  const store = lof.refresh.memoryStore();
  const a = await lof.refresh.issue("fam1", store, { now: NOW });
  const b = await lof.refresh.rotate(a.token, store, { now: NOW + 10 });
  assert.notEqual(a.token, b.token); assert.equal(b.family, "fam1");
  const c = await lof.refresh.rotate(b.token, store, { now: NOW + 20 });
  assert.equal(c.family, "fam1");
});

test("refresh: reuse of a rotated token revokes the whole family", async () => {
  const store = lof.refresh.memoryStore();
  const a = await lof.refresh.issue("fam2", store, { now: NOW });
  const b = await lof.refresh.rotate(a.token, store, { now: NOW + 1 });
  await assert.rejects(lof.refresh.rotate(a.token, store, { now: NOW + 2 }), code("refresh_reuse"));
  await assert.rejects(lof.refresh.rotate(b.token, store, { now: NOW + 3 }), code("refresh_revoked"), "descendant dies with the family");
});

test("refresh: expired, unknown, malformed and explicit revoke", async () => {
  const store = lof.refresh.memoryStore();
  const a = await lof.refresh.issue("fam3", store, { now: NOW, ttl: 5 });
  await assert.rejects(lof.refresh.rotate(a.token, store, { now: NOW + 5 }), code("refresh_expired"));
  await assert.rejects(lof.refresh.rotate("lofrt1.AAAA.BBBB", store), code("refresh_invalid"));
  await assert.rejects(lof.refresh.rotate("nope", store), code("refresh_invalid"));
  const b = await lof.refresh.issue("fam4", store, { now: NOW });
  await lof.refresh.revoke("fam4", store);
  await assert.rejects(lof.refresh.rotate(b.token, store, { now: NOW }), code("refresh_revoked"));
  await assert.rejects(lof.refresh.issue("bad family!", store), code("invalid"));
});

test("refresh: concurrent use of one token yields exactly one winner", async () => {
  const store = lof.refresh.memoryStore();
  const a = await lof.refresh.issue("fam5", store, { now: NOW });
  const r = await Promise.allSettled([lof.refresh.rotate(a.token, store, { now: NOW }), lof.refresh.rotate(a.token, store, { now: NOW })]);
  assert.equal(r.filter((x) => x.status === "fulfilled").length, 1);
});

// ---------------------------------------------------------------------------------------------- csrf / nonce / signing
test("csrf: bound to the session, double submit and bad input", () => {
  const sec = "c".repeat(40);
  const t = lof.csrf.issue("sess1", sec);
  assert.equal(lof.csrf.verify(t, "sess1", sec), true);
  assert.equal(lof.csrf.verify(t, "sess2", sec), false);
  assert.equal(lof.csrf.verify(t, "sess1", "d".repeat(40)), false);
  assert.equal(lof.csrf.verify("nodot", "sess1", sec), false);
  assert.equal(lof.csrf.verify(t + ".x", "sess1", sec), false);
  assert.equal(lof.csrf.verify(undefined, "sess1", sec), false);
  assert.equal(lof.csrf.check(t, t, "sess1", sec), true);
  assert.equal(lof.csrf.check(t, lof.csrf.issue("sess1", sec), "sess1", sec), false, "cookie and header must match");
  assert.notEqual(lof.csrf.issue("sess1", sec), t, "random nonce");
});

test("nonce: replay is refused until the ttl passes", async () => {
  const store = lof.nonce.memoryStore();
  assert.equal(await lof.nonce.check(store, "n1", 300), true);
  assert.equal(await lof.nonce.check(store, "n1", 300), false);
  assert.equal(await lof.nonce.check(store, "n2", 300), true);
  await assert.rejects(lof.nonce.check(store, "", 300), code("invalid"));
  const short = lof.nonce.memoryStore();
  await lof.nonce.check(short, "x", 0.01);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(await lof.nonce.check(short, "x", 1), true);
});

test("nonce: store stays bounded", async () => {
  const store = lof.nonce.memoryStore({ max: 50 });
  for (let i = 0; i < 500; i++) await lof.nonce.check(store, "n" + i, 300);
  assert.ok(store._size() <= 50);
});

test("signRequest: signs method, path with query, body hash and time; detects tamper, skew and replay", async () => {
  const sec = "r".repeat(40);
  const h = lof.signRequest.sign({ method: "post", path: "/v1/pay?x=1", body: { a: 1 }, secret: sec, now: NOW });
  const base = { method: "POST", path: "/v1/pay?x=1", body: JSON.stringify({ a: 1 }), header: h, secret: sec, now: NOW + 5 };
  assert.equal(await lof.signRequest.verify(base), true);
  assert.equal(await lof.signRequest.verify({ ...base, path: "/v1/pay?x=2" }), false);
  assert.equal(await lof.signRequest.verify({ ...base, method: "PUT" }), false);
  assert.equal(await lof.signRequest.verify({ ...base, body: "{}" }), false);
  assert.equal(await lof.signRequest.verify({ ...base, now: NOW + 400 }), false);
  assert.equal(await lof.signRequest.verify({ ...base, header: "garbage" }), false);
  assert.equal(await lof.signRequest.verify({ ...base, secret: "z".repeat(40) }), false);
  const replay = lof.nonce.memoryStore();
  assert.equal(await lof.signRequest.verify({ ...base, replay }), true);
  assert.equal(await lof.signRequest.verify({ ...base, replay }), false, "second use is a replay");
  assert.throws(() => lof.signRequest.sign({ method: "GET", path: "nope", secret: sec }), code("invalid"));
});
