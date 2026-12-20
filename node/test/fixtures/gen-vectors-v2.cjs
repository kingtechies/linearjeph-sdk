"use strict";
/**
 * Generates docs/lof/vectors-v2.json from the Node implementation. Run: node test/fixtures/gen-vectors-v2.cjs > ../../docs/lof/vectors-v2.json
 * Everything except the RS256 and ES256 tokens is deterministic (Ed25519 key from a fixed seed, fixed nonces and times).
 * docs/lof/vectors-v2-check.py recomputes every vector independently in Python.
 */
const crypto = require("node:crypto");
const lof = require("../../lof.cjs");

const T0 = 1_800_000_000;
const HS = "lof-test-hs256-secret-0123456789abcdef";            // 38 bytes, test only
const seed = Buffer.from("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "hex");
const edPriv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const edPub = crypto.createPublicKey(edPriv);
const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pem = (k) => k.export({ type: "spki", format: "pem" }).trim();
const rsaPem = pem(rsa.publicKey), edPem = pem(edPub), ecPem = pem(ec.publicKey);

const claims = { iss: "https://auth.example.ng", aud: "payments", sub: "user_1", scope: "transfer" };
const opts = { algorithms: ["HS256"], issuer: "https://auth.example.ng", audience: "payments", now: T0 + 60 };
const jwtCases = [];
const add = (name, token, key, o, expect) => jwtCases.push({ name, token, key, options: { algorithms: o.algorithms, issuer: o.issuer, audience: o.audience, now: o.now, leeway: o.leeway, max_age: o.maxAge }, expect });
const hsTok = lof.jwt.sign(claims, HS, { expiresIn: 300, now: T0, kid: "k1" });
const ok = (p) => ({ ok: true, payload: p });
const no = (code) => ({ ok: false, code });
const hsKey = { type: "hmac", value: HS };
add("hs256 valid", hsTok, hsKey, opts, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("hs256 expired", hsTok, hsKey, { ...opts, now: T0 + 301 }, no("jwt_expired"));
add("hs256 expired but inside leeway", hsTok, hsKey, { ...opts, now: T0 + 330, leeway: 60 }, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("hs256 wrong audience", hsTok, hsKey, { ...opts, audience: "other" }, no("jwt_claim"));
add("hs256 wrong issuer", hsTok, hsKey, { ...opts, issuer: "https://evil.example" }, no("jwt_claim"));
add("hs256 max_age exceeded", hsTok, hsKey, { ...opts, now: T0 + 200, maxAge: 100 }, no("jwt_max_age"));
add("hs256 wrong secret", hsTok, { type: "hmac", value: "another-secret-another-secret-123456" }, opts, no("jwt_bad_signature"));
add("hs256 tampered payload", hsTok.split(".")[0] + "." + Buffer.from(JSON.stringify({ ...claims, sub: "admin", iat: T0, exp: T0 + 300 })).toString("base64url") + "." + hsTok.split(".")[2], hsKey, opts, no("jwt_bad_signature"));
add("hs256 not in allowlist", hsTok, hsKey, { ...opts, algorithms: ["EdDSA"] }, no("jwt_alg_not_allowed"));
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
add("alg none rejected", b64({ alg: "none", typ: "JWT" }) + "." + b64({ ...claims, exp: T0 + 300 }) + ".", hsKey, opts, no("jwt_alg_not_allowed"));
add("alg None rejected (case)", b64({ alg: "None", typ: "JWT" }) + "." + b64({ ...claims, exp: T0 + 300 }) + ".", hsKey, { ...opts, algorithms: ["HS256"] }, no("jwt_alg_not_allowed"));
{ const h = b64({ alg: "HS256", typ: "JWT", crit: ["exp"] }), p = b64({ ...claims, exp: T0 + 300 }); add("crit header rejected", h + "." + p + "." + crypto.createHmac("sha256", HS).update(h + "." + p).digest("base64url"), hsKey, opts, no("jwt_crit")); }
add("oversized token rejected", hsTok + "A".repeat(9000), hsKey, opts, no("jwt_too_large"));
add("no exp rejected", lof.jwt.sign({ sub: "x" }, HS, { now: T0 }), hsKey, { ...opts, issuer: undefined, audience: undefined }, no("jwt_claim"));
{ // alg/key confusion: HS256 token signed with the RSA public PEM text as the HMAC secret, verifier configured with that public key
  const h = b64({ alg: "HS256", typ: "JWT" }), p = b64({ ...claims, exp: T0 + 300 });
  const t = h + "." + p + "." + crypto.createHmac("sha256", rsaPem).update(h + "." + p).digest("base64url");
  add("alg confusion HS256 with RSA public key", t, { type: "public_pem", pem: rsaPem }, { ...opts, algorithms: ["RS256", "HS256"] }, no("jwt_key_mismatch"));
}
add("eddsa valid", lof.jwt.sign(claims, edPriv, { expiresIn: 300, now: T0 }), { type: "public_pem", pem: edPem }, { ...opts, algorithms: ["EdDSA"] }, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("eddsa token against hmac key rejected", lof.jwt.sign(claims, edPriv, { expiresIn: 300, now: T0 }), hsKey, { ...opts, algorithms: ["EdDSA"] }, no("jwt_key_mismatch"));
add("rs256 valid", lof.jwt.sign(claims, rsa.privateKey, { expiresIn: 300, now: T0 }), { type: "public_pem", pem: rsaPem }, { ...opts, algorithms: ["RS256"] }, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("es256 valid", lof.jwt.sign(claims, ec.privateKey, { expiresIn: 300, now: T0 }), { type: "public_pem", pem: ecPem }, { ...opts, algorithms: ["ES256"] }, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("kid selects key", lof.jwt.sign(claims, HS, { expiresIn: 300, now: T0, kid: "k2" }), { type: "hmac_map", keys: { k1: "first-secret-first-secret-first-123456", k2: HS } }, opts, ok({ ...claims, iat: T0, exp: T0 + 300 }));
add("unknown kid rejected", lof.jwt.sign(claims, HS, { expiresIn: 300, now: T0, kid: "zz" }), { type: "hmac_map", keys: { k1: HS } }, opts, no("jwt_unknown_kid"));

const sessionSecret = "lof-session-secret-0123456789abcdef-xyz";
const sessTok = lof.session.sign("sess_8f3a", sessionSecret, 3600, { now: T0 });
const csrfSecret = "lof-csrf-secret-0123456789abcdef-abcdef";
const csrfTok = lof.csrf.issue("sess_8f3a", csrfSecret, { nonce: "AAAAAAAAAAAAAAAAAAAAAAAA" });
const rsSecret = "lof-request-signing-secret-0123456789";
const rsBody = '{"amount_kobo":250000,"to":"0123456789"}';
const bundleKey = "lofbk_" + Buffer.from("lof-bundle-key-test-vector-0123456789").toString("base64url").slice(0, 43).padEnd(43, "A");
const bundle = {
  version: 42, issued_at: T0,
  routes: [{ id: "r1", pattern: "/api/transfers/*", methods: ["POST"], rules: { block_tor: true, rate: { per_ip: 10, window_s: 60 }, max_body_kb: 64, waf: "block", assess_event: "transfer" } },
    { id: "r2", pattern: "/ünïcode/**", methods: [], rules: { country_deny: ["KP"] } }],
  bans: [{ id: "b1", kind: "ip", value: "203.0.113.9", scope: null, action: "block", expires_at: null }],
  allow: [], intel: { tor_cidrs: ["198.51.100.0/24"], datacenter_cidrs_compact: [], indicators: [] },
};
const signedBundle = { ...bundle, signature: lof.bundle.sign(bundle, bundleKey) };

const ev = [];
let prev = null;
for (const f of [
  { at: "2026-12-20T10:00:00Z", actor: "Adébáyọ̀", action: "limit.change", target: "acct_1", data: { from_kobo: 100000, to_kobo: 500000, note: "KYC tier 2 ✓" } },
  { at: "2026-12-20T10:05:00Z", actor: "ops@example.ng", action: "pnd.remove", target: "acct_2", data: {} },
  { at: "2026-12-20T10:09:30Z", actor: "ops@example.ng", action: "login", target: "staff_7", data: { ok: true, tags: ["a", "b"], nested: { z: 1, a: 2 } } },
]) { prev = lof.auditChain.next(prev, f); ev.push(prev); }
const tamper = JSON.parse(JSON.stringify(ev)); tamper[1].actor = "mallory@example.ng";
const gap = [ev[0], ev[2]];

const out = {
  version: "lof-vectors/2",
  note: "Generated by packages/sdk-node/test/fixtures/gen-vectors-v2.cjs and cross-checked by docs/lof/vectors-v2-check.py. Test keys only.",
  canonical_json: [
    { input: { b: 1, a: [3, { y: 1, x: 2 }], c: "x" }, canonical: '{"a":[3,{"x":2,"y":1}],"b":1,"c":"x"}' },
    { input: { actor: "Adébáyọ̀", city: "Ìbàdàn", e: "😀" }, canonical: '{"actor":"Adébáyọ̀","city":"Ìbàdàn","e":"😀"}' },
    { input: { "😀": 1, "￿": 2, a: 3 }, canonical: '{"a":3,"￿":2,"😀":1}', note: "keys sort by code point, not UTF-16 unit" },
    { input: { s: 'quote " back \\ nl \n tab \t ctl \u0001 del \u007f' }, canonical: '{"s":"quote \\" back \\\\ nl \\n tab \\t ctl \\u0001 del \u007f"}' },
    { input: { n: -5, z: 0, big: 9007199254740991, t: true, f: false, nul: null, e: [], o: {} }, canonical: '{"big":9007199254740991,"e":[],"f":false,"n":-5,"nul":null,"o":{},"t":true,"z":0}' },
  ].map((c) => { const got = lof.bundle.canonical(c.input); if (got !== c.canonical) throw new Error("canonical mismatch " + got); return c; }),
  canonical_json_invalid: [{ note: "floats are refused (integers only)", input_json: '{"a":1.5}' }],
  jwt: { secret_hs256: HS, now: T0, cases: jwtCases },
  session: {
    secret: sessionSecret,
    cases: [
      { value: "sess_8f3a", now: T0, ttl: 3600, token: sessTok, verify_at: T0 + 10, expect: { ok: true, value: "sess_8f3a", iat: T0, exp: T0 + 3600 } },
      { value: "sess_8f3a", token: sessTok, verify_at: T0 + 3600, expect: { ok: false } },
      { value: "sess_8f3a", token: sessTok.slice(0, -2) + (sessTok.endsWith("AA") ? "BB" : "AA"), verify_at: T0 + 10, expect: { ok: false } },
    ],
  },
  csrf: { secret: csrfSecret, cases: [
    { session_id: "sess_8f3a", nonce: "AAAAAAAAAAAAAAAAAAAAAAAA", token: csrfTok, verify_session_id: "sess_8f3a", valid: true },
    { session_id: "sess_8f3a", nonce: "AAAAAAAAAAAAAAAAAAAAAAAA", token: csrfTok, verify_session_id: "sess_other", valid: false },
  ] },
  request_signing: { secret: rsSecret, cases: [
    { method: "post", path: "/v1/transfers?dry=1", body: rsBody, t: T0, header: lof.signRequest.sign({ method: "post", path: "/v1/transfers?dry=1", body: rsBody, secret: rsSecret, now: T0 }), verify_at: T0 + 30, valid: true },
    { method: "POST", path: "/v1/transfers?dry=1", body: rsBody.replace("250000", "999999"), t: T0, header: lof.signRequest.sign({ method: "POST", path: "/v1/transfers?dry=1", body: rsBody, secret: rsSecret, now: T0 }), verify_at: T0 + 30, valid: false },
    { method: "POST", path: "/v1/transfers?dry=1", body: rsBody, t: T0, header: lof.signRequest.sign({ method: "POST", path: "/v1/transfers?dry=1", body: rsBody, secret: rsSecret, now: T0 }), verify_at: T0 + 301, valid: false, note: "outside 300 s tolerance" },
    { method: "GET", path: "/v1/balance", body: "", t: T0, header: lof.signRequest.sign({ method: "GET", path: "/v1/balance", body: "", secret: rsSecret, now: T0 }), verify_at: T0, valid: true },
  ] },
  bundle: { key: bundleKey, bundle: signedBundle, canonical: lof.bundle.canonical(bundle), tampered_valid: false },
  audit_chain: { genesis: "0".repeat(64), events: ev, head_hash: ev[2].hash, tampered_events: tamper, tampered_first_bad_seq: 2, gap_events: gap, gap_first_bad_seq: 3 },
  glob: [
    ["/api/transfers/*", "/api/transfers/123", true], ["/api/transfers/*", "/api/transfers", false], ["/api/transfers/*", "/api/transfers/1/2", false],
    ["/api/transfers/*", "/api/transfers/", false], ["/api/**", "/api", true], ["/api/**", "/api/", true], ["/api/**", "/api/a/b/c", true], ["/api/**", "/apix", false],
    ["/api/transfers/*", "/API/Transfers/9", true], ["/api/transfers/*", "/api/transfers/9/", true], ["/api/transfers/*", "/api//transfers/9", true],
    ["/api/transfers/*", "/api/x/../transfers/9", true], ["/api/transfers/*", "/api/transfers/9?x=/y", true], ["/api/transfers/*", "/api/transfers/%2e%2e", false],
    ["/files/*.png", "/files/a.png", true], ["/files/*.png", "/files/a/b.png", false], ["/*", "/", false], ["/*", "/x", true], ["/a/*/c", "/a/b/c", true], ["/a/*/c", "/a/c", false],
  ].map(([pattern, path, match]) => ({ pattern, path, match })),
};
for (const g of out.glob) if (lof.bundle.globMatch(g.pattern, g.path) !== g.match) throw new Error("glob vector disagrees: " + g.pattern + " " + g.path);
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
