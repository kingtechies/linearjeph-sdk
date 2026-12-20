"use strict";
/**
 * JWT verify and sign (HS256, RS256, ES256, EdDSA) over node:crypto. Contract: docs/lof/CONTRACT-v2.md section J.
 *
 * Hardening:
 *  - the caller MUST pass an `algorithms` allowlist; `none` is never accepted, whatever the allowlist says;
 *  - the key decides what an algorithm may be: a string/Buffer is an HMAC secret and can only verify HS256, a KeyObject must
 *    match the algorithm (RSA for RS256, P-256 for ES256, Ed25519 for EdDSA). A public key used as an HMAC secret is rejected;
 *  - `crit`, `b64:false`, oversized tokens, non-canonical base64url and duplicate-looking structures are rejected;
 *  - `kid` selects the key; an unknown `kid` fails closed; multiple keys without a `kid` fails closed.
 */
const crypto = require("node:crypto");
const { bad, b64u, unb64u, safeEqual, nowS } = require("./util.cjs");

const ALGS = ["HS256", "RS256", "ES256", "EdDSA"];
const DEFAULT_MAX_BYTES = 8192;
const MAX_LEEWAY_S = 60;
const MIN_HS_KEY_BYTES = 32;

function toKeyEntry(k, kidHint) {
  let kid = kidHint, key = k, alg;
  if (k && typeof k === "object" && !(k instanceof crypto.KeyObject) && !Buffer.isBuffer(k) && !(k instanceof Uint8Array) && "key" in k) {
    kid = k.kid !== undefined ? k.kid : kidHint; key = k.key; alg = k.alg;
  }
  if (typeof key === "object" && key !== null && !(key instanceof crypto.KeyObject) && !Buffer.isBuffer(key) && !(key instanceof Uint8Array) && key.kty) {
    key = key.d !== undefined ? crypto.createPrivateKey({ key, format: "jwk" }) : crypto.createPublicKey({ key, format: "jwk" });
    if (kid === undefined && k.kid) kid = k.kid;
  }
  if (typeof key === "string") key = Buffer.from(key, "utf8");
  else if (key instanceof Uint8Array && !Buffer.isBuffer(key)) key = Buffer.from(key);
  if (!(Buffer.isBuffer(key) || key instanceof crypto.KeyObject)) throw bad("jwt_key", "key must be a string, Buffer, KeyObject or JWK");
  return { kid: kid === undefined ? undefined : String(kid), key, alg };
}

/** keys: one key, an array of keys or `{kid, key}` entries, or an object map `{ kid: key }`. */
function entries(keys) {
  if (keys === undefined || keys === null) throw bad("jwt_key", "no key supplied");
  if (Array.isArray(keys)) return keys.map((k) => toKeyEntry(k));
  if (typeof keys === "object" && !(keys instanceof crypto.KeyObject) && !Buffer.isBuffer(keys) && !(keys instanceof Uint8Array) && !keys.kty && !("key" in keys)) {
    return Object.entries(keys).map(([kid, k]) => toKeyEntry(k, kid));
  }
  return [toKeyEntry(keys)];
}

/** Throws unless `key` may be used with `alg`. Returns the usable key material. */
function checkKey(alg, key) {
  if (alg === "HS256") {
    if (key instanceof crypto.KeyObject) {
      if (key.type !== "secret") throw bad("jwt_key_mismatch", "HS256 needs a secret key, not an asymmetric key");
      if (key.symmetricKeySize < MIN_HS_KEY_BYTES) throw bad("jwt_weak_key", "HS256 key must be at least 32 bytes");
      return key;
    }
    if (key.length < MIN_HS_KEY_BYTES) throw bad("jwt_weak_key", "HS256 key must be at least 32 bytes");
    return key;
  }
  if (!(key instanceof crypto.KeyObject) || key.type === "secret") throw bad("jwt_key_mismatch", alg + " needs a public or private KeyObject; a string or secret key cannot verify it");
  const t = key.asymmetricKeyType;
  if (alg === "RS256") {
    if (t !== "rsa") throw bad("jwt_key_mismatch", "RS256 needs an RSA key");
    if ((key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength || 0) < 2048) throw bad("jwt_weak_key", "RSA key must be at least 2048 bits");
  } else if (alg === "ES256") {
    if (t !== "ec" || !key.asymmetricKeyDetails || key.asymmetricKeyDetails.namedCurve !== "prime256v1") throw bad("jwt_key_mismatch", "ES256 needs a P-256 key");
  } else if (alg === "EdDSA") {
    if (t !== "ed25519") throw bad("jwt_key_mismatch", "EdDSA needs an Ed25519 key");
  }
  return key;
}

function signBytes(alg, data, key) {
  checkKey(alg, key);
  switch (alg) {
    case "HS256": return crypto.createHmac("sha256", key).update(data).digest();
    case "RS256": return crypto.sign("sha256", data, key);
    case "ES256": return crypto.sign("sha256", data, { key, dsaEncoding: "ieee-p1363" });
    case "EdDSA": return crypto.sign(null, data, key);
    default: throw bad("jwt_alg_not_allowed", "unsupported algorithm");
  }
}
function verifyBytes(alg, data, sig, key) {
  switch (alg) {
    case "HS256": { const want = crypto.createHmac("sha256", key).update(data).digest(); return sig.length === want.length && crypto.timingSafeEqual(want, sig); }
    case "RS256": return crypto.verify("sha256", data, key, sig);
    case "ES256": return sig.length === 64 && crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
    case "EdDSA": return sig.length === 64 && crypto.verify(null, data, key, sig);
    default: return false;
  }
}

function parseJsonSegment(seg, what) {
  const buf = unb64u(seg);
  if (!buf || !buf.length) throw bad("jwt_malformed", `${what} is not valid base64url`);
  let v;
  try { v = JSON.parse(buf.toString("utf8")); } catch (_) { throw bad("jwt_malformed", `${what} is not valid JSON`); }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw bad("jwt_malformed", `${what} must be a JSON object`);
  return v;
}

const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const arr = (v) => (Array.isArray(v) ? v : [v]);

/**
 * Verify a compact JWS and its claims. Synchronous. Returns `{ header, payload, kid, alg }` or throws LofError
 * (codes: jwt_malformed, jwt_too_large, jwt_alg_not_allowed, jwt_crit, jwt_unknown_kid, jwt_key, jwt_key_mismatch, jwt_weak_key,
 * jwt_bad_signature, jwt_expired, jwt_not_yet_valid, jwt_claim, jwt_max_age, jwt_options).
 * opts: { algorithms (required), issuer, audience, maxAge (s, needs iat), leeway (s, <= 60), now (unix s), requireExp (default true), typ, maxTokenBytes }
 */
function verify(token, keys, opts = {}) {
  const algorithms = opts.algorithms;
  if (!Array.isArray(algorithms) || !algorithms.length) throw bad("jwt_options", "opts.algorithms is required (for example [\"HS256\"])");
  for (const a of algorithms) {
    if (typeof a !== "string" || String(a).toLowerCase() === "none") throw bad("jwt_options", "the none algorithm is never allowed");
    if (!ALGS.includes(a)) throw bad("jwt_options", `unsupported algorithm ${a}; use ${ALGS.join(", ")}`);
  }
  const leeway = opts.leeway === undefined ? 0 : opts.leeway;
  if (!isNum(leeway) || leeway < 0 || leeway > MAX_LEEWAY_S) throw bad("jwt_options", "leeway must be between 0 and 60 seconds");
  const maxBytes = Math.min(opts.maxTokenBytes || DEFAULT_MAX_BYTES, 65536);
  if (typeof token !== "string") throw bad("jwt_malformed", "token must be a string");
  if (token.length > maxBytes) throw bad("jwt_too_large", "token is too large");
  const parts = token.split(".");
  if (parts.length !== 3) throw bad("jwt_malformed", "a JWT has exactly three parts (JWE and unsecured tokens are not accepted)");
  const header = parseJsonSegment(parts[0], "header");
  const alg = header.alg;
  if (typeof alg !== "string" || alg.toLowerCase() === "none" || !algorithms.includes(alg)) throw bad("jwt_alg_not_allowed", "token algorithm is not allowed");
  if ("crit" in header) throw bad("jwt_crit", "tokens with a crit header are rejected");
  if (header.b64 === false) throw bad("jwt_crit", "unencoded payloads (b64:false) are rejected");
  if (header.typ !== undefined && typeof header.typ !== "string") throw bad("jwt_malformed", "typ must be a string");
  if (opts.typ && String(header.typ || "").toUpperCase() !== String(opts.typ).toUpperCase()) throw bad("jwt_malformed", "unexpected typ");
  if (header.kid !== undefined && typeof header.kid !== "string") throw bad("jwt_malformed", "kid must be a string");
  const sig = unb64u(parts[2]);
  if (!sig || !sig.length) throw bad("jwt_bad_signature", "signature is missing or malformed");

  // key selection: kid picks; no kid is only allowed when exactly one key is configured
  const all = entries(keys);
  let cands;
  if (header.kid !== undefined) {
    cands = all.filter((e) => e.kid === header.kid);
    if (!cands.length && all.length === 1 && all[0].kid === undefined) cands = all;   // one bare key: the kid is only a label
    if (!cands.length) throw bad("jwt_unknown_kid", "token kid is not a known key");
  } else {
    if (all.length !== 1) throw bad("jwt_unknown_kid", "token has no kid and several keys are configured");
    cands = all;
  }
  const data = Buffer.from(parts[0] + "." + parts[1], "ascii");
  let ok = false, mismatch = null;
  for (const e of cands) {
    if (e.alg && e.alg !== alg) { mismatch = bad("jwt_key_mismatch", "key is pinned to a different algorithm"); continue; }
    try { checkKey(alg, e.key); } catch (err) { mismatch = err; continue; }
    if (verifyBytes(alg, data, sig, e.key)) { ok = true; break; }
  }
  if (!ok) throw mismatch || bad("jwt_bad_signature", "signature does not match");

  const payload = parseJsonSegment(parts[1], "payload");
  const now = isNum(opts.now) ? opts.now : nowS();
  if (payload.exp !== undefined) {
    if (!isNum(payload.exp)) throw bad("jwt_claim", "exp must be a number");
    if (now - leeway >= payload.exp) throw bad("jwt_expired", "token has expired");
  } else if (opts.requireExp !== false) throw bad("jwt_claim", "token has no exp claim");
  if (payload.nbf !== undefined) {
    if (!isNum(payload.nbf)) throw bad("jwt_claim", "nbf must be a number");
    if (now + leeway < payload.nbf) throw bad("jwt_not_yet_valid", "token is not valid yet");
  }
  if (payload.iat !== undefined) {
    if (!isNum(payload.iat)) throw bad("jwt_claim", "iat must be a number");
    if (payload.iat - leeway > now) throw bad("jwt_not_yet_valid", "token was issued in the future");
  }
  if (opts.maxAge !== undefined) {
    if (!isNum(payload.iat)) throw bad("jwt_max_age", "maxAge needs an iat claim");
    if (now - payload.iat > opts.maxAge + leeway) throw bad("jwt_max_age", "token is older than maxAge");
  }
  if (opts.issuer !== undefined) {
    if (typeof payload.iss !== "string" || !arr(opts.issuer).includes(payload.iss)) throw bad("jwt_claim", "unexpected issuer");
  }
  if (opts.audience !== undefined) {
    const got = arr(payload.aud).filter((x) => typeof x === "string");
    if (!got.length || !got.some((x) => arr(opts.audience).includes(x))) throw bad("jwt_claim", "unexpected audience");
  }
  return { header, payload, kid: header.kid, alg };
}

/**
 * Sign a payload. key: string/Buffer (HS256) or a private KeyObject. opts: { alg, kid, expiresIn (s), notBefore (s), issuer, audience, subject, jwtId, now, header }.
 * `iat` is added unless the payload has one; `exp` is added when expiresIn is given.
 */
function sign(payload, key, opts = {}) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw bad("jwt_options", "payload must be an object");
  const e = toKeyEntry(key);
  let alg = opts.alg;
  if (!alg) {
    if (!(e.key instanceof crypto.KeyObject) || e.key.type === "secret") alg = "HS256";
    else alg = { rsa: "RS256", ec: "ES256", ed25519: "EdDSA" }[e.key.asymmetricKeyType];
  }
  if (!ALGS.includes(alg)) throw bad("jwt_options", "unsupported algorithm");
  const now = isNum(opts.now) ? opts.now : nowS();
  const body = { ...payload };
  if (body.iat === undefined) body.iat = now;
  if (opts.expiresIn !== undefined) body.exp = now + opts.expiresIn;
  if (opts.notBefore !== undefined) body.nbf = now + opts.notBefore;
  if (opts.issuer !== undefined) body.iss = opts.issuer;
  if (opts.audience !== undefined) body.aud = opts.audience;
  if (opts.subject !== undefined) body.sub = opts.subject;
  if (opts.jwtId !== undefined) body.jti = opts.jwtId;
  const header = { alg, typ: "JWT", ...(opts.header || {}) };
  header.alg = alg;
  const kid = opts.kid !== undefined ? opts.kid : e.kid;
  if (kid !== undefined) header.kid = String(kid);
  const signingInput = b64u(JSON.stringify(header)) + "." + b64u(JSON.stringify(body));
  const sig = signBytes(alg, Buffer.from(signingInput, "ascii"), e.key);
  return signingInput + "." + b64u(sig);
}

/** Decode WITHOUT verifying (for logging or kid lookup only). Never trust the result. */
function decodeUnverified(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3) throw bad("jwt_malformed", "a JWT has exactly three parts");
  return { header: parseJsonSegment(parts[0], "header"), payload: parseJsonSegment(parts[1], "payload") };
}

module.exports = { verify, sign, decodeUnverified, ALGS };
