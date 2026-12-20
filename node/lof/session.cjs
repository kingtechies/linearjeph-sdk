"use strict";
/**
 * Signed sessions, __Host- cookies, refresh-token rotation with reuse detection, CSRF double-submit tokens, nonce replay checks and
 * service-to-service request signing. Contract: docs/lof/CONTRACT-v2.md section J. All MACs are HMAC-SHA256, compared in constant time.
 *
 * Formats (shared with the other SDKs through docs/lof/vectors-v2.json):
 *   session  `lofs1.<b64url(canonical {exp,iat,v})>.<b64url(HMAC(secret, "lofs1." + payloadB64))>`
 *   csrf     `<b64url nonce>.<b64url(HMAC(secret, "lofcsrf1|" + sessionId + "|" + nonceB64))>`
 *   request  `t=<unix>,v1=<hex HMAC(secret, "lofreq1\n" + METHOD + "\n" + path + "\n" + t + "\n" + sha256hex(body))>`
 */
const crypto = require("node:crypto");
const { bad, b64u, unb64u, sha256hex, hmacHex, hmacRaw, safeEqual, canonicalJson, nowS } = require("./util.cjs");

const MIN_SECRET = 32;
const secretBuf = (s, what = "secret") => {
  const b = typeof s === "string" ? Buffer.from(s, "utf8") : Buffer.isBuffer(s) || s instanceof Uint8Array ? Buffer.from(s) : null;
  if (!b || b.length < MIN_SECRET) throw bad("weak_secret", `${what} must be at least ${MIN_SECRET} bytes`);
  return b;
};

// ------------------------------------------------------------------------------------------------ signed sessions
const session = {
  /** @param {string} value opaque value (for example a session id) @param {string|Buffer} secret >= 32 bytes @param {number} ttl seconds @param {{now?:number}} [o] */
  sign(value, secret, ttl, o = {}) {
    if (typeof value !== "string" || !value || value.length > 1024) throw bad("invalid", "session value must be a non-empty string up to 1024 characters");
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 366 * 86400) throw bad("invalid", "ttl must be 1 second to 366 days");
    const iat = o.now === undefined ? nowS() : o.now;
    const payload = b64u(canonicalJson({ exp: iat + ttl, iat, v: value }));
    return "lofs1." + payload + "." + b64u(hmacRaw(secretBuf(Array.isArray(secret) ? secret[0] : secret), "lofs1." + payload));
  },
  /** Verify. `secret` may be an array for rotation (the first signs, any verifies). Returns { value, iat, exp }; throws LofError. */
  verify(token, secret, o = {}) {
    if (typeof token !== "string" || token.length > 4096) throw bad("session_invalid", "malformed session token");
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "lofs1") throw bad("session_invalid", "malformed session token");
    const sig = unb64u(parts[2]);
    if (!sig || sig.length !== 32) throw bad("session_invalid", "malformed session token");
    let ok = false;
    for (const s of Array.isArray(secret) ? secret : [secret]) {
      const want = hmacRaw(secretBuf(s), "lofs1." + parts[1]);
      if (crypto.timingSafeEqual(want, sig)) ok = true;
    }
    if (!ok) throw bad("session_invalid", "session signature does not match");
    let p;
    try { p = JSON.parse(unb64u(parts[1]).toString("utf8")); } catch (_) { throw bad("session_invalid", "malformed session token"); }
    if (!p || typeof p.v !== "string" || !Number.isInteger(p.exp) || !Number.isInteger(p.iat)) throw bad("session_invalid", "malformed session token");
    const now = o.now === undefined ? nowS() : o.now;
    if (now >= p.exp) throw bad("session_expired", "session has expired");
    if (p.iat > now + 60) throw bad("session_invalid", "session was issued in the future");
    return { value: p.v, iat: p.iat, exp: p.exp };
  },
};

// ------------------------------------------------------------------------------------------------ cookies
const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const cookie = {
  /**
   * Build a Set-Cookie value. Secure and HttpOnly are on by default and SameSite defaults to Lax.
   * `hostPrefix: true` names it `__Host-<name>` and forces Secure, Path=/ and no Domain (the browser enforces the same rules).
   * opts: { maxAge, expires (Date), path, domain, secure, httpOnly, sameSite: "Lax"|"Strict"|"None", hostPrefix, securePrefix, partitioned }
   */
  build(name, value, o = {}) {
    let n = String(name);
    if (o.hostPrefix) { n = n.replace(/^__Host-/, ""); n = "__Host-" + n; }
    else if (o.securePrefix) { n = n.replace(/^__Secure-/, ""); n = "__Secure-" + n; }
    if (!COOKIE_NAME_RE.test(n)) throw bad("invalid_cookie", "invalid cookie name");
    const v = encodeURIComponent(String(value));
    const secure = o.secure !== false;
    const sameSite = o.sameSite === undefined ? "Lax" : String(o.sameSite);
    const ss = { lax: "Lax", strict: "Strict", none: "None" }[sameSite.toLowerCase()];
    if (!ss) throw bad("invalid_cookie", "sameSite must be Lax, Strict or None");
    if ((ss === "None" || n.startsWith("__Host-") || n.startsWith("__Secure-")) && !secure) throw bad("invalid_cookie", "this cookie must be Secure");
    if (n.startsWith("__Host-")) {
      if (o.domain) throw bad("invalid_cookie", "__Host- cookies cannot set Domain");
      if (o.path !== undefined && o.path !== "/") throw bad("invalid_cookie", "__Host- cookies must use Path=/");
    }
    const out = [`${n}=${v}`];
    if (o.maxAge !== undefined) { if (!Number.isInteger(o.maxAge)) throw bad("invalid_cookie", "maxAge must be an integer"); out.push("Max-Age=" + o.maxAge); }
    if (o.expires) out.push("Expires=" + new Date(o.expires).toUTCString());
    if (o.domain) { if (!/^[A-Za-z0-9.-]+$/.test(o.domain)) throw bad("invalid_cookie", "invalid Domain"); out.push("Domain=" + o.domain); }
    const p = o.path === undefined ? "/" : String(o.path);
    if (/[;\r\n]/.test(p)) throw bad("invalid_cookie", "invalid Path");
    out.push("Path=" + p);
    if (secure) out.push("Secure");
    if (o.httpOnly !== false) out.push("HttpOnly");
    out.push("SameSite=" + ss);
    if (o.partitioned) out.push("Partitioned");
    return out.join("; ");
  },
  /** A Set-Cookie value that deletes the cookie. */
  clear(name, o = {}) { return cookie.build(name, "", { ...o, maxAge: 0, expires: new Date(0) }); },
  /** Parse a Cookie request header into an object (first value wins; values are percent-decoded). */
  parse(header) {
    const out = Object.create(null);
    for (const part of String(header || "").split(";")) {
      const i = part.indexOf("=");
      if (i < 1) continue;
      const k = part.slice(0, i).trim();
      if (k in out) continue;
      let v = part.slice(i + 1).trim();
      if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) v = v.slice(1, -1);
      try { out[k] = decodeURIComponent(v); } catch (_) { out[k] = v; }
    }
    return out;
  },
};

// ------------------------------------------------------------------------------------------------ refresh rotation
/** In-memory refresh store for tests and single-process use. Implement the same four methods over Redis or SQL for production. */
function memoryRefreshStore() {
  const tokens = new Map(), revoked = new Set();
  return {
    async put(hash, rec) { tokens.set(hash, { ...rec, used: false }); },
    /** Atomically mark a token used. Returns { state: "missing" | "ok" | "used", rec }. */
    async consume(hash) {
      const r = tokens.get(hash);
      if (!r) return { state: "missing" };
      if (r.used) return { state: "used", rec: { ...r } };
      r.used = true; return { state: "ok", rec: { ...r } };
    },
    async revokeFamily(family) { revoked.add(family); },
    async familyRevoked(family) { return revoked.has(family); },
    _size: () => tokens.size,
  };
}
const refreshHash = (token) => sha256hex("lofrt1:" + token);
const refresh = {
  memoryStore: memoryRefreshStore,
  /** Start a new family. Returns { token, family, expiresAt }. The store keeps only SHA-256 of the token. */
  async issue(family, store, o = {}) {
    if (typeof family !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(family)) throw bad("invalid", "family must be 1-128 characters of [A-Za-z0-9._:-]");
    const ttl = o.ttl === undefined ? 30 * 86400 : o.ttl;
    const now = o.now === undefined ? nowS() : o.now;
    const token = "lofrt1." + b64u(Buffer.from(family, "utf8")) + "." + b64u(o.random || crypto.randomBytes(32));
    const expiresAt = now + ttl;
    await store.put(refreshHash(token), { family, exp: expiresAt, iat: now, meta: o.meta });
    return { token, family, expiresAt };
  },
  /**
   * Exchange a token for a new one in the same family. Presenting a token that was already rotated (reuse) revokes the whole family
   * and throws `refresh_reuse`: either the legitimate user or a thief holds the old token, so every descendant dies.
   * Throws refresh_invalid, refresh_expired, refresh_revoked, refresh_reuse.
   */
  async rotate(token, store, o = {}) {
    const parts = typeof token === "string" && token.length < 512 ? token.split(".") : [];
    if (parts.length !== 3 || parts[0] !== "lofrt1") throw bad("refresh_invalid", "malformed refresh token");
    const now = o.now === undefined ? nowS() : o.now;
    const r = await store.consume(refreshHash(token));
    if (r.state === "missing") throw bad("refresh_invalid", "unknown refresh token");
    const rec = r.rec;
    if (await store.familyRevoked(rec.family)) throw bad("refresh_revoked", "this session was revoked");
    if (r.state === "used") { await store.revokeFamily(rec.family); throw bad("refresh_reuse", "refresh token reuse detected; the whole family was revoked"); }
    if (now >= rec.exp) throw bad("refresh_expired", "refresh token has expired");
    const next = await refresh.issue(rec.family, store, { ttl: o.ttl === undefined ? Math.max(1, rec.exp - rec.iat) : o.ttl, now, meta: rec.meta, random: o.random });
    return { ...next, previousFamily: rec.family };
  },
  /** Revoke a family (logout everywhere). */
  async revoke(family, store) { await store.revokeFamily(family); },
};

// ------------------------------------------------------------------------------------------------ CSRF
const csrf = {
  /** `<nonce>.<mac>` bound to the session id. Send it in a cookie AND a header/field; verify() checks the binding. `nonce` is for tests. */
  issue(sessionId, secret, o = {}) {
    if (typeof sessionId !== "string" || !sessionId) throw bad("invalid", "sessionId is required");
    const nonce = o.nonce ? String(o.nonce) : b64u(crypto.randomBytes(18));
    return nonce + "." + b64u(hmacRaw(secretBuf(secret), "lofcsrf1|" + sessionId + "|" + nonce));
  },
  /** True only for a token issued for this session id under this secret. Never throws on bad input. */
  verify(token, sessionId, secret) {
    try {
      if (typeof token !== "string" || token.length > 256 || typeof sessionId !== "string" || !sessionId) return false;
      const i = token.indexOf(".");
      if (i < 1 || i !== token.lastIndexOf(".")) return false;
      const want = b64u(hmacRaw(secretBuf(secret), "lofcsrf1|" + sessionId + "|" + token.slice(0, i)));
      return safeEqual(token.slice(i + 1), want);
    } catch (_) { return false; }
  },
  /** Double-submit check: the cookie value and the header/field value must be identical and valid for the session. */
  check(cookieToken, headerToken, sessionId, secret) {
    if (typeof cookieToken !== "string" || typeof headerToken !== "string" || !cookieToken) return false;
    return safeEqual(cookieToken, headerToken) && csrf.verify(headerToken, sessionId, secret);
  },
};

// ------------------------------------------------------------------------------------------------ nonce replay
/** In-memory nonce store with TTL and a hard size bound. Production: implement setIfAbsent(key, ttlSeconds) over Redis SET NX EX. */
function memoryNonceStore(o = {}) {
  const max = o.max || 100000, seen = new Map();
  return {
    async setIfAbsent(key, ttlS) {
      const now = Date.now();
      const e = seen.get(key);
      if (e !== undefined && e > now) return false;
      if (seen.size >= max) { for (const [k, exp] of seen) { if (exp <= now) seen.delete(k); } while (seen.size >= max) seen.delete(seen.keys().next().value); }
      seen.set(key, now + ttlS * 1000);
      return true;
    },
    _size: () => seen.size,
  };
}
const nonce = {
  memoryStore: memoryNonceStore,
  /** Resolves true the first time a nonce is seen within `ttl` seconds and false on a replay. */
  async check(store, value, ttl = 300) {
    if (typeof value !== "string" || !value || value.length > 256) throw bad("invalid", "nonce must be a non-empty string up to 256 characters");
    return store.setIfAbsent("lofn1:" + value, ttl);
  },
};

// ------------------------------------------------------------------------------------------------ request signing
const bodyBytes = (b) => (b === undefined || b === null ? Buffer.alloc(0) : Buffer.isBuffer(b) ? b : Buffer.from(typeof b === "string" ? b : JSON.stringify(b), "utf8"));
const reqString = (method, path, t, body) => `lofreq1\n${String(method).toUpperCase()}\n${path}\n${t}\n${sha256hex(bodyBytes(body))}`;
const signRequest = {
  /** Returns the header value `t=<unix>,v1=<hex>`. `path` is the request target including the query string, exactly as sent. */
  sign({ method, path, body, secret, now }) {
    if (!method || typeof path !== "string" || !path.startsWith("/")) throw bad("invalid", "method and an absolute path are required");
    const t = now === undefined ? nowS() : now;
    return `t=${t},v1=${hmacHex(secretBuf(secret), reqString(method, path, t, body))}`;
  },
  /** True when the header is valid, fresh (default tolerance 300 s) and, if `replay` is a nonce store, not seen before. */
  async verify({ method, path, body, header, secret, now, tolerance = 300, replay }) {
    try {
      let t = null; const sigs = [];
      for (const part of String(header || "").split(",")) {
        const i = part.indexOf("="); if (i < 0) continue;
        const k = part.slice(0, i).trim(), v = part.slice(i + 1).trim();
        if (k === "t") t = v; else if (k === "v1" && /^[0-9a-f]{64}$/.test(v)) sigs.push(v);
      }
      if (!t || !/^\d{1,12}$/.test(t) || !sigs.length || typeof path !== "string") return false;
      const at = now === undefined ? nowS() : now;
      if (Math.abs(at - Number(t)) > tolerance) return false;
      const want = hmacHex(secretBuf(secret), reqString(method, path, t, body));
      let ok = false;
      for (const s of sigs) if (safeEqual(s, want)) ok = true;
      if (!ok) return false;
      if (replay) return await nonce.check(replay, "req:" + want, tolerance * 2);
      return true;
    } catch (_) { return false; }
  },
};

module.exports = { session, cookie, refresh, csrf, nonce, signRequest, MIN_SECRET };
