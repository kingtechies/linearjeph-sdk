"use strict";
/**
 * Extras beyond the v2 contract list (section M): money-route idempotency, per-route request cost budgets, security.txt (RFC 9116),
 * signing and sending your own outbound webhooks (SSRF-guarded), and a PII redaction log formatter.
 */
const crypto = require("node:crypto");
const { bad, sha256hex, hmacHex, nowS } = require("./util.cjs");
const { globMatch } = require("./bundle.cjs");
const { safeFetch } = require("./urlguard.cjs");

// ------------------------------------------------------------------------------------------------ idempotency
/** In-memory idempotency store. Production: implement begin/finish/get over Redis or SQL with the same semantics. */
function memoryIdempotencyStore(o = {}) {
  const m = new Map(), max = o.max || 50000;
  return {
    /** Atomically claim a key. Returns { state: "new" } | { state: "inflight", rec } | { state: "done", rec }. */
    async begin(key, fingerprint, ttlS) {
      const t = Date.now(), e = m.get(key);
      if (e && e.exp > t) return { state: e.response ? "done" : "inflight", rec: e };
      if (m.size >= max) { for (const [k, v] of m) if (v.exp <= t) m.delete(k); while (m.size >= max) m.delete(m.keys().next().value); }
      m.set(key, { fingerprint, exp: t + ttlS * 1000, response: null });
      return { state: "new" };
    },
    async finish(key, response) { const e = m.get(key); if (e) e.response = response; },
    async abandon(key) { m.delete(key); },
  };
}
/**
 * Make money routes safe to retry. Same key + same request returns the stored response; same key + different request is a 422
 * `idempotency_key_reuse`; a retry while the first is still running is a 409 `request_in_progress`. 5xx responses are not stored.
 * `execute(key, fingerprint, fn)` is framework-neutral (fn resolves { status, headers?, body }); `express()` wraps a route.
 */
function idempotency(o = {}) {
  const store = o.store || memoryIdempotencyStore(), ttl = o.ttl || 86400, header = (o.header || "Idempotency-Key").toLowerCase();
  async function execute(key, fingerprint, fn) {
    if (typeof key !== "string" || !/^[\x21-\x7e]{8,255}$/.test(key)) throw bad("invalid_idempotency_key", "Idempotency-Key must be 8-255 printable ASCII characters");
    const k = sha256hex("lofidem1:" + (o.scope || "") + ":" + key), b = await store.begin(k, fingerprint, ttl);
    if (b.state === "done") {
      if (b.rec.fingerprint !== fingerprint) return { status: 422, body: { error: { code: "idempotency_key_reuse", message: "This key was used with a different request." } }, replayed: false };
      return { ...b.rec.response, replayed: true };
    }
    if (b.state === "inflight") return { status: 409, body: { error: { code: "request_in_progress", message: "A request with this key is still running." } }, replayed: false, headers: { "Retry-After": "1" } };
    let res;
    try { res = await fn(); } catch (e) { await store.abandon(k); throw e; }
    if (res.status >= 500) await store.abandon(k); else await store.finish(k, { status: res.status, headers: res.headers, body: res.body });
    return { ...res, replayed: false };
  }
  const fingerprintOf = (method, path, body) => sha256hex(`${String(method).toUpperCase()}\n${path}\n${typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body === undefined ? null : body)}`);
  /** Express middleware: requires the header on POST/PUT/PATCH/DELETE (or `required:false` to only dedupe when present). Mount AFTER the body parser. */
  function express(opts = {}) {
    return function lofIdempotency(req, res, next) {
      if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
      const key = req.headers[header];
      if (!key) { if (opts.required === false) return next(); res.statusCode = 400; res.setHeader("Content-Type", "application/json"); return res.end(JSON.stringify({ error: { code: "idempotency_key_required", message: "Send an Idempotency-Key header." } })); }
      const fp = fingerprintOf(req.method, (req.originalUrl || req.url).split("?")[0], req.body);
      execute(String(key), fp, () => new Promise((resolve, reject) => {
        const chunks = []; const end = res.end.bind(res), write = res.write.bind(res);
        res.write = (c, ...a) => { if (c) chunks.push(Buffer.from(c)); return write(c, ...a); };
        res.end = (c, ...a) => {
          if (c && typeof c !== "function") chunks.push(Buffer.from(c));
          const r = end(c, ...a);
          resolve({ status: res.statusCode, headers: { "content-type": res.getHeader("content-type") }, body: Buffer.concat(chunks).toString("utf8"), __sent: true });
          return r;
        };
        res.on("error", reject);
        res.on("close", () => { if (!res.writableEnded) reject(new Error("closed")); });
        next();
      })).then((r) => {
        if (r.__sent) return;
        res.statusCode = r.status;
        for (const [k, v] of Object.entries(r.headers || {})) if (v) res.setHeader(k, v);
        if (r.replayed) res.setHeader("Idempotent-Replayed", "true");
        res.setHeader("Content-Type", (r.headers && r.headers["content-type"]) || "application/json");
        res.end(typeof r.body === "string" ? r.body : JSON.stringify(r.body));
      }).catch((e) => {
        if (e && e.code === "invalid_idempotency_key") { res.statusCode = 400; res.setHeader("Content-Type", "application/json"); return res.end(JSON.stringify({ error: { code: e.code, message: e.message } })); }
        if (!res.headersSent) { res.statusCode = 500; res.end(); }
      });
    };
  }
  return { execute, express, fingerprintOf, store };
}

// ------------------------------------------------------------------------------------------------ cost budgets
/**
 * Per-route request cost budgets (L7 DDoS): each caller (IP or account) has a token bucket; an expensive route (export, search, PDF) costs
 * more than a cheap one. `costs` maps glob patterns to a cost (first match wins; `default` for everything else). The guard calls charge().
 * { capacity: 100, refillPerS: 5, costs: { "/api/export/**": 25, "/api/search": 5 }, default: 1 }
 */
function costBudget(o = {}) {
  const capacity = o.capacity || 100, refill = o.refillPerS === undefined ? 5 : o.refillPerS, def = o.default === undefined ? 1 : o.default, max = o.maxKeys || 100000;
  const costs = Object.entries(o.costs || {}), buckets = new Map(), now = o.now || (() => Date.now());
  const costOf = (path) => { for (const [p, c] of costs) if (globMatch(p, path)) return c; return def; };
  return {
    costOf,
    /** Returns { allowed, cost, remaining, retryAfter }. A cost larger than the capacity can never be paid and is always refused. */
    charge(key, path) {
      const cost = costOf(path), t = now();
      let b = buckets.get(key);
      if (!b) { if (buckets.size >= max) { buckets.delete(buckets.keys().next().value); } b = { tokens: capacity, at: t }; buckets.set(key, b); }
      b.tokens = Math.min(capacity, b.tokens + ((t - b.at) / 1000) * refill); b.at = t;
      if (cost > capacity) return { allowed: false, cost, remaining: Math.floor(b.tokens), retryAfter: 3600 };
      if (b.tokens >= cost) { b.tokens -= cost; return { allowed: true, cost, remaining: Math.floor(b.tokens), retryAfter: 0 }; }
      return { allowed: false, cost, remaining: Math.floor(b.tokens), retryAfter: refill > 0 ? Math.max(1, Math.ceil((cost - b.tokens) / refill)) : 3600 };
    },
  };
}

// ------------------------------------------------------------------------------------------------ security.txt
/** RFC 9116 file. Contact and Expires are required; Expires defaults to now + 360 days. Values are checked for line injection. */
function securityTxt(o = {}) {
  const one = (k, v) => { const s = String(v); if (/[\r\n]/.test(s)) throw bad("invalid", `${k} must be a single line`); return s; };
  const contacts = [].concat(o.contact || []).map((c) => one("Contact", c));
  if (!contacts.length) throw bad("invalid", "at least one Contact is required");
  for (const c of contacts) if (!/^(mailto:[^@\s]+@[^@\s]+|https:\/\/\S+|tel:\+?[\d-]+)$/i.test(c)) throw bad("invalid", "Contact must be a mailto:, https: or tel: URI");
  const exp = o.expires ? new Date(o.expires) : new Date((o.now === undefined ? nowS() : o.now) * 1000 + 360 * 86400 * 1000);
  if (Number.isNaN(exp.getTime())) throw bad("invalid", "Expires is not a valid date");
  const lines = contacts.map((c) => "Contact: " + c);
  lines.push("Expires: " + exp.toISOString().replace(/\.\d{3}Z$/, "Z"));
  for (const [k, f] of [["Encryption", "encryption"], ["Acknowledgments", "acknowledgments"], ["Preferred-Languages", "preferredLanguages"], ["Canonical", "canonical"], ["Policy", "policy"], ["Hiring", "hiring"]]) {
    for (const v of [].concat(o[f] || [])) lines.push(`${k}: ${one(k, v)}`);
  }
  const text = lines.join("\n") + "\n";
  return { text, path: "/.well-known/security.txt", express: () => (req, res, next) => { const p = String(req.url || "").split("?")[0]; if (!["/.well-known/security.txt", "/security.txt"].includes(p) || !["GET", "HEAD"].includes(req.method)) return next(); res.statusCode = 200; res.setHeader("Content-Type", "text/plain; charset=utf-8"); res.setHeader("Cache-Control", "public, max-age=86400"); res.end(req.method === "HEAD" ? undefined : text); } };
}

// ------------------------------------------------------------------------------------------------ outbound webhooks (the customer's own)
/** Header value `t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>` (the same scheme `lof.webhooks.verify` checks). */
function signWebhook(secret, body, now) {
  if (!secret || String(secret).length < 16) throw bad("weak_secret", "webhook secret must be at least 16 characters");
  const t = now === undefined ? nowS() : now;
  return `t=${t},v1=${hmacHex(String(secret), `${t}.${Buffer.isBuffer(body) ? body.toString("utf8") : String(body)}`)}`;
}
/**
 * POST a signed JSON event to your customer's endpoint through the SSRF guard (HTTPS only, DNS vetted, no redirects). Retries 5xx and network
 * errors with backoff. opts: { secret, header ("X-Signature"), attempts (3), backoffMs (500), now, ...safeOutbound opts }.
 * Resolves { ok, status, attempts }.
 */
async function sendWebhook(url, event, opts = {}) {
  const body = JSON.stringify(event), attempts = opts.attempts || 3;
  let last;
  for (let i = 1; i <= attempts; i++) {
    try {
      const res = await safeFetch(url, { ...opts, method: "POST", body, headers: { "Content-Type": "application/json", "User-Agent": "lof-webhook/1", [opts.header || "X-Signature"]: signWebhook(opts.secret, body, opts.now) } });
      if (res.status < 500 && res.status !== 429) return { ok: res.status >= 200 && res.status < 300, status: res.status, attempts: i };
      last = { ok: false, status: res.status, attempts: i };
    } catch (e) { if (e && /^(ssrf_blocked|invalid_url|weak_secret)$/.test(e.code)) throw e; last = { ok: false, status: 0, attempts: i, error: e.message }; }
    if (i < attempts) await new Promise((r) => setTimeout(r, (opts.backoffMs === undefined ? 500 : opts.backoffMs) * 2 ** (i - 1)));
  }
  return last;
}

// ------------------------------------------------------------------------------------------------ PII redaction
const luhn = (d) => { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };
const KEY_SECRET = /(pass(word|wd)?|pwd|secret|token|authorization|cookie|api[-_]?key|apikey|private[-_]?key|cvv|cvc|pin|otp|bearer|signature|credential)/i;
const KEY_ACCOUNT = /(account|acct|nuban|iban)/i;
const KEY_ID = /(^|[^a-z])(bvn|nin)([^a-z]|$)/i;
const PATTERNS = [
  [/\bljk_[A-Za-z0-9_]{8,}\b/g, () => "[api-key]"],
  [/\blofbk_[A-Za-z0-9_-]{20,}\b/g, () => "[bundle-key]"],
  [/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g, () => "[jwt]"],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, (m) => m.split(/\s+/)[0] + " [redacted]"],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (m) => m[0] + "***" + m.slice(m.indexOf("@"))],
  [/(?<![\d])(?:\+?234|0)[789]\d{9}(?![\d])/g, (m) => { const d = m.replace(/\D/g, ""); return "+234" + d.slice(-10, -7) + "****" + d.slice(-3); }],
  [/(?<![\d.])\d{11}(?![\d.])/g, (m) => m.slice(0, 3) + "*****" + m.slice(-3)],
];
function redactString(s, key) {
  if (typeof s !== "string") return s;
  if (key && KEY_SECRET.test(key)) return "[redacted]";
  if (key && KEY_ID.test(key) && /^\d{11}$/.test(s)) return s.slice(0, 3) + "*****" + s.slice(-3);
  if (key && KEY_ACCOUNT.test(key) && /^\d{10}$/.test(s)) return s.slice(0, 3) + "****" + s.slice(-3);
  let out = s.replace(/(?<![\d])\d(?:[ -]?\d){12,18}(?![\d])/g, (m) => { const d = m.replace(/\D/g, ""); return d.length >= 13 && d.length <= 19 && luhn(d) ? "[card ****" + d.slice(-4) + "]" : m; });
  for (const [re, fn] of PATTERNS) out = out.replace(re, fn);
  return out;
}
/** Deep-copy `v` with secrets, tokens, cards, BVN/NIN, phones, emails and key-named fields masked. Cycles and depth are bounded. */
function redact(v, key, depth = 0, seen = new WeakSet()) {
  if (v === null || v === undefined) return v;
  if (typeof v === "string") return redactString(v, key);
  if (typeof v === "number" || typeof v === "bigint") {
    if (key && KEY_SECRET.test(key)) return "[redacted]";
    return v;
  }
  if (typeof v !== "object") return v;
  if (depth > 12) return "[depth]";
  if (seen.has(v)) return "[circular]";
  seen.add(v);
  if (v instanceof Error) return { name: v.name, message: redactString(v.message), stack: v.stack ? redactString(v.stack) : undefined };
  if (v instanceof Date) return v.toISOString();
  if (Buffer.isBuffer(v)) return "[buffer " + v.length + "]";
  if (Array.isArray(v)) return v.slice(0, 200).map((x) => redact(x, key, depth + 1, seen));
  const out = {};
  for (const k of Object.keys(v).slice(0, 200)) out[k] = key && KEY_SECRET.test(key) ? "[redacted]" : redact(v[k], k, depth + 1, seen);
  return out;
}
/** `format(level, message, fields)` -> one JSON line with PII redacted. Use it as the only way your logger serialises. */
function redactingFormatter(o = {}) {
  return (level, message, fields) => JSON.stringify({ ts: o.now ? o.now() : new Date().toISOString(), level, msg: redactString(String(message)), ...(redact(fields) || {}) });
}

module.exports = { idempotency, memoryIdempotencyStore, costBudget, securityTxt, signWebhook, sendWebhook, redact, redactString, redactingFormatter };
