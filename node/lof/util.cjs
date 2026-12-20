"use strict";
/** Shared helpers for the LOF server modules: errors, base64url, canonical JSON, constant-time compare. Zero dependencies. */
const crypto = require("node:crypto");

class LofError extends Error {
  constructor(code, message) { super(message || code); this.name = "LofError"; this.code = code; }
}
const bad = (code, msg) => new LofError(code, msg);

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const B64U_RE = /^[A-Za-z0-9_-]*$/;
/** Strict base64url decode: only the url alphabet, no padding. Returns null when malformed. */
function unb64u(s) {
  if (typeof s !== "string" || !B64U_RE.test(s) || s.length % 4 === 1) return null;
  return Buffer.from(s, "base64url");
}
const sha256hex = (data) => crypto.createHash("sha256").update(data).digest("hex");
const hmacHex = (key, data) => crypto.createHmac("sha256", key).update(data).digest("hex");
const hmacRaw = (key, data) => crypto.createHmac("sha256", key).update(data).digest();

/** Constant-time string equality (length leak only). */
function safeEqual(a, b) {
  const x = Buffer.from(String(a), "utf8"), y = Buffer.from(String(b), "utf8");
  if (x.length !== y.length) { crypto.timingSafeEqual(x, x); return false; }
  return crypto.timingSafeEqual(x, y);
}

const utf8Cmp = (a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));

/**
 * Canonical JSON (docs/lof/CONTRACT-v2.md section R): keys sorted recursively by UTF-8 bytes (= code point order), separators `,` and `:`
 * without spaces, UTF-8, non-ASCII not escaped, integers only (a float, NaN or Infinity throws). A bigint is written as an integer.
 */
function canonicalJson(v, depth = 0) {
  if (depth > 64) throw bad("invalid_json", "canonical JSON nesting too deep");
  if (v === null) return "null";
  switch (typeof v) {
    case "string": return JSON.stringify(v);
    case "boolean": return v ? "true" : "false";
    case "bigint": return v.toString();
    case "number":
      if (!Number.isInteger(v)) throw bad("invalid_json", "canonical JSON allows integers only (no floats, NaN or Infinity)");
      if (!Number.isSafeInteger(v)) throw bad("invalid_json", "integer is outside the safe range; use a string or bigint");
      return String(v);
    case "object":
      if (Array.isArray(v)) return "[" + v.map((x) => canonicalJson(x, depth + 1)).join(",") + "]";
      return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort(utf8Cmp)
        .map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k], depth + 1)).join(",") + "}";
    default: throw bad("invalid_json", "value of type " + typeof v + " cannot be serialised");
  }
}

const nowS = () => Math.floor(Date.now() / 1000);

module.exports = { LofError, bad, b64u, unb64u, sha256hex, hmacHex, hmacRaw, safeEqual, canonicalJson, nowS, utf8Cmp };
