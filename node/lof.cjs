"use strict";
/**
 * LOF (Layers of Fintech): identifier tokens, integer-kobo money, NUBAN, PIN hashing, webhook verification,
 * AES-256-GCM sealing, the server-side API client and the codebase scanner.
 * Zero dependencies, Node >= 18. See docs/lof/CONTRACT.md (sections 2, 3, 5, 6).
 * Raw BVN, NIN, phone, email and account numbers never leave the process: the client sends `lofh1_` tokens only.
 */
const crypto = require("node:crypto");
const net = require("node:net");

const { LofError, bad } = require("./lof/util.cjs");

// ------------------------------------------------------------------------------------------------ identifiers
const KINDS = ["bvn", "nin", "phone", "email", "account", "device", "ip"];
const TOKEN_RE = /^lofh1_[0-9a-f]{64}$/;

function canonIp(input) {
  const s = String(input).trim();
  if (net.isIPv4(s)) {
    const parts = s.split(".");
    if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) return null;
    return parts.join(".");
  }
  if (s.includes("%") || !net.isIPv6(s)) return null;
  let str = s.toLowerCase();
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(str);
  if (m) {
    const p = m[2].split(".").map(Number);
    if (p.some((n) => n > 255)) return null;
    str = m[1] + ((p[0] << 8) | p[1]).toString(16) + ":" + ((p[2] << 8) | p[3]).toString(16);
  }
  let groups;
  const idx = str.indexOf("::");
  if (idx >= 0) {
    const head = str.slice(0, idx) ? str.slice(0, idx).split(":") : [];
    const tail = str.slice(idx + 2) ? str.slice(idx + 2).split(":") : [];
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = [...head, ...Array(fill).fill("0"), ...tail];
  } else groups = str.split(":");
  if (groups.length !== 8) return null;
  groups = groups.map((g) => parseInt(g, 16).toString(16));
  let bestAt = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== "0") { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > bestLen) { bestAt = i; bestLen = j - i; }
    i = j;
  }
  if (bestLen < 2) return groups.join(":");
  const left = groups.slice(0, bestAt).join(":"), right = groups.slice(bestAt + bestLen).join(":");
  return left + "::" + right;
}

/** Canonical form of an identifier, or throws LofError("invalid_identifier"). */
function normalize(kind, value) {
  if (!KINDS.includes(kind)) throw bad("invalid_kind", `kind must be one of ${KINDS.join(", ")}`);
  if (typeof value !== "string" && typeof value !== "number") throw bad("invalid_identifier", `${kind} must be a string`);
  const raw = String(value);
  const invalid = () => bad("invalid_identifier", `not a valid ${kind}`);
  switch (kind) {
    case "bvn": case "nin": {
      const d = raw.replace(/\D/g, "");
      if (d.length !== 11) throw invalid();
      return d;
    }
    case "phone": {
      let d = raw.replace(/\D/g, "");
      if (d.length === 11 && d[0] === "0") d = "234" + d.slice(1);
      else if (d.length === 10 && /^[789]/.test(d)) d = "234" + d;
      if (!/^234\d{10}$/.test(d)) throw invalid();
      return d;
    }
    case "email": {
      const s = raw.trim().toLowerCase();
      if (/\s/.test(s) || s.split("@").length !== 2) throw invalid();
      let [local, domain] = s.split("@");
      local = local.split("+")[0];
      if (domain === "googlemail.com") domain = "gmail.com";
      if (domain === "gmail.com") local = local.replace(/\./g, "");
      if (!local || !domain.includes(".") || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) throw invalid();
      return local + "@" + domain;
    }
    case "account": {
      const m = /^(\d{3}|\d{6})[:/-](\d{10})$/.exec(raw.trim());
      if (!m) throw invalid();
      return m[1].padStart(6, "0") + ":" + m[2];
    }
    case "device": {
      const s = raw.trim();
      if (s.length < 1 || s.length > 256) throw invalid();
      return s;
    }
    default: {
      const ip = canonIp(raw);
      if (!ip) throw invalid();
      return ip;
    }
  }
}

/** `lofh1_` + hex(SHA-256("lof:v1:" + kind + ":" + normalized)). */
function tokenize(kind, value) {
  const n = normalize(kind, value);
  return "lofh1_" + crypto.createHash("sha256").update("lof:v1:" + kind + ":" + n).digest("hex");
}

/** Display-safe form: bvn `222*****678`, phone `+234803****567`, email `a***@example.ng`, account `012****789`. */
function mask(kind, value) {
  const n = normalize(kind, value);
  switch (kind) {
    case "bvn": case "nin": return n.slice(0, 3) + "*****" + n.slice(-3);
    case "phone": return "+" + n.slice(0, 6) + "****" + n.slice(-3);
    case "email": { const [l, d] = n.split("@"); return l[0] + "***@" + d; }
    case "account": { const a = n.split(":")[1]; return a.slice(0, 3) + "****" + a.slice(-3); }
    case "ip": return n.includes(":") ? n.split(":").slice(0, 2).join(":") + ":****" : n.split(".").slice(0, 3).join(".") + ".*";
    default: return n.slice(0, 4) + "***";
  }
}

// ------------------------------------------------------------------------------------------------ money (integer kobo)
const I64_MAX = (1n << 63n) - 1n, I64_MIN = -(1n << 63n);
const MONEY_RE = /^(-?)(0|[1-9]\d{0,15})(?:\.(\d{1,2}))?$/;

/** Number or bigint -> bigint kobo. A number must be a safe integer; floats are refused. */
function kobo(x, what = "amount") {
  if (typeof x === "bigint") return x;
  if (typeof x === "number") {
    if (!Number.isSafeInteger(x)) throw bad("invalid_money", `${what} must be an integer number of kobo (a float or unsafe integer was given)`);
    return BigInt(x);
  }
  throw bad("invalid_money", `${what} must be a bigint or a safe integer of kobo`);
}
const inRange = (v) => { if (v > I64_MAX || v < I64_MIN) throw new RangeError("money overflow (outside int64 kobo)"); return v; };

const money = {
  /** "12.30" -> 1230n. A string is a naira amount; a number is already kobo and must be a safe integer. */
  parse(input) {
    if (typeof input === "bigint" || typeof input === "number") return inRange(kobo(input, "kobo"));
    if (typeof input !== "string") throw bad("invalid_money", "money.parse needs a decimal string or integer kobo");
    const m = MONEY_RE.exec(input);
    if (!m) throw bad("invalid_money", "not a valid amount (use digits with at most 2 decimals, no commas or exponents)");
    const v = BigInt(m[2]) * 100n + BigInt((m[3] || "").padEnd(2, "0") || "0");
    return m[1] ? -v : v;
  },
  /** 1230n -> "12.30". */
  format(k) {
    const v = kobo(k, "kobo");
    const neg = v < 0n, a = neg ? -v : v;
    return (neg ? "-" : "") + (a / 100n).toString() + "." + (a % 100n).toString().padStart(2, "0");
  },
  /** Largest remainder, ties to the lower index. Returns bigint[] that sums to total. */
  allocate(total, ratios) {
    let t = kobo(total, "total");
    if (!Array.isArray(ratios) || !ratios.length) throw bad("invalid_money", "ratios must be a non-empty array");
    const r = ratios.map((x) => { const b = kobo(x, "ratio"); if (b < 0n) throw bad("invalid_money", "ratios must not be negative"); return b; });
    const sum = r.reduce((a, b) => a + b, 0n);
    if (sum <= 0n) throw bad("invalid_money", "ratios must sum to more than zero");
    const neg = t < 0n; if (neg) t = -t;
    const parts = r.map((x) => (t * x) / sum);
    const rem = r.map((x, i) => ({ i, rem: (t * x) % sum }));
    let left = t - parts.reduce((a, b) => a + b, 0n);
    rem.sort((a, b) => (a.rem === b.rem ? a.i - b.i : a.rem > b.rem ? -1 : 1));
    for (let k = 0; left > 0n; k++, left--) parts[rem[k % rem.length].i] += 1n;
    return neg ? parts.map((p) => -p) : parts;
  },
  /** Fee in kobo, half up: (amount * bps + 5000) / 10000. */
  feeBps(amount, bps) {
    const a = kobo(amount, "amount"), b = kobo(bps, "bps");
    if (a < 0n || b < 0n) throw bad("invalid_money", "amount and bps must not be negative");
    return inRange((a * b + 5000n) / 10000n);
  },
  add(a, b) { return inRange(kobo(a) + kobo(b)); },
  sub(a, b) { return inRange(kobo(a) - kobo(b)); },
};

// ------------------------------------------------------------------------------------------------ NUBAN
const NUBAN_W = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3];
const bankCode6 = (b) => (/^(\d{3}|\d{6})$/.test(String(b)) ? String(b).padStart(6, "0") : null);
const nuban = {
  /** Check digit for a 9-digit serial under a 3 or 6 digit bank code. */
  checkDigit(bankCode, serial9) {
    const b = bankCode6(bankCode);
    if (!b) throw bad("invalid_bank_code", "bank code must be 3 or 6 digits");
    if (!/^\d{9}$/.test(String(serial9))) throw bad("invalid_account", "serial must be 9 digits");
    const digits = b + String(serial9);
    let s = 0;
    for (let i = 0; i < 15; i++) s += Number(digits[i]) * NUBAN_W[i];
    return (10 - (s % 10)) % 10;
  },
  valid(bankCode, account) {
    try {
      if (!/^\d{10}$/.test(String(account))) return false;
      return nuban.checkDigit(bankCode, String(account).slice(0, 9)) === Number(String(account)[9]);
    } catch (_) { return false; }
  },
};

// ------------------------------------------------------------------------------------------------ crypto
const SCRYPT = { N: 1 << 15, r: 8, p: 1, len: 32 };
const scryptAsync = (pw, salt, o) => new Promise((resolve, reject) => {
  crypto.scrypt(pw, salt, o.len, { N: o.N, r: o.r, p: o.p, maxmem: 256 * o.N * o.r + (1 << 20) }, (e, k) => (e ? reject(e) : resolve(k)));
});
const pwBuf = (v) => { if (typeof v !== "string" || v.length === 0) throw bad("invalid_pin", "pin must be a non-empty string"); return Buffer.from(v.normalize("NFKC"), "utf8"); };

const cryptoApi = {
  /** `scrypt$N$r$p$salt_b64$hash_b64` (N=2^15, r=8, p=1, 16-byte salt). */
  async hashPin(pin) {
    const salt = crypto.randomBytes(16);
    const h = await scryptAsync(pwBuf(pin), salt, SCRYPT);
    return ["scrypt", SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString("base64"), h.toString("base64")].join("$");
  },
  /** Constant-time verify. A malformed or over-expensive stored hash verifies false. */
  async verifyPin(pin, stored) {
    try {
      const parts = String(stored).split("$");
      if (parts.length !== 6 || parts[0] !== "scrypt") return false;
      const N = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]);
      if (!Number.isInteger(N) || N < 1 << 14 || N > 1 << 20 || (N & (N - 1)) !== 0 || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 4) return false;
      const salt = Buffer.from(parts[4], "base64"), want = Buffer.from(parts[5], "base64");
      if (salt.length < 8 || want.length < 16 || want.length > 64) return false;
      const got = await scryptAsync(pwBuf(pin), salt, { N, r, p, len: want.length });
      return got.length === want.length && crypto.timingSafeEqual(got, want);
    } catch (_) { return false; }
  },
  /** Header `t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>`; `now` is unix seconds (default: current time). */
  verifyWebhook(secret, body, header, now, toleranceS = 300) {
    try {
      if (!secret || typeof header !== "string") return false;
      let t = null; const sigs = [];
      for (const part of header.split(",")) {
        const i = part.indexOf("="); if (i < 0) continue;
        const k = part.slice(0, i).trim(), v = part.slice(i + 1).trim();
        if (k === "t") t = v; else if (k === "v1" && /^[0-9a-f]{64}$/i.test(v)) sigs.push(v.toLowerCase());
      }
      if (!t || !/^\d{1,12}$/.test(t) || !sigs.length) return false;
      const at = typeof now === "number" ? now : Math.floor(Date.now() / 1000);
      if (Math.abs(at - Number(t)) > toleranceS) return false;
      const data = Buffer.concat([Buffer.from(t + "."), Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8")]);
      const want = crypto.createHmac("sha256", secret).update(data).digest();
      let ok = false;
      for (const s of sigs) { if (crypto.timingSafeEqual(want, Buffer.from(s, "hex"))) ok = true; }
      return ok;
    } catch (_) { return false; }
  },
  /** AES-256-GCM. Output `lofe1.<nonce_b64>.<ct+tag_b64>` (standard base64, 12-byte random nonce, 16-byte tag appended). */
  seal(key32, plaintext, aad) {
    const key = keyBuf(key32);
    const nonce = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", key, nonce);
    if (aad !== undefined && aad !== null) c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), "utf8")), c.final(), c.getAuthTag()]);
    return "lofe1." + nonce.toString("base64") + "." + ct.toString("base64");
  },
  /** Returns the plaintext Buffer; throws LofError("decrypt_failed") when the key, aad or data do not match. */
  open(key32, sealed, aad) {
    const key = keyBuf(key32);
    const parts = String(sealed).split(".");
    if (parts.length !== 3 || parts[0] !== "lofe1") throw bad("decrypt_failed", "not a lofe1 value");
    try {
      const nonce = Buffer.from(parts[1], "base64"), ct = Buffer.from(parts[2], "base64");
      if (nonce.length !== 12 || ct.length < 16) throw new Error("shape");
      const d = crypto.createDecipheriv("aes-256-gcm", key, nonce);
      if (aad !== undefined && aad !== null) d.setAAD(Buffer.from(aad));
      d.setAuthTag(ct.subarray(ct.length - 16));
      return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
    } catch (_) { throw bad("decrypt_failed", "could not decrypt (wrong key, aad or tampered data)"); }
  },
};
function keyBuf(k) {
  const b = Buffer.isBuffer(k) || k instanceof Uint8Array ? Buffer.from(k) : null;
  if (!b || b.length !== 32) throw bad("invalid_key", "key must be exactly 32 bytes (Buffer or Uint8Array)");
  return b;
}

// ------------------------------------------------------------------------------------------------ client
const CATEGORIES = ["fraud_confirmed", "account_takeover", "mule", "synthetic_identity", "chargeback_abuse", "insider", "attack_ip", "phishing", "leaked_identity"];
const OUTCOMES = ["fraud", "legit", "chargeback", "mule"];
const RAW_PII_KEYS = ["bvn", "nin", "phone", "email", "account_number", "account_no", "msisdn"];

const slug = (v, what) => { const s = String(v); if (!/^[A-Za-z0-9._-]{1,128}$/.test(s)) throw bad("invalid", `${what} is not valid`); return s; };
function koboField(obj, key) {
  if (obj[key] === undefined || obj[key] === null) return;
  const v = obj[key];
  if (typeof v === "bigint") {
    if (v > BigInt(Number.MAX_SAFE_INTEGER) || v < BigInt(Number.MIN_SAFE_INTEGER)) throw bad("invalid_money", `${key} is too large for a JSON number; split it`);
    obj[key] = Number(v);
  } else if (!Number.isSafeInteger(v)) throw bad("invalid_money", `${key} must be an integer number of kobo, never a float`);
}
/** {kind, token} or {kind, value}: values are tokenised here so raw identifiers never reach the network. */
function prepIdent(i) {
  if (!i || typeof i !== "object") throw bad("invalid", "identifier must be an object {kind, token|value}");
  if (i.token !== undefined) {
    if (!KINDS.includes(i.kind) || !TOKEN_RE.test(i.token)) throw bad("invalid_token", "token must be a lofh1_ token (use lof.tokenize)");
    return { kind: i.kind, token: i.token };
  }
  if (i.value === undefined) throw bad("invalid", "identifier needs a token or a value");
  return { kind: i.kind, token: tokenize(i.kind, i.value) };
}
const prepIdents = (a) => (a === undefined ? undefined : (Array.isArray(a) ? a : (() => { throw bad("invalid", "identifiers must be an array"); })()).map(prepIdent));
function noRawPii(o, where) {
  for (const k of Object.keys(o || {})) if (RAW_PII_KEYS.includes(k.toLowerCase())) throw bad("raw_pii", `${where}.${k} looks like a raw identifier; send tokens only`);
}
function prepAssess(req) {
  if (!req || typeof req !== "object") throw bad("invalid", "assessment request must be an object");
  noRawPii(req, "request"); noRawPii(req.context, "context");
  const r = { ...req };
  if (r.identifiers !== undefined) r.identifiers = prepIdents(r.identifiers);
  if (r.beneficiary) r.beneficiary = { ...r.beneficiary, ...(r.beneficiary.identifiers !== undefined ? { identifiers: prepIdents(r.beneficiary.identifiers) } : {}) };
  if (r.device) {
    const d = { ...r.device };
    if (d.id !== undefined && d.token === undefined) { d.token = tokenize("device", d.id); }
    delete d.id;
    if (d.token !== undefined && !TOKEN_RE.test(d.token)) throw bad("invalid_token", "device.token must be a lofh1_ token");
    r.device = d;
  }
  koboField(r, "amount_kobo");
  return r;
}

function inBrowser() { return typeof window !== "undefined"; }

/** The `lof` namespace over a products Client (needs `c._exec`). Server side only. */
function api(c) {
  const guard = () => {
    if (inBrowser()) throw new (require("./products.cjs").ApiError)(0, "browser", "LOF client calls need your secret API key and must run on a server, never in a browser or mobile app.");
  };
  const key = (o) => (o && o.idempotencyKey) || crypto.randomUUID();
  const get = async (p, qy) => { guard(); return (await c._exec("GET", p, undefined, qy, undefined, { retry: true })).value; };
  const send = async (method, p, body, idem) => {
    guard();
    return (await c._exec(method, p, body, undefined, { "Idempotency-Key": String(idem).slice(0, 255) }, { retry: true })).value;
  };
  const methods = {
    status: () => get("lof/status"),
    overview: () => get("lof/overview"),
    /** Score an event. Raw identifiers given as {kind, value} are tokenised locally. Amounts are integer kobo. */
    assess(req, o) { const body = prepAssess(req); return send("POST", "lof/assess", body, (o && o.idempotencyKey) || (body.event_id ? "assess:" + body.event_id : null) || crypto.randomUUID()); },
    outcome(assessmentId, outcome, o) {
      if (!OUTCOMES.includes(outcome)) throw bad("invalid", `outcome must be one of ${OUTCOMES.join(", ")}`);
      return send("POST", `lof/assessments/${slug(assessmentId, "assessment id")}/outcome`, { outcome }, key(o));
    },
    assessments: (qy) => get("lof/assessments", qy),
    /** Consortium lookup: { identifiers: [{kind, token|value}], ips: [...] }. */
    check(req, o) {
      const body = { identifiers: prepIdents((req && req.identifiers) || []), ips: ((req && req.ips) || []).map((ip) => { if (!canonIp(ip)) throw bad("invalid_identifier", "not a valid ip"); return canonIp(ip); }) };
      return send("POST", "lof/consortium/check", body, key(o));
    },
    /** Report a bad actor: { kind, token|value|ip, category, description, evidence_refs, occurred_at }. */
    report(req, o) {
      if (!req || !CATEGORIES.includes(req.category)) throw bad("invalid", `category must be one of ${CATEGORIES.join(", ")}`);
      const body = { kind: req.kind, category: req.category, description: String(req.description || "").slice(0, 2000), evidence_refs: req.evidence_refs || [], occurred_at: req.occurred_at };
      if (req.kind === "ip" || req.ip) { body.kind = "ip"; body.ip = canonIp(req.ip || req.value); if (!body.ip) throw bad("invalid_identifier", "not a valid ip"); }
      else { const i = prepIdent({ kind: req.kind, token: req.token, value: req.value }); body.token = i.token; }
      return send("POST", "lof/consortium/reports", body, key(o));
    },
    reports: () => get("lof/consortium/reports"),
    /** Post a lof.manifest/1 manifest (from scan()); resolves to the posture run. Call latestPosture() to read the last run. */
    posture(manifest, o) {
      if (!manifest || manifest.schema !== "lof.manifest/1") throw bad("invalid", "manifest must be a lof.manifest/1 object (see scan())");
      return send("POST", "lof/posture", manifest, key(o));
    },
    latestPosture: () => get("lof/posture"),
    ledgerSnapshot(snap, o) {
      if (!snap || typeof snap !== "object") throw bad("invalid", "snapshot must be an object");
      const body = { ...snap, accounts: (snap.accounts || []).map((a) => { const x = { ...a }; koboField(x, "balance_kobo"); return x; }) };
      koboField(body, "bank_balance_kobo"); koboField(body, "tolerance_kobo");
      return send("POST", "lof/ledger/snapshots", body, key(o));
    },
    sweep(s, o) { const body = { ...s }; koboField(body, "amount_kobo"); return send("POST", "lof/ledger/sweeps", body, key(o)); },
    ledger: () => get("lof/ledger"),
    policyGet: () => get("lof/policy"),
    policyPut(policy, o) { const body = { ...policy }; koboField(body, "new_device_cap_kobo"); return send("PUT", "lof/policy", body, key(o)); },
  };
  // every method resolves or rejects (never throws synchronously), and refuses to run in a browser
  const out = {};
  for (const [name, fn] of Object.entries(methods)) out[name] = async (...a) => { guard(); return fn(...a); };
  // v2 namespaces (cases, reports.*, webhooks, screen, vault, audit, rules, bot, net, wall, ai). Same rules: never throws synchronously, refuses browsers.
  const SYNC = new Set(["audit.verifyChain", "webhooks.verify"]);
  const wrap = (node, path) => {
    if (typeof node === "function") {
      const f = SYNC.has(path) ? node : async (...a) => { guard(); return node(...a); };
      for (const k of Object.keys(node)) f[k] = wrap(node[k], path + "." + k);
      return f;
    }
    if (node && typeof node === "object" && !Array.isArray(node)) { const o = {}; for (const k of Object.keys(node)) o[k] = wrap(node[k], path ? path + "." + k : k); return o; }
    return node;
  };
  const v2 = require("./lof/client.cjs").build(c, { get, send, key, legacy: out, verifyWebhook: (...a) => cryptoApi.verifyWebhook(...a) });
  for (const [k, v] of Object.entries(v2)) out[k] = wrap(v, k);
  return out;
}

/** A standalone LOF client: `createClient({ apiKey, baseUrl, fetch })` -> the `lof` namespace. */
function createClient(opts) {
  const { Client } = require("./products.cjs");
  return new Client(opts).lof;
}

const ROUTES = {
  "lof.status": "GET lof/status", "lof.overview": "GET lof/overview", "lof.assess": "POST lof/assess",
  "lof.outcome": "POST lof/assessments/{id}/outcome", "lof.assessments": "GET lof/assessments", "lof.check": "POST lof/consortium/check",
  "lof.report": "POST lof/consortium/reports", "lof.reports": "GET lof/consortium/reports", "lof.posture": "POST lof/posture",
  "lof.latestPosture": "GET lof/posture", "lof.ledgerSnapshot": "POST lof/ledger/snapshots", "lof.sweep": "POST lof/ledger/sweeps",
  "lof.ledger": "GET lof/ledger", "lof.policyGet": "GET lof/policy", "lof.policyPut": "PUT lof/policy",
  ...require("./lof/client.cjs").ROUTES,
};

const scanner = () => require("./lof-scan.cjs");
const L = (f) => require("./lof/" + f + ".cjs");
const session = L("session"), wafm = L("waf"), url = L("urlguard"), bundle = L("bundle"), auditm = L("audit"), extras = L("extras"), guardm = L("guard"), jwt = L("jwt");
module.exports = {
  LofError, KINDS, CATEGORIES, OUTCOMES, ROUTES,
  tokenize, normalize, mask, money, nuban, crypto: cryptoApi,
  api, createClient,
  scan: (dir, opts) => scanner().scan(dir, opts),
  koboPlan: (dir, opts) => scanner().koboPlan(dir, opts),
  renderKoboPlan: (plan) => scanner().renderKoboPlan(plan),
  // v2 server helpers (docs/lof/CONTRACT-v2.md section J)
  jwt, session: session.session, cookie: session.cookie, refresh: session.refresh, csrf: session.csrf, nonce: session.nonce, signRequest: session.signRequest,
  headers: wafm.headers, waf: wafm.waf,
  url: { safeOutbound: url.safeOutbound, safeFetch: url.safeFetch, safeRedirect: url.safeRedirect, isBlockedIp: url.isBlockedIp },
  bundle: { canonical: bundle.canonical, sign: bundle.signBundle, verify: bundle.verifyBundle, globMatch: bundle.globMatch, matchRoute: bundle.matchRoute, evaluate: bundle.evaluate, evaluateRequest: bundle.evaluateRequest, client: bundle.bundleClient, RateLimiter: bundle.RateLimiter },
  auditChain: { hash: auditm.chainHash, verify: auditm.verifyChain, next: auditm.nextEvent, GENESIS: auditm.GENESIS },
  guard: { create: guardm.createGuard, hardenServer: guardm.hardenServer, EventQueue: guardm.EventQueue },
  extras,
};
