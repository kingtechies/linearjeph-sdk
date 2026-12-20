"use strict";
/**
 * Policy bundle (docs/lof/CONTRACT-v2.md sections O, P, R): signature check, route glob matching and the local evaluator.
 *
 * Bundle shape (docs/lof/vectors-v2-firewall.json, built by apps/api-core/lofwall/services.py): { version, issued_at, ttl_s, fail_open, routes:[{id, pattern, methods[], label, mode, money, rules{...}}],
 *   bans:[{id, kind, value, scope:"app"|{routes:[ids]}, action, expires_at|null}], allow:[{kind, value}], lockdown:{maintenance, money}, vpatch:{mode, rules}, ai_agent_uas[],
 *   intel:{tor_cidrs[], datacenter_cidrs_compact[], indicators[]}, signature }. Integers only. Times are unix seconds.
 *
 * Glob (section R, with these exact edge rules, also in vectors-v2.json): paths are compared lower-case, query and fragment removed,
 * percent-decoded once, `.`/`..`/empty segments resolved, one trailing slash ignored. A pattern segment `*` matches exactly one non-empty
 * segment; a segment with `*` inside (`*.png`) matches any characters except `/` within that segment; `**` as the LAST segment matches
 * any remainder, including nothing (`/api/**` matches `/api`, `/api/` and `/api/a/b`).
 */
const net = require("node:net");
const { bad, hmacHex, safeEqual, canonicalJson, nowS } = require("./util.cjs");
const { groups6 } = require("./urlguard.cjs");

const BUNDLE_KEY_RE = /^lofbk_[A-Za-z0-9_-]{43}$/;
const canonical = canonicalJson;
const stripSig = (b) => { const c = { ...b }; delete c.signature; return c; };

/** hex HMAC-SHA256 over canonical(bundle without "signature"). The HMAC key is the UTF-8 bytes of the whole `lofbk_...` string. */
function signBundle(bundle, key) {
  if (!BUNDLE_KEY_RE.test(String(key))) throw bad("invalid_bundle_key", "bundle key must be lofbk_ followed by 43 base64url characters");
  return hmacHex(Buffer.from(String(key), "utf8"), canonical(stripSig(bundle)));
}
/** True only when the bundle carries a valid signature. Never throws. */
function verifyBundle(bundle, key) {
  try {
    if (!bundle || typeof bundle !== "object" || typeof bundle.signature !== "string" || !/^[0-9a-f]{64}$/.test(bundle.signature)) return false;
    return safeEqual(bundle.signature, signBundle(bundle, key));
  } catch (_) { return false; }
}

// ------------------------------------------------------------------------------------------------ path and glob
function normalizePath(p) {
  let s = String(p || "/").split(/[?#]/)[0];
  try { s = decodeURIComponent(s); } catch (_) { /* keep raw */ }
  s = s.replace(/\\/g, "/").toLowerCase();
  const out = [];
  for (const seg of s.split("/")) { if (seg === "" || seg === ".") continue; if (seg === "..") out.pop(); else out.push(seg); }
  return out;
}
function segMatch(pat, seg) {
  if (pat === "*") return seg.length > 0;
  if (!pat.includes("*")) return pat === seg;
  const re = new RegExp("^" + pat.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*") + "$");
  return re.test(seg);
}
function globMatch(pattern, path) {
  const pat = String(pattern).toLowerCase().split("/").filter((x) => x !== "");
  const segs = normalizePath(path);
  for (let i = 0; i < pat.length; i++) {
    if (pat[i] === "**" && i === pat.length - 1) return true;
    if (i >= segs.length || !segMatch(pat[i], segs[i])) return false;
  }
  return pat.length === segs.length;
}
const methodMatch = (methods, m) => !Array.isArray(methods) || !methods.length || methods.some((x) => String(x).toUpperCase() === String(m).toUpperCase() || x === "*");
/** First route in bundle order matching path and method, or null. */
function matchRoute(bundle, method, path) {
  for (const r of (bundle && bundle.routes) || []) if (globMatch(r.pattern, path) && methodMatch(r.methods, method)) return r;
  return null;
}

// ------------------------------------------------------------------------------------------------ CIDR
function ipBits(ip) {
  const s = String(ip).trim();
  if (net.isIPv4(s)) return { v: 4, n: s.split(".").reduce((a, b) => (a << 8n) | BigInt(b), 0n), bits: 32 };
  const g = groups6(s);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return { v: 4, n: (BigInt(g[6]) << 16n) | BigInt(g[7]), bits: 32 };   // ::ffff:a.b.c.d is that v4
  return { v: 6, n: g.reduce((a, b) => (a << 16n) | BigInt(b), 0n), bits: 128 };
}
function parseCidr(c) {
  const [a, p] = String(c).split("/");
  const b = ipBits(a);
  if (!b) return null;
  const len = p === undefined ? b.bits : Number(p);
  if (!Number.isInteger(len) || len < 0 || len > b.bits) return null;
  const shift = BigInt(b.bits - len);
  return { v: b.v, base: b.n >> shift, shift };
}
const cidrCache = new Map();
function inCidr(ip, cidr) {
  let c = cidrCache.get(cidr);
  if (c === undefined) { c = parseCidr(cidr); if (cidrCache.size > 50000) cidrCache.clear(); cidrCache.set(cidr, c); }
  const b = ipBits(ip);
  return !!(c && b && b.v === c.v && (b.n >> c.shift) === c.base);
}
const inAny = (ip, list) => Array.isArray(list) && list.some((c) => inCidr(ip, c));
const asList = (v) => (typeof v === "string" ? v.split(/[\s,]+/).filter(Boolean) : Array.isArray(v) ? v : []);

// ------------------------------------------------------------------------------------------------ rate limiter (bounded, in-memory)
class RateLimiter {
  constructor(o = {}) { this.max = o.maxKeys || 100000; this.m = new Map(); this.now = o.now || (() => Date.now()); }
  /** Fixed window counter. Returns { allowed, count, retryAfter (s) }. */
  hit(key, limit, windowS) {
    const t = this.now();
    let e = this.m.get(key);
    if (!e || e.reset <= t) {
      if (this.m.size >= this.max) { for (const [k, v] of this.m) { if (v.reset <= t) this.m.delete(k); } while (this.m.size >= this.max) this.m.delete(this.m.keys().next().value); }
      e = { n: 0, reset: t + windowS * 1000 }; this.m.set(key, e);
    }
    e.n += 1;
    return { allowed: e.n <= limit, count: e.n, retryAfter: Math.max(1, Math.ceil((e.reset - t) / 1000)) };
  }
}

// ------------------------------------------------------------------------------------------------ evaluator
// Port of apps/api-core/lofwall/evaluate.py (the server wins). Verified against docs/lof/vectors-v2-firewall.json.
const toS = (v) => (v === null || v === undefined ? null : typeof v === "number" ? v : Number.isFinite(Date.parse(v)) ? Math.floor(Date.parse(v) / 1000) : null);
const expired = (e, at) => { const t = toS(e && e.expires_at); return t !== null && at >= t; };
const ipEq = (a, b) => { const x = ipBits(a), y = ipBits(b); return !!(x && y && x.v === y.v && x.n === y.n); };

function wildMatch(pattern, text) {
  const p = String(pattern).toLowerCase(), t = String(text).toLowerCase();
  if (!p.includes("*")) return p === t;
  const parts = p.split("*");
  if (!t.startsWith(parts[0])) return false;
  let pos = parts[0].length;
  for (const part of parts.slice(1, -1)) { const i = t.indexOf(part, pos); if (i < 0) return false; pos = i + part.length; }
  const last = parts[parts.length - 1];
  return t.endsWith(last) && t.length - last.length >= pos;
}

function entryMatches(kind, value, r) {
  const v = value === null || value === undefined ? "" : String(value);
  switch (kind) {
    case "ip": return !!r.ip && ipEq(v, r.ip);
    case "cidr": return !!r.ip && inCidr(r.ip, v);
    case "country": return !!r.country && v.toUpperCase() === r.country;
    case "asn": { const n = v.toUpperCase().replace(/^AS/, ""); return r.asn !== null && /^\d+$/.test(n) && Number(n) === r.asn; }
    case "device": return !!r.device_token && v === r.device_token;
    case "account": return !!r.account_ref && v === r.account_ref;
    case "identifier": return r.identifiers.includes(v);
    case "user_agent": return !!r.ua && wildMatch(v, r.ua);
    case "ja3": return !!r.ja3 && v.toLowerCase() === r.ja3;
    case "ja4": return !!r.ja4 && v.toLowerCase() === r.ja4;
    default: return false;
  }
}
/** Ban scope: "app" (whole app) or {routes:[ids]}; a bare id list is accepted too. */
const banScope = (s) => (s && !Array.isArray(s) && typeof s === "object" ? (Array.isArray(s.routes) ? s.routes : []) : Array.isArray(s) ? s : []);

function inHours(hours, at) {
  const windows = hours.allow || [];
  if (!windows.length) return true;
  const mins = (tz) => { const f = new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(new Date(at * 1000)); return Number(f.find((p) => p.type === "hour").value) * 60 + Number(f.find((p) => p.type === "minute").value); };
  let m;
  try { m = mins(hours.tz || "UTC"); } catch (_) { m = mins("UTC"); }
  const hm = (t) => { const [h, mm] = String(t).split(":"); return Number(h) * 60 + Number(mm); };
  for (const w of windows) {
    const s = hm(w[0]), e = hm(w[1]);
    if (s === e || (s < e && s <= m && m < e) || (s > e && (m >= s || m < e))) return true;
  }
  return false;
}

const intOrNull = (v) => { if (typeof v === "boolean" || v === null || v === undefined) return null; const n = Number(v); return Number.isFinite(n) ? Math.trunc(n) : null; };
function normReq(req) {
  req = req || {};
  const ip = req.ip ? String(req.ip).trim() : "";
  return {
    method: String(req.method || "GET").toUpperCase(), path: String(req.path || "/"), ip: ip && ipBits(ip) ? ip : null,
    country: String(req.country || "").toUpperCase(), asn: intOrNull(req.asn), ua: String(req.ua || ""),
    account_ref: String(req.account_ref || ""), device_token: String(req.device_token || ""),
    ja3: String(req.ja3 || "").toLowerCase(), ja4: String(req.ja4 || "").toLowerCase(), body_kb: intOrNull(req.body_kb), at: intOrNull(req.at) || 0,
    bot_verdict: req.bot_verdict || null, rate_ip: intOrNull(req.rate_ip_count) || 0, rate_account: intOrNull(req.rate_account_count) || 0,
    waf_hit: req.waf_hit || null, challenge_passed: !!req.challenge_passed, identifiers: Array.isArray(req.identifiers) ? req.identifiers.map(String) : [],
  };
}
const D = (decision, rule, reason) => ({ decision, rule, reason });
function botDecision(policy, verdict) {
  if (!policy || policy === "allow" || !["bot", "suspicious", "verified_bot"].includes(verdict)) return null;
  if (policy === "allow_verified") { if (verdict === "bot") return ["block", "bot_block"]; if (verdict === "suspicious") return ["challenge", "bot_challenge"]; }
  else if (policy === "challenge") { if (verdict === "bot" || verdict === "suspicious") return ["challenge", "bot_challenge"]; }
  else if (policy === "block") return ["block", "bot_block"];
  return null;
}
const upList = (l) => (Array.isArray(l) ? l : []).map((x) => String(x).toUpperCase());

/**
 * Evaluate a request against a verified bundle. request: { method, path, ip, country, asn, ua, account_ref, device_token, ja3, ja4, body_kb, at,
 * bot_verdict, rate_ip_count, rate_account_count, waf_hit, challenge_passed }. Returns { decision: allow|challenge|block|rate_limited, rule, reason }
 * with the same machine codes as the server firewall (see apps/api-core/lofwall/evaluate.py for the order).
 */
function evaluateRequest(bundle, request) {
  bundle = bundle || {};
  const r = normReq(request), at = r.at;
  const route = matchRoute(bundle, r.method, r.path);
  const allowed = (bundle.allow || []).some((a) => entryMatches(a.kind || "", a.value, r) && !expired(a, at));
  const intel = bundle.intel || {}, lock = bundle.lockdown || {};
  const notes = [];
  const finish = (rt, assess) => {
    if (notes.length) return D("allow", notes[0][0], notes[0][1]);
    if (!rt) return D("allow", null, "no_route");
    if (assess) return D("allow", "route:" + rt.id, "assess:" + assess);
    return D("allow", "route:" + rt.id, "ok");
  };
  // 2. bans, then intel indicators
  if (!allowed) {
    for (const b of bundle.bans || []) {
      if (expired(b, at)) continue;
      const scope = banScope(b.scope);
      if (scope.length && (!route || !scope.includes(route.id))) continue;
      if (!entryMatches(b.kind || "", b.value, r)) continue;
      const rule = "ban:" + b.id, action = b.action || "block";
      if (action === "block") return D("block", rule, "ban_block");
      if (action === "challenge") return D("challenge", rule, "ban_challenge");
      if (action === "step_up") return D("challenge", rule, "ban_step_up");
      if (action === "review") notes.push([rule, "ban_review"]);
    }
    for (const ind of intel.indicators || []) {
      if ((ind.type === "ip" || ind.type === "cidr") && !expired(ind, at) && entryMatches(ind.type, ind.value, r)) return D("block", "indicator", "indicator");
    }
  }
  // 3. maintenance lockdown
  const maint = lock.maintenance || {};
  if (maint.active && !allowed) {
    if (!(r.ip && inAny(r.ip, maint.allow_ips || [])) && !(maint.allow_paths || []).some((p) => globMatch(p, r.path))) return D("block", "lockdown.maintenance", "maintenance");
  }
  // 4. virtual patches
  const vp = bundle.vpatch || {};
  if (vp.mode === "report" || vp.mode === "block") {
    for (const v of vp.rules || []) {
      const vm = (v.methods || []).map((m) => String(m).toUpperCase());
      if (vm.length && !vm.includes(r.method)) continue;
      if (globMatch(v.path || "", r.path)) {
        if (vp.mode === "block") return D("block", "vpatch:" + v.id, "vpatch");
        notes.push(["vpatch:" + v.id, "report:vpatch"]);
        break;
      }
    }
  }
  if (!route) return finish(null, null);
  const rid = route.id;
  // 5. money kill switch
  if (route.money && (lock.money || {}).active) return D("block", "lockdown.money", "money_locked");
  // 6. route rules
  const rules = route.rules || {}, reportMode = route.mode === "report";
  const fail = (key, code, decision = "block") => {
    if (reportMode) { notes.push([`route:${rid}.${key}`, "report:" + code]); return null; }
    return D(decision, `route:${rid}.${key}`, code);
  };
  let res = null;
  const ip = r.ip;
  if (rules.ip_deny && rules.ip_deny.length && ip && inAny(ip, rules.ip_deny)) res = fail("ip_deny", "ip_deny");
  if (!res && rules.ip_allow && rules.ip_allow.length && !(ip && inAny(ip, rules.ip_allow))) res = fail("ip_allow", "ip_not_allowed");
  if (!res && rules.country_deny && rules.country_deny.length && r.country && upList(rules.country_deny).includes(r.country)) res = fail("country_deny", "country_deny");
  if (!res && rules.country_allow && rules.country_allow.length && !upList(rules.country_allow).includes(r.country)) res = fail("country_allow", "country_not_allowed");
  if (!res && rules.asn_deny && rules.asn_deny.length && r.asn !== null && rules.asn_deny.map((a) => Number(a)).includes(r.asn)) res = fail("asn_deny", "asn_deny");
  if (!res && rules.block_tor && ip && inAny(ip, intel.tor_cidrs || [])) res = fail("block_tor", "tor");
  if (!res && rules.block_datacenter && ip && inAny(ip, intel.datacenter_cidrs_compact || [])) res = fail("block_datacenter", "datacenter");
  let verdict = r.bot_verdict;
  if (!verdict && r.ua && (bundle.ai_agent_uas || []).some((s) => r.ua.toLowerCase().includes(String(s).toLowerCase()))) verdict = "ai_agent";
  if (!res && verdict === "ai_agent") {
    if (rules.ai_agents === "block") res = fail("ai_agents", "ai_agent_block");
    else if (rules.ai_agents === "challenge") res = fail("ai_agents", "ai_agent_challenge", "challenge");
  }
  if (!res) { const bd = botDecision(rules.bots, verdict); if (bd) res = fail("bots", bd[1], bd[0]); }
  const rate = rules.rate || {};
  if (!res && rate.per_ip && r.rate_ip > Number(rate.per_ip)) res = fail("rate", "rate_ip", "rate_limited");
  if (!res && rate.per_account && r.account_ref && r.rate_account > Number(rate.per_account)) res = fail("rate", "rate_account", "rate_limited");
  if (!res && rules.hours && !inHours(rules.hours, at)) res = fail("hours", "outside_hours");
  if (!res && rules.max_body_kb !== undefined && rules.max_body_kb !== null && r.body_kb !== null && r.body_kb > Number(rules.max_body_kb)) res = fail("max_body_kb", "body_too_large");
  if (!res && (rules.waf === "report" || rules.waf === "block") && r.waf_hit) {
    if (rules.waf === "block") res = fail("waf", "waf_block"); else notes.push([`route:${rid}.waf`, "report:waf"]);
  }
  if (!res && rules.require_challenge && !r.challenge_passed) res = fail("require_challenge", "challenge_required", "challenge");
  return res || finish(route, rules.assess_event);
}

const R = (action, reason, extra) => ({ action, reason, ...extra });
const VERDICTS = ["human", "likely_human", "suspicious", "bot", "ai_agent", "verified_bot"];
/**
 * Guard-facing evaluator: maps a guard context onto evaluateRequest.
 * ctx: { method, path, ip, country, asn, ua, account, device, identifiers[], ja3, ja4, bodyKb, now (unix s), bot:{verdict}, waf:{score}, challengePassed,
 *        limiter ({hit}), rateIpCount, rateAccountCount, wafHit }
 * Returns { action: allow|challenge|block|rate_limited|pending, decision, rule, reason, route, status?, retryAfter?, assess_event?, need?, review? }.
 * `pending` means a rule needs data the caller has not supplied yet (need: "bot" | "waf" | "challenge"): set ctx.bot / ctx.waf / ctx.challengePassed and call again.
 */
function evaluate(bundle, ctx) {
  const now = ctx.now || nowS();
  const route = bundle ? matchRoute(bundle, ctx.method, ctx.path) : null;
  const out = { route: route ? route.id : null };
  if (!bundle) return R("allow", "no_bundle", { ...out, decision: "allow", rule: null });
  const rules = (route && route.rules) || {};
  let retryAfter;
  let rip = ctx.rateIpCount, racc = ctx.rateAccountCount;
  const rate = rules.rate;
  if (rate && ctx.limiter && rip === undefined && racc === undefined) {
    const w = rate.window_s || 60;
    if (rate.per_ip && ctx.ip) { const x = ctx.limiter.hit(`rt:${route.id}:ip:${ctx.ip}`, rate.per_ip, w); rip = x.count; if (!x.allowed) retryAfter = x.retryAfter; }
    if (rate.per_account && ctx.account && retryAfter === undefined) { const x = ctx.limiter.hit(`rt:${route.id}:acct:${ctx.account}`, rate.per_account, w); racc = x.count; if (!x.allowed) retryAfter = x.retryAfter; }
  }
  const bv = ctx.botVerdict || (ctx.bot && ctx.bot.verdict);
  const req = {
    method: ctx.method, path: ctx.path, ip: ctx.ip, country: ctx.country, asn: ctx.asn, ua: ctx.ua, account_ref: ctx.account, device_token: ctx.device,
    identifiers: ctx.identifiers, ja3: ctx.ja3 || ctx.ja, ja4: ctx.ja4, body_kb: ctx.bodyKb, at: now, bot_verdict: VERDICTS.includes(bv) ? bv : null,
    rate_ip_count: rip, rate_account_count: racc, waf_hit: ctx.wafHit || (ctx.waf && (ctx.waf.score >= 60 || ctx.waf.block) ? "waf" : null), challenge_passed: !!ctx.challengePassed,
  };
  const d = evaluateRequest(bundle, req);
  const res = { ...out, action: d.decision, decision: d.decision, rule: d.rule, reason: d.reason };
  if (d.decision === "rate_limited" && retryAfter !== undefined) res.retryAfter = retryAfter;
  if (d.reason === "body_too_large") res.status = 413;
  if (d.reason === "ban_review") res.review = true;
  if (d.reason.startsWith("assess:")) res.assess_event = d.reason.slice(7);
  if (d.decision === "allow" && route && !/^(ban:|vpatch:)/.test(d.rule || "")) {
    const need = (rules.ai_agents === "challenge" || rules.ai_agents === "block" || (rules.bots && rules.bots !== "allow")) && bv === undefined && ctx.bot === undefined ? "bot"
      : (rules.waf === "block" || rules.waf === "report") && ctx.waf === undefined && ctx.wafHit === undefined ? "waf"
      : rules.require_challenge && ctx.challengePassed === undefined ? "challenge" : null;
    if (need) return R("pending", need, { ...out, need });
  }
  return res;
}

// ------------------------------------------------------------------------------------------------ bundle client
/**
 * Fetches, verifies and caches the signed bundle. opts: { baseUrl, apiKey, key (lofbk_...), fetch, ttlMs (60000), staleMs (3600000, how long a
 * cached bundle may be used after fetches fail), timeoutMs (800), onWarn(msg), now }. A bundle with a bad signature, or an older `version`
 * than the cached one (rollback), is discarded with a warning and the last good bundle is kept.
 */
function bundleClient(opts) {
  const key = opts.key;
  if (!BUNDLE_KEY_RE.test(String(key))) throw bad("invalid_bundle_key", "bundle key must be lofbk_ followed by 43 base64url characters");
  const ttl = opts.ttlMs === undefined ? 60000 : opts.ttlMs, stale = opts.staleMs === undefined ? 3600000 : opts.staleMs;
  const now = opts.now || (() => Date.now());
  const warn = opts.onWarn || (() => {});
  const baseUrl = String(opts.baseUrl || "https://linearjeph.cc").replace(/\/+$/, "");
  let cached = null, etag = null, fetchedAt = 0, goodAt = 0, backoffUntil = 0, inflight = null;
  async function refresh() {
    const f = opts.fetch || fetch;
    const headers = { Authorization: "Bearer " + opts.apiKey, Accept: "application/json" };
    if (etag && cached) headers["If-None-Match"] = etag;
    const res = await f(baseUrl + "/api/v1/lof/net/policy-bundle", { headers, signal: AbortSignal.timeout(opts.timeoutMs || 800) });
    if (res.status === 304 && cached) { fetchedAt = goodAt = now(); return cached; }
    if (!res.ok) throw new Error("bundle fetch HTTP " + res.status);
    const b = JSON.parse(await res.text());
    if (!verifyBundle(b, key)) { warn("policy bundle signature invalid; keeping last good bundle"); throw new Error("bad signature"); }
    if (cached && Number.isInteger(b.version) && Number.isInteger(cached.version) && b.version < cached.version) { warn("policy bundle version went backwards; ignored"); throw new Error("rollback"); }
    cached = b; etag = res.headers && res.headers.get ? res.headers.get("etag") : null; fetchedAt = goodAt = now();
    return cached;
  }
  return {
    /** The current verified bundle, or null when none is available (the caller decides fail-open or fail-closed). */
    async get() {
      const t = now();
      if (cached && t - fetchedAt < ttl) return cached;
      if (t < backoffUntil) return cached && t - goodAt < stale ? cached : null;
      if (!inflight) {
        inflight = refresh().catch((e) => { backoffUntil = now() + Math.min(10000, ttl); if (!/bad signature|rollback/.test(String(e && e.message))) warn("policy bundle fetch failed: " + (e && e.message)); return null; })
          .finally(() => { inflight = null; });
      }
      const r = await inflight;
      if (r) return r;
      return cached && now() - goodAt < stale ? cached : null;
    },
    peek: () => cached,
  };
}

module.exports = { canonical, signBundle, verifyBundle, globMatch, normalizePath, matchRoute, inCidr, evaluate, evaluateRequest, RateLimiter, bundleClient, BUNDLE_KEY_RE };
