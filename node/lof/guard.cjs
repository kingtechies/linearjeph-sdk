"use strict";
/**
 * LOF framework guards: one framework-neutral core plus Express/Connect, Fastify, NestJS and Next.js adapters.
 * Contract: docs/lof/CONTRACT-v2.md sections F, J, O, R.
 *
 * Per request the core runs: request id -> client IP (only trusted proxy hops) -> global rate limit -> body-size limit -> cost budget -> CSRF on
 * unsafe methods -> signed policy bundle (bans, route rules in section O order) -> bot classify / challenge-pass verification -> WAF ->
 * assess on configured money routes -> security headers. Events are batched back to net/events through a bounded queue.
 * Network calls (bundle, classify, verify, assess) use a hard timeout (default 800 ms). Default is fail-open with a warning;
 * `failClosed: true` answers 503 instead. Responses carry `LOF-Request-Id`.
 */
const crypto = require("node:crypto");
const { bad, nowS } = require("./util.cjs");
const { csrf: csrfApi, cookie } = require("./session.cjs");
const { waf, headers: hdrs } = require("./waf.cjs");
const bundleMod = require("./bundle.cjs");

const SENSITIVE_HDR = /^(cookie|authorization|proxy-authorization|x-api-key|x-csrf-token|x-xsrf-token|set-cookie)$|token|secret|session|password|auth/i;
const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];
const BODY = {
  blocked: [403, "blocked", "Request blocked."], challenge: [401, "challenge_required", "Complete the challenge and retry."],
  rate_limited: [429, "rate_limited", "Too many requests."], too_large: [413, "payload_too_large", "Request body is too large."],
  csrf: [403, "csrf_failed", "Missing or invalid CSRF token."], declined: [403, "declined", "Request declined."], unavailable: [503, "unavailable", "Protection service unavailable."],
};

class EventQueue {
  constructor(o) { this.max = o.maxQueue || 1000; this.batch = o.batchSize || 50; this.q = []; this.dropped = 0; this.sent = 0; this.flushMs = o.flushMs || 5000; this.send = o.send; this.timer = null; this.busy = false; }
  push(e) {
    if (this.q.length >= this.max) { this.dropped++; return; }
    this.q.push(e);
    if (this.q.length >= this.batch) this.flush();
    else if (!this.timer) { this.timer = setTimeout(() => { this.timer = null; this.flush(); }, this.flushMs); if (this.timer.unref) this.timer.unref(); }
  }
  async flush() {
    if (this.busy || !this.q.length) return;
    this.busy = true;
    try {
      while (this.q.length) {
        const batch = this.q.splice(0, this.batch);
        try { await this.send(batch); this.sent += batch.length; } catch (_) { this.dropped += batch.length; break; }
      }
    } finally { this.busy = false; }
  }
  async close() { if (this.timer) { clearTimeout(this.timer); this.timer = null; } await this.flush(); }
}

function createGuard(opts = {}) {
  const env = typeof process !== "undefined" && process.env ? process.env : {};
  const c = opts.client || null;
  const baseUrl = String(opts.baseUrl || (c && c.baseUrl) || env.LJ_BASE_URL || "https://linearjeph.cc").replace(/\/+$/, "");
  const apiKey = opts.apiKey || (c && c.apiKey) || env.LJ_API_KEY || "";
  const doFetch = opts.fetch || (c && c._fetch) || ((...a) => fetch(...a));
  const timeoutMs = opts.timeoutMs || 800;
  const failClosed = !!opts.failClosed;
  const maxBodyKb = opts.maxBodyKb === undefined ? 1024 : opts.maxBodyKb;
  const limiter = opts.limiter || new bundleMod.RateLimiter();
  const lastWarn = new Map();
  const warn = (key, msg) => {
    const t = Date.now();
    if (t - (lastWarn.get(key) || 0) < 30000) return;
    lastWarn.set(key, t);
    (opts.onWarn || ((m) => { try { console.warn("[lof-guard] " + m); } catch (_) { /* ignore */ } }))(msg);
  };
  const post = async (path, body) => {
    if (!apiKey) throw new Error("no API key");
    const res = await doFetch(baseUrl + "/api/v1/lof/" + path, {
      method: "POST", body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs),
      headers: { Authorization: "Bearer " + apiKey, "Content-Type": "application/json", Accept: "application/json", "Idempotency-Key": crypto.randomUUID(), "User-Agent": "linearjeph-node-guard" },
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`${path} HTTP ${res.status}`);
    return text ? JSON.parse(text) : null;
  };
  const bundles = opts.bundle === false || (!opts.bundleKey && !opts.bundleSource) ? null
    : opts.bundleSource || bundleMod.bundleClient({ baseUrl, apiKey, key: opts.bundleKey, fetch: doFetch, ttlMs: opts.bundleTtlMs, timeoutMs, onWarn: (m) => warn("bundle", m) });
  const queue = opts.events === false ? null : new EventQueue({ ...(opts.events || {}), send: async (events) => { await post("net/events", { events }); } });
  const rl = opts.rateLimit === false ? null : { perIp: 600, windowS: 60, ...(opts.rateLimit || {}) };
  const wafOpts = opts.waf === false ? { mode: "off" } : { mode: "report", threshold: 60, ...(opts.waf || {}) };
  const csrfOpts = opts.csrf || null;
  const botOpts = { routes: [], onBot: "block", ...(opts.bot || {}) };
  const assessRoutes = opts.assess ? (Array.isArray(opts.assess) ? opts.assess : opts.assess.routes || []) : [];
  const assessBuild = (opts.assess && opts.assess.build) || null;
  const onReview = (opts.assess && opts.assess.onReview) || "allow";
  const secHdr = opts.headers === false ? null : opts.headers || {};
  const tar = { enabled: false, minMs: 1500, maxMs: 6000, maxConcurrent: 200, ...(typeof opts.tarpit === "object" ? opts.tarpit : { enabled: !!opts.tarpit }) };
  let tarActive = 0;
  const stats = { requests: 0, blocked: 0, challenged: 0, rate_limited: 0, errors: 0 };

  function clientIp(r) {
    const tp = opts.trustProxy;
    const xff = typeof r.headers["x-forwarded-for"] === "string" ? r.headers["x-forwarded-for"].split(",").map((x) => x.trim()).filter(Boolean) : [];
    let ip = r.socketIp || null;
    if (opts.getIp) { const v = opts.getIp(r); if (v) return String(v); }
    if (opts.ipHeader && tp && typeof r.headers[opts.ipHeader.toLowerCase()] === "string") return r.headers[opts.ipHeader.toLowerCase()].trim();
    if (!tp) return ip;
    const chain = [...xff, ...(ip ? [ip] : [])];
    if (tp === true) return xff[0] || ip;                                  // trusts the whole chain: only behind a proxy that overwrites XFF
    if (typeof tp === "number") return chain[Math.max(0, chain.length - 1 - tp)] || ip;
    const trusted = Array.isArray(tp) ? tp : [];
    for (let i = chain.length - 1; i >= 0; i--) { if (!trusted.some((t) => bundleMod.inCidr(chain[i], t))) return chain[i]; if (i === 0) return chain[0]; }
    return ip;
  }
  const classifyBody = (r, ctx) => {
    const h = {}; for (const [k, v] of Object.entries(r.headers)) if (!SENSITIVE_HDR.test(k) && typeof v === "string") h[k] = v.slice(0, 512);
    return { ip: ctx.ip, user_agent: r.headers["user-agent"] || "", headers: h, header_order: r.rawHeaderNames, path: r.path, account_ref: ctx.account || undefined };
  };

  function reply(action, reason, ctx, extra = {}) {
    const key = action === "block" && extra.status === 413 ? "too_large" : action === "block" ? (extra.declined ? "declined" : extra.unavailable ? "unavailable" : extra.csrf ? "csrf" : "blocked") : action === "tarpit" ? "blocked" : action;
    const [status, code, message] = BODY[key];
    const headers = { "LOF-Request-Id": ctx.requestId, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" };
    if (action === "challenge") headers["LOF-Challenge"] = "required";
    if (extra.retryAfter) headers["Retry-After"] = String(extra.retryAfter);
    if (action === "rate_limited") stats.rate_limited++; else if (action === "challenge") stats.challenged++; else stats.blocked++;
    return { action, reason, status: extra.status || status, headers, body: JSON.stringify({ error: { code, message, request_id: ctx.requestId } }), delayMs: action === "tarpit" ? extra.delayMs : 0, ctx };
  }

  /** The framework-neutral decision. r: { method, path, query, headers (lower-case), rawHeaderNames, socketIp, contentLength, body, requestId? }. Never throws. */
  async function handle(r) {
    stats.requests++;
    const ctx = { requestId: "lofreq_" + crypto.randomBytes(9).toString("hex"), now: nowS(), method: String(r.method || "GET").toUpperCase(), path: String(r.path || "/").split("?")[0] };
    try {
      ctx.ip = clientIp(r);
      ctx.ua = r.headers["user-agent"] || "";
      ctx.country = opts.getCountry ? opts.getCountry(r) : (r.headers["cf-ipcountry"] || r.headers["x-vercel-ip-country"] || r.headers["cloudfront-viewer-country"] || null);
      if (ctx.country && !/^[A-Za-z]{2}$/.test(ctx.country)) ctx.country = null;
      ctx.asn = opts.getAsn ? opts.getAsn(r) : null;
      ctx.account = opts.getAccount ? opts.getAccount(r) || null : null;
      ctx.device = opts.getDevice ? opts.getDevice(r) || null : null;
      ctx.identifiers = opts.getIdentifiers ? opts.getIdentifiers(r) || [] : [];
      ctx.bodyKb = r.contentLength ? Math.ceil(r.contentLength / 1024) : 0;
      ctx.limiter = limiter;
      ctx.unknownGeo = opts.unknownGeo;

      if (rl && rl.perIp && ctx.ip) { const x = limiter.hit("g:ip:" + ctx.ip, rl.perIp, rl.windowS); if (!x.allowed) return reply("rate_limited", "global_rate", ctx, { retryAfter: x.retryAfter }); }
      if (maxBodyKb && ctx.bodyKb > maxBodyKb) return reply("block", "body_too_large", ctx, { status: 413 });
      if (opts.costBudget && ctx.ip) {
        const x = opts.costBudget.charge(ctx.account || ctx.ip, ctx.path, ctx.method);
        if (!x.allowed) return reply("rate_limited", "cost_budget", ctx, { retryAfter: x.retryAfter });
      }
      if (csrfOpts && !SAFE_METHODS.includes(ctx.method) && !(csrfOpts.exempt || []).some((p) => bundleMod.globMatch(p, ctx.path))) {
        const sid = csrfOpts.getSessionId ? csrfOpts.getSessionId(r) : null;
        const ck = cookie.parse(r.headers.cookie || "")[csrfOpts.cookieName || "__Host-lof_csrf"];
        const hv = r.headers[(csrfOpts.headerName || "x-csrf-token").toLowerCase()];
        if (!sid || !csrfApi.check(ck, hv, sid, csrfOpts.secret)) return reply("block", "csrf", ctx, { csrf: true });
      }

      // challenge pass token (single use): verified up front when the client sent one
      ctx.challengePassed = false;
      const tokenHdr = r.headers[(botOpts.challengeHeader || "lof-challenge-token").toLowerCase()];
      if (tokenHdr && apiKey) {
        try { const v = await post("bot/verify", { token: tokenHdr, ip: ctx.ip, user_agent: ctx.ua }); ctx.challengePassed = !!(v && v.valid); if (v) ctx.botVerify = v; }
        catch (e) { warn("verify", "challenge verification unavailable: " + e.message); }
      }

      let bundle = null;
      if (bundles) {
        bundle = await bundles.get();
        if (!bundle && failClosed) return reply("block", "bundle_unavailable", ctx, { unavailable: true });
      }
      const wafInput = () => ({ path: ctx.path, query: r.query, body: r.body, headers: r.headers });
      let wafRes = null;
      let ev = bundleMod.evaluate(bundle, ctx);
      for (let i = 0; i < 4 && ev.action === "pending"; i++) {
        if (ev.need === "bot") {
          try { ctx.bot = await post("bot/classify", classifyBody(r, ctx)); } catch (e) { warn("classify", "bot classify unavailable: " + e.message); if (failClosed) return reply("block", "classify_unavailable", ctx, { unavailable: true }); ctx.bot = { verdict: "unknown" }; }
        } else if (ev.need === "waf") { wafRes = ctx.waf = waf.inspect(wafInput(), { mode: "report", threshold: wafOpts.threshold }); }
        else if (ev.need === "challenge") ctx.challengePassed = !!ctx.challengePassed;
        ev = bundleMod.evaluate(bundle, ctx);
      }
      if (ev.action !== "allow") {
        let action = ev.action;
        if (action === "block" && tar.enabled && /^(bot_|ai_agent|ban_)/.test(ev.reason) && tarActive < tar.maxConcurrent) action = "tarpit";
        return reply(action, ev.reason, ctx, { status: ev.status, retryAfter: ev.retryAfter, delayMs: tar.minMs + Math.floor(Math.random() * (tar.maxMs - tar.minMs)) });
      }
      ctx.route = ev.route; ctx.review = !!ev.review;

      if (wafOpts.mode !== "off" && !wafRes) {
        wafRes = waf.inspect(wafInput(), wafOpts); ctx.waf = wafRes;
        if (wafRes.block) return reply("block", "waf", ctx);
      }
      if (wafRes && wafRes.findings.length && opts.onWafFinding) { try { opts.onWafFinding(wafRes, ctx); } catch (_) { /* ignore */ } }

      if (!ctx.bot && botOpts.routes.some((p) => bundleMod.globMatch(p, ctx.path)) && apiKey) {
        try {
          ctx.bot = await post("bot/classify", classifyBody(r, ctx));
          const v = ctx.bot && ctx.bot.verdict;
          if (["bot", "ai_agent"].includes(v) && !ctx.challengePassed && botOpts.onBot !== "allow") {
            const act = botOpts.onBot === "challenge" ? "challenge" : tar.enabled && tarActive < tar.maxConcurrent ? "tarpit" : "block";
            return reply(act, "bot", ctx, { delayMs: tar.minMs + Math.floor(Math.random() * (tar.maxMs - tar.minMs)) });
          }
        } catch (e) { warn("classify", "bot classify unavailable: " + e.message); if (failClosed) return reply("block", "classify_unavailable", ctx, { unavailable: true }); }
      }

      let event = ev.assess_event || null, matched = null;
      for (const ar of assessRoutes) if (bundleMod.globMatch(ar.pattern, ctx.path) && (!ar.methods || !ar.methods.length || ar.methods.map((m) => m.toUpperCase()).includes(ctx.method))) { matched = ar; event = event || ar.event; break; }
      if (event && apiKey) {
        try {
          let body;
          if (matched && matched.build) body = await matched.build(r, ctx); else if (assessBuild) body = await assessBuild(r, event, ctx);
          else {
            body = { event, event_id: ctx.requestId, user_ref: ctx.account || "anon", ip: ctx.ip || undefined };
            const amt = r.body && r.body.amount_kobo; if (Number.isSafeInteger(amt)) body.amount_kobo = amt;
            if (ctx.device && /^lofh1_[0-9a-f]{64}$/.test(ctx.device)) body.device = { token: ctx.device };
          }
          if (body) {
            const a = await post("assess", body); ctx.assessment = a;
            const d = a && a.decision;
            if (d === "deny") return reply("block", "assess_deny", ctx, { declined: true });
            if (d === "step_up") return reply("challenge", "assess_step_up", ctx);
            if (d === "review") { ctx.review = true; if (onReview === "block") return reply("block", "assess_review", ctx, { declined: true }); if (onReview === "challenge") return reply("challenge", "assess_review", ctx); }
          }
        } catch (e) { warn("assess", "assess unavailable: " + e.message); if (failClosed) return reply("block", "assess_unavailable", ctx, { unavailable: true }); }
      }
      const headers = { "LOF-Request-Id": ctx.requestId };
      if (secHdr) { const s = hdrs.secure(secHdr); ctx.nonce = s.nonce; Object.assign(headers, s.headers); }
      return { action: "allow", reason: ev.reason, status: 200, headers, ctx };
    } catch (e) {
      stats.errors++;
      warn("internal", "guard error: " + (e && e.message));
      if (failClosed) return reply("block", "guard_error", ctx, { unavailable: true });
      return { action: "allow", reason: "guard_error", status: 200, headers: { "LOF-Request-Id": ctx.requestId }, ctx };
    }
  }

  const record = (r, ctx, status) => {
    if (!queue || !ctx || !ctx.ip) return;
    queue.push({ ip: ctx.ip, path: String(ctx.path).slice(0, 512), status, ua: String(ctx.ua || "").slice(0, 256), at: new Date().toISOString(), method: ctx.method });
  };
  const finalise = async (d) => {   // tarpit delay before the deny goes out
    if (d.action !== "tarpit") return d;
    tarActive++;
    try { await new Promise((res) => { const t = setTimeout(res, d.delayMs || tar.minMs); if (t.unref) t.unref(); }); } finally { tarActive--; }
    return { ...d, status: 403 };
  };
  const lowerHeaders = (h) => { const o = {}; for (const k of Object.keys(h || {})) o[k.toLowerCase()] = Array.isArray(h[k]) ? h[k].join(", ") : h[k]; return o; };

  // ---------------------------------------------------------------------------------------------- Express / Connect
  function express() {
    return function lofGuard(req, res, next) {
      const url = req.originalUrl || req.url || "/";
      const r = { method: req.method, path: url.split("?")[0], query: req.query || Object.fromEntries(new URLSearchParams(url.split("?")[1] || "")),
        headers: lowerHeaders(req.headers), rawHeaderNames: (req.rawHeaders || []).filter((_, i) => i % 2 === 0).map((x) => x.toLowerCase()).slice(0, 64),
        socketIp: req.socket && req.socket.remoteAddress, contentLength: Number(req.headers["content-length"]) || 0, body: req.body };
      if (opts.slowRequest !== false) slowGuard(req, res, opts.slowRequest || {});
      handle(r).then(finalise).then((d) => {
        req.lof = { ...d.ctx, decision: d.action, reason: d.reason };
        res.setHeader("LOF-Request-Id", d.ctx.requestId);
        res.on("finish", () => record(r, d.ctx, res.statusCode));
        if (d.action === "allow") { for (const [k, v] of Object.entries(d.headers)) if (!res.getHeader(k)) res.setHeader(k, v); return next(); }
        res.statusCode = d.status; for (const [k, v] of Object.entries(d.headers)) res.setHeader(k, v);
        res.end(d.body);
      }).catch((e) => { warn("internal", "guard error: " + (e && e.message)); next(); });
    };
  }

  // ---------------------------------------------------------------------------------------------- Fastify
  function fastify() {
    async function plugin(app) {
      app.addHook("onRequest", async (request, reply) => {
        const raw = request.raw;
        const r = { method: request.method, path: String(request.url).split("?")[0], query: request.query || {}, headers: lowerHeaders(request.headers),
          rawHeaderNames: (raw.rawHeaders || []).filter((_, i) => i % 2 === 0).map((x) => x.toLowerCase()).slice(0, 64), socketIp: raw.socket && raw.socket.remoteAddress,
          contentLength: Number(request.headers["content-length"]) || 0 };
        const d = await finalise(await handle(r));
        request.lof = { ...d.ctx, decision: d.action, reason: d.reason };
        for (const [k, v] of Object.entries(d.headers)) { if (d.action === "allow" && reply.getHeader && reply.getHeader(k)) continue; reply.header(k, v); }
        if (d.action !== "allow") { reply.code(d.status).header("Content-Type", "application/json; charset=utf-8"); return reply.send(d.body); }
        return undefined;
      });
      if (wafOpts.mode !== "off") {
        app.addHook("preValidation", async (request, reply) => {
          if (request.body === undefined || request.body === null) return undefined;
          const w = waf.inspect({ body: request.body }, wafOpts);
          if (w.block) { reply.code(403).header("Content-Type", "application/json; charset=utf-8").header("LOF-Request-Id", request.lof ? request.lof.requestId : "n/a"); return reply.send(JSON.stringify({ error: { code: "blocked", message: "Request blocked.", request_id: request.lof && request.lof.requestId } })); }
          return undefined;
        });
      }
      app.addHook("onResponse", async (request, reply) => { if (request.lof) record(null, request.lof, reply.statusCode); });
    }
    plugin[Symbol.for("skip-override")] = true;                 // same effect as fastify-plugin: hooks apply to the whole app
    plugin[Symbol.for("fastify.display-name")] = "lof-guard";
    return plugin;
  }

  // ---------------------------------------------------------------------------------------------- NestJS (no Nest dependency)
  /** Plain class with canActivate(context). Denials are thrown as an HttpException-shaped error (statusCode, getStatus, getResponse). */
  class NestGuard {
    async canActivate(context) {
      const http = context.switchToHttp(), req = http.getRequest(), res = http.getResponse();
      const url = req.originalUrl || req.url || "/";
      const r = { method: req.method, path: url.split("?")[0], query: req.query || {}, headers: lowerHeaders(req.headers),
        rawHeaderNames: (req.rawHeaders || []).filter((_, i) => i % 2 === 0).map((x) => x.toLowerCase()).slice(0, 64),
        socketIp: (req.socket || (req.raw && req.raw.socket) || {}).remoteAddress, contentLength: Number(req.headers && req.headers["content-length"]) || 0, body: req.body };
      const d = await finalise(await handle(r));
      req.lof = { ...d.ctx, decision: d.action, reason: d.reason };
      const set = (k, v) => { if (typeof res.setHeader === "function") res.setHeader(k, v); else if (typeof res.header === "function") res.header(k, v); };
      for (const [k, v] of Object.entries(d.headers)) if (k !== "Content-Type") set(k, v);
      if (d.action === "allow") return true;
      const payload = JSON.parse(d.body);
      const err = new Error(payload.error.message);
      err.statusCode = d.status; err.status = d.status; err.response = payload; err.name = "LofGuardDenied";
      err.getStatus = () => d.status; err.getResponse = () => payload;
      throw err;
    }
  }

  // ---------------------------------------------------------------------------------------------- Next.js
  /** Wrap an App Router route handler `(Request, ctx) => Response`, or a Pages API handler `(req, res)`. Needs `getIp` or `trustProxy` (no socket in App Router). */
  function next(handler) {
    return async function lofWrapped(a, b) {
      if (a && a.headers && typeof a.headers.get === "function") {       // Fetch API Request
        const url = new URL(a.url);
        const headers = {}; a.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        let body;
        const cl = Number(headers["content-length"]) || 0;
        if (wafOpts.mode !== "off" && cl > 0 && cl <= (maxBodyKb || 1024) * 1024 && /json/i.test(headers["content-type"] || "")) {
          try { body = await a.clone().json(); } catch (_) { body = undefined; }
        }
        const r = { method: a.method, path: url.pathname, query: Object.fromEntries(url.searchParams), headers, rawHeaderNames: Object.keys(headers), socketIp: null, contentLength: cl, body };
        const d = await finalise(await handle(r));
        if (d.action !== "allow") { return new Response(d.body, { status: d.status, headers: d.headers }); }
        a.lof = { ...d.ctx, decision: d.action, reason: d.reason };
        let resp;
        try { resp = await handler(a, b); } catch (e) { record(r, d.ctx, 500); throw e; }
        if (resp && resp.headers && typeof resp.headers.set === "function") { for (const [k, v] of Object.entries(d.headers)) { try { if (!resp.headers.has(k)) resp.headers.set(k, v); } catch (_) { /* immutable */ } } }
        record(r, d.ctx, resp ? resp.status : 200);
        return resp;
      }
      const mw = express();                                              // Pages router: (req, res)
      return new Promise((resolve, reject) => { mw(a, b, (err) => { if (err) return reject(err); Promise.resolve(handler(a, b)).then(resolve, reject); }); });
    };
  }

  return { handle, express, fastify, NestGuard, next, record, stats, queue, limiter, close: async () => { if (queue) await queue.close(); }, _bundles: bundles };
}

/** Slow-request defence for Node HTTP: destroys a socket whose body stalls (Slowloris-style) or trickles below `minBytesPerSec`. */
function slowGuard(req, res, o = {}) {
  if (!req.on || !(Number(req.headers["content-length"]) > 0 || /chunked/i.test(req.headers["transfer-encoding"] || ""))) return;
  const bodyTimeoutMs = o.bodyTimeoutMs || 30000, minBytesPerSec = o.minBytesPerSec === undefined ? 128 : o.minBytesPerSec, graceMs = o.graceMs || 5000;
  const start = Date.now(); let bytes = 0, lastCheck = start;
  const kill = () => { try { if (!res.headersSent && res.writeHead) { res.statusCode = 408; res.setHeader("Connection", "close"); res.end(); } } catch (_) { /* ignore */ } try { req.destroy(); } catch (_) { /* ignore */ } };
  const total = setTimeout(kill, bodyTimeoutMs);
  const tick = setInterval(() => {
    const t = Date.now();
    if (t - start > graceMs && minBytesPerSec > 0 && bytes / Math.max(1, (t - lastCheck) / 1000) < minBytesPerSec && bytes < Number(req.headers["content-length"] || Infinity)) kill();
    bytes = 0; lastCheck = t;
  }, graceMs);
  for (const t of [total, tick]) if (t.unref) t.unref();
  const done = () => { clearTimeout(total); clearInterval(tick); };
  req.on("data", (ch) => { bytes += ch.length; });
  req.on("end", done); req.on("close", done); req.on("error", done);
}

/** Server-level hardening for slow-header and connection-hog attacks. Call once on your http.Server. */
function hardenServer(server, o = {}) {
  server.headersTimeout = o.headersTimeoutMs || 15000;
  server.requestTimeout = o.requestTimeoutMs || 60000;
  server.keepAliveTimeout = o.keepAliveTimeoutMs || 5000;
  if (o.maxHeadersCount !== undefined) server.maxHeadersCount = o.maxHeadersCount; else server.maxHeadersCount = 100;
  if (o.maxRequestsPerSocket !== undefined) server.maxRequestsPerSocket = o.maxRequestsPerSocket;
  return server;
}

module.exports = { createGuard, EventQueue, hardenServer, slowGuard };
