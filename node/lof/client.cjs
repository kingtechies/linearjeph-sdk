"use strict";
/**
 * LOF v2 server-side client namespaces (docs/lof/CONTRACT-v2.md section F): cases, reports, webhooks, screen, screenLists, vault, audit,
 * rules, bot, net, wall, ai. Mounted onto `client.lof` by lof.cjs. Server side only (same browser refusal as the v1 methods).
 * Paths follow the contract sections A-O and R; ROUTES at the bottom lists every one.
 */
const { bad } = require("./util.cjs");
const audit = require("./audit.cjs");
const bundleMod = require("./bundle.cjs");

const enc = (v, what) => { const s = String(v); if (!/^[A-Za-z0-9._:-]{1,128}$/.test(s)) throw bad("invalid", `${what} is not valid`); return encodeURIComponent(s); };
const luhnOk = (d) => { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };
const VAULT_KINDS = ["bvn", "nin", "phone", "email", "address", "dob", "account", "id_document", "free_text"];
const CASE_RESOLUTIONS = ["confirmed_fraud", "false_positive", "escalated"];
const WEBHOOK_EVENTS = ["assessment.decided", "case.opened", "case.resolved", "consortium.hit", "recon.break", "posture.red"];
const BAN_KINDS = ["ip", "cidr", "country", "asn", "device", "account", "identifier", "user_agent", "ja3", "ja4", "indicator"];
const BAN_ACTIONS = ["block", "challenge", "step_up", "review"];

function build(c, h) {
  const { get, send, key, legacy } = h;
  const text = (v) => (Buffer.isBuffer(v) ? v.toString("utf8") : v);
  const obj = (v, what) => { if (!v || typeof v !== "object" || Array.isArray(v)) throw bad("invalid", `${what} must be an object`); return v; };
  const q = (o) => o || undefined;

  // ---- cases (A)
  const cases = {
    list: (qy) => get("lof/cases", qy),
    get: (id) => get(`lof/cases/${enc(id, "case id")}`),
    assign: (id, assigneeEmail, o) => { if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(assigneeEmail))) throw bad("invalid", "assignee must be an email address"); return send("POST", `lof/cases/${enc(id, "case id")}/assign`, { assignee_email: assigneeEmail }, key(o)); },
    note: (id, noteText, o) => { if (typeof noteText !== "string" || !noteText.trim()) throw bad("invalid", "note text is required"); return send("POST", `lof/cases/${enc(id, "case id")}/notes`, { text: noteText.slice(0, 4000) }, key(o)); },
    /** resolve(id, { resolution, note, report_to_consortium, category }) */
    resolve: (id, r, o) => {
      obj(r, "resolution"); if (!CASE_RESOLUTIONS.includes(r.resolution)) throw bad("invalid", `resolution must be one of ${CASE_RESOLUTIONS.join(", ")}`);
      return send("POST", `lof/cases/${enc(id, "case id")}/resolve`, { resolution: r.resolution, note: r.note, report_to_consortium: !!r.report_to_consortium, category: r.category }, key(o));
    },
  };

  // ---- reports: the v1 `reports()` (consortium reports) stays callable; str/ctr/list/download hang off it
  const reports = legacy.reports;
  reports.str = (r, o) => { obj(r, "request"); if (!Array.isArray(r.case_ids) || !r.case_ids.length) throw bad("invalid", "case_ids is required"); return send("POST", "lof/reports/str", { case_ids: r.case_ids, narrative: String(r.narrative || "").slice(0, 20000) }, key(o)); };
  reports.ctr = (r, o) => { obj(r, "request"); if (!r.from || !r.to) throw bad("invalid", "from and to are required"); return send("POST", "lof/reports/ctr", { from: r.from, to: r.to }, key(o)); };
  reports.list = () => get("lof/reports");
  reports.download = async (id, format = "json") => {
    if (!["json", "csv", "xml"].includes(format)) throw bad("invalid", "format must be json, csv or xml");
    return text(await get(`lof/reports/${enc(id, "report id")}/download`, { format }));
  };

  // ---- webhooks (A)
  const hookUrl = (u) => {
    let x; try { x = new URL(String(u)); } catch (_) { throw bad("invalid_url", "webhook url is not valid"); }
    if (x.protocol !== "https:") throw bad("invalid_url", "webhook url must be https");
    const host = x.hostname.replace(/^\[|\]$/g, "");
    if (/^(localhost|.*\.localhost|.*\.local|.*\.internal)$/i.test(host) || require("./urlguard.cjs").isBlockedIp(host) && require("node:net").isIP(host)) throw bad("invalid_url", "webhook url cannot point at a private or local host");
    return x.toString();
  };
  const webhooks = {
    list: () => get("lof/webhooks"),
    /** The secret `whsec_...` is returned once. */
    create: (w, o) => { obj(w, "webhook"); const ev = w.events || []; for (const e of ev) if (!WEBHOOK_EVENTS.includes(e)) throw bad("invalid", `unknown event ${e}; use ${WEBHOOK_EVENTS.join(", ")}`); return send("POST", "lof/webhooks", { url: hookUrl(w.url), events: ev }, key(o)); },
    delete: (id, o) => send("DELETE", `lof/webhooks/${enc(id, "webhook id")}`, undefined, key(o)),
    test: (id, o) => send("POST", `lof/webhooks/${enc(id, "webhook id")}/test`, {}, key(o)),
    deliveries: (id) => get(`lof/webhooks/${enc(id, "webhook id")}/deliveries`),
    /** Verify an incoming LOF-Signature header (same scheme as lof.crypto.verifyWebhook). `now` unix seconds. */
    verify: (secret, body, header, now, toleranceS) => h.verifyWebhook(secret, body, header, now, toleranceS),
    EVENTS: WEBHOOK_EVENTS,
  };

  // ---- screening (B)
  const screen = async (name, kind = "person", dob, country, threshold) => {
    if (name && typeof name === "object") ({ name, kind = "person", dob, country, threshold } = name);
    if (typeof name !== "string" || !name.trim()) throw bad("invalid", "name is required");
    if (!["person", "entity"].includes(kind)) throw bad("invalid", "kind must be person or entity");
    if (threshold !== undefined && !(Number.isInteger(threshold) && threshold >= 0 && threshold <= 100)) throw bad("invalid", "threshold must be an integer 0-100");
    return send("POST", "lof/screen", { name: name.trim().slice(0, 300), kind, dob, country, threshold }, key());
  };
  screen.status = () => get("lof/screen/status");
  const screenLists = {
    list: () => get("lof/screen/lists"),
    create: (l, o) => { obj(l, "list"); if (!l.name || !Array.isArray(l.entries)) throw bad("invalid", "name and entries are required"); return send("POST", "lof/screen/lists", { name: l.name, entries: l.entries }, key(o)); },
    delete: (id, o) => send("DELETE", `lof/screen/lists/${enc(id, "list id")}`, undefined, key(o)),
  };
  screen.lists = screenLists;

  // ---- vault (C): the vault is the one place raw values are sent, by design; card numbers are refused here and on the server
  const vault = {
    tokenize: (kind, value, o) => {
      if (!VAULT_KINDS.includes(kind)) throw bad("invalid_kind", `kind must be one of ${VAULT_KINDS.join(", ")}`);
      if (typeof value !== "string" || !value || value.length > 20000) throw bad("invalid", "value must be a non-empty string");
      const digits = value.replace(/[\s-]/g, "");
      if (/^\d{13,19}$/.test(digits) && luhnOk(digits)) throw bad("pan_refused", "card numbers are out of scope for the vault (PCI); use your card processor's tokens");
      return send("POST", "lof/vault/tokenize", { kind, value }, key(o));
    },
    detokenize: (token, reason, o) => {
      if (!/^lofv_[A-Za-z0-9]{10,64}$/.test(String(token))) throw bad("invalid_token", "token must be a lofv_ vault token");
      if (typeof reason !== "string" || reason.trim().length < 3) throw bad("invalid", "a reason is required (it is audited)");
      return send("POST", "lof/vault/detokenize", { token, reason: reason.slice(0, 500) }, key(o));
    },
    delete: (token, o) => { if (!/^lofv_[A-Za-z0-9]{10,64}$/.test(String(token))) throw bad("invalid_token", "token must be a lofv_ vault token"); return send("DELETE", `lof/vault/${token}`, undefined, key(o)); },
    stats: () => get("lof/vault/stats"),
    rotate: (o) => send("POST", "lof/vault/rotate", {}, key(o)),
  };

  // ---- audit (D)
  const auditApi = {
    append: (e, o) => {
      obj(e, "event"); if (!e.actor || !e.action) throw bad("invalid", "actor and action are required");
      try { require("./util.cjs").canonicalJson(e.data === undefined ? {} : e.data); } catch (err) { throw bad("invalid", "audit data must be JSON with integer numbers only (no floats): " + err.message); }
      return send("POST", "lof/audit/events", { actor: e.actor, action: e.action, target: e.target, data: e.data === undefined ? {} : e.data, at: e.at }, key(o));
    },
    list: (qy) => get("lof/audit/events", qy),
    verify: () => get("lof/audit/verify"),
    /** JSON lines, parsed into an array of events. */
    export: async (qy) => { const t = text(await get("lof/audit/export", qy)); return typeof t === "string" ? t.split("\n").filter(Boolean).map((l) => JSON.parse(l)) : t; },
    /** Local recomputation (no network). See audit.verifyChain. */
    verifyChain: audit.verifyChain,
  };

  // ---- rules (E)
  const rules = {
    list: () => get("lof/rules"),
    create: (r, o) => { obj(r, "rule"); return send("POST", "lof/rules", r, key(o)); },
    update: (id, r, o) => send("PUT", `lof/rules/${enc(id, "rule id")}`, obj(r, "rule"), key(o)),
    delete: (id, o) => send("DELETE", `lof/rules/${enc(id, "rule id")}`, undefined, key(o)),
    test: (rule, request, o) => send("POST", "lof/rules/test", { rule: obj(rule, "rule"), request: obj(request, "request") }, key(o)),
  };

  // ---- bot (H, N)
  const bot = {
    /** classify({ ip, user_agent, headers, signals, path, account_ref, login_failed }) */
    classify: (r, o) => { obj(r, "request"); return send("POST", "lof/bot/classify", r, key(o)); },
    verify: (token, extra, o) => { if (typeof token !== "string" || !token.startsWith("lofc_")) throw bad("invalid_token", "challenge pass token must start with lofc_"); return send("POST", "lof/bot/verify", { token, ...(extra || {}) }, key(o)); },
    sitekeys: {
      list: () => get("lof/bot/sitekeys"),
      create: (s, o) => { obj(s, "sitekey"); if (!Array.isArray(s.origins) || !s.origins.length) throw bad("invalid", "origins is required"); return send("POST", "lof/bot/sitekeys", { name: s.name, origins: s.origins }, key(o)); },
      delete: (id, o) => send("DELETE", `lof/bot/sitekeys/${enc(id, "sitekey id")}`, undefined, key(o)),
    },
    overview: () => get("lof/bot/overview"),
    surge: () => get("lof/bot/surge"),
  };

  // ---- net (L, N5)
  const net = {
    lookup: (ips, o) => { if (!Array.isArray(ips) || !ips.length || ips.length > 100) throw bad("invalid", "ips must be an array of 1-100 addresses"); return send("POST", "lof/net/lookup", { ips }, key(o)); },
    observe: (r, o) => { obj(r, "observation"); if (!r.account_ref || !r.ip) throw bad("invalid", "account_ref and ip are required"); return send("POST", "lof/net/observe", r, key(o)); },
    graph: (qy) => get("lof/net/graph", qy),
    overview: () => get("lof/net/overview"),
    indicators: {
      list: (qy) => get("lof/net/indicators", qy),
      create: (i, o) => send("POST", "lof/net/indicators", obj(i, "indicator"), key(o)),
    },
  };

  // ---- wall (O, P, R)
  const wall = {
    routes: {
      list: () => get("lof/net/routes"),
      create: (r, o) => { obj(r, "route"); if (!r.pattern) throw bad("invalid", "pattern is required"); return send("POST", "lof/net/routes", r, key(o)); },
      update: (id, r, o) => send("PUT", `lof/net/routes/${enc(id, "route id")}`, obj(r, "route"), key(o)),
      delete: (id, o) => send("DELETE", `lof/net/routes/${enc(id, "route id")}`, undefined, key(o)),
    },
    bans: {
      list: (qy) => get("lof/net/bans", qy),
      create: (b, o) => {
        obj(b, "ban"); if (!BAN_KINDS.includes(b.kind)) throw bad("invalid", `kind must be one of ${BAN_KINDS.join(", ")}`);
        if (b.action !== undefined && !BAN_ACTIONS.includes(b.action)) throw bad("invalid", `action must be one of ${BAN_ACTIONS.join(", ")}`);
        if (b.value === undefined || b.value === "") throw bad("invalid", "value is required");
        return send("POST", "lof/net/bans", b, key(o));
      },
      delete: (id, o) => send("DELETE", `lof/net/bans/${enc(id, "ban id")}`, undefined, key(o)),
    },
    blocks: {
      list: () => get("lof/net/blocks"),
      lift: (id, o) => send("DELETE", `lof/net/blocks/${enc(id, "block id")}`, undefined, key(o)),
    },
    /** Create the per-org bundle key. It is returned ONCE: store it as a secret. */
    createBundleKey: (o) => send("POST", "lof/net/bundle-key", {}, key(o)),
    /** The signed policy bundle, verified with `bundleKey` (lofbk_...). Resolves the bundle or throws LofError("bundle_signature"). */
    async bundle(bundleKey) {
      const b = await get("lof/net/policy-bundle");
      if (!bundleMod.verifyBundle(b, bundleKey)) throw bad("bundle_signature", "policy bundle signature is invalid");
      return b;
    },
    /** Report request events: [{ip, path, status, ua, at}] (guards do this for you in batches). */
    events: (events, o) => { if (!Array.isArray(events) || !events.length || events.length > 500) throw bad("invalid", "events must be an array of 1-500"); return send("POST", "lof/net/events", { events }, key(o)); },
  };

  // ---- ai (N2)
  const ai = {
    /** inspect({ direction: "input"|"output", text, context }) -> { verdict, score, findings } */
    inspect: (r, o) => { obj(r, "request"); if (!["input", "output"].includes(r.direction)) throw bad("invalid", "direction must be input or output"); if (typeof r.text !== "string") throw bad("invalid", "text must be a string"); return send("POST", "lof/ai/inspect", r, key(o)); },
    toolGuard: (r, o) => { obj(r, "request"); if (!r.tool) throw bad("invalid", "tool is required"); return send("POST", "lof/ai/tool-guard", r, key(o)); },
    overview: () => get("lof/ai/overview"),
  };

  return { cases, reports, webhooks, screen, screenLists, vault, audit: auditApi, rules, bot, net, wall, ai };
}

const ROUTES = {
  "lof.cases.list": "GET lof/cases", "lof.cases.get": "GET lof/cases/{id}", "lof.cases.assign": "POST lof/cases/{id}/assign",
  "lof.cases.note": "POST lof/cases/{id}/notes", "lof.cases.resolve": "POST lof/cases/{id}/resolve",
  "lof.reports.str": "POST lof/reports/str", "lof.reports.ctr": "POST lof/reports/ctr", "lof.reports.list": "GET lof/reports", "lof.reports.download": "GET lof/reports/{id}/download",
  "lof.webhooks.list": "GET lof/webhooks", "lof.webhooks.create": "POST lof/webhooks", "lof.webhooks.delete": "DELETE lof/webhooks/{id}",
  "lof.webhooks.test": "POST lof/webhooks/{id}/test", "lof.webhooks.deliveries": "GET lof/webhooks/{id}/deliveries",
  "lof.screen": "POST lof/screen", "lof.screen.status": "GET lof/screen/status", "lof.screenLists.list": "GET lof/screen/lists",
  "lof.screenLists.create": "POST lof/screen/lists", "lof.screenLists.delete": "DELETE lof/screen/lists/{id}",
  "lof.vault.tokenize": "POST lof/vault/tokenize", "lof.vault.detokenize": "POST lof/vault/detokenize", "lof.vault.delete": "DELETE lof/vault/{token}",
  "lof.vault.stats": "GET lof/vault/stats", "lof.vault.rotate": "POST lof/vault/rotate",
  "lof.audit.append": "POST lof/audit/events", "lof.audit.list": "GET lof/audit/events", "lof.audit.verify": "GET lof/audit/verify", "lof.audit.export": "GET lof/audit/export",
  "lof.rules.list": "GET lof/rules", "lof.rules.create": "POST lof/rules", "lof.rules.update": "PUT lof/rules/{id}", "lof.rules.delete": "DELETE lof/rules/{id}", "lof.rules.test": "POST lof/rules/test",
  "lof.bot.classify": "POST lof/bot/classify", "lof.bot.verify": "POST lof/bot/verify", "lof.bot.sitekeys.list": "GET lof/bot/sitekeys",
  "lof.bot.sitekeys.create": "POST lof/bot/sitekeys", "lof.bot.sitekeys.delete": "DELETE lof/bot/sitekeys/{id}", "lof.bot.overview": "GET lof/bot/overview", "lof.bot.surge": "GET lof/bot/surge",
  "lof.net.lookup": "POST lof/net/lookup", "lof.net.observe": "POST lof/net/observe", "lof.net.graph": "GET lof/net/graph", "lof.net.overview": "GET lof/net/overview",
  "lof.net.indicators.list": "GET lof/net/indicators", "lof.net.indicators.create": "POST lof/net/indicators",
  "lof.wall.routes.list": "GET lof/net/routes", "lof.wall.routes.create": "POST lof/net/routes", "lof.wall.routes.update": "PUT lof/net/routes/{id}", "lof.wall.routes.delete": "DELETE lof/net/routes/{id}",
  "lof.wall.bans.list": "GET lof/net/bans", "lof.wall.bans.create": "POST lof/net/bans", "lof.wall.bans.delete": "DELETE lof/net/bans/{id}",
  "lof.wall.blocks.list": "GET lof/net/blocks", "lof.wall.blocks.lift": "DELETE lof/net/blocks/{id}", "lof.wall.createBundleKey": "POST lof/net/bundle-key",
  "lof.wall.bundle": "GET lof/net/policy-bundle", "lof.wall.events": "POST lof/net/events",
  "lof.ai.inspect": "POST lof/ai/inspect", "lof.ai.toolGuard": "POST lof/ai/tool-guard", "lof.ai.overview": "GET lof/ai/overview",
};

module.exports = { build, ROUTES };
