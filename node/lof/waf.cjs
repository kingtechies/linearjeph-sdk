"use strict";
/**
 * Lightweight in-app WAF heuristics and security headers. Contract: docs/lof/CONTRACT-v2.md section J.
 * The WAF is score-based and report-only by default: it is a tripwire for obvious attack strings, NOT a replacement for parameterised
 * queries, output encoding and an edge WAF. Each rule carries a weight; findings sum (capped); `block` is true at or above the threshold.
 */
const crypto = require("node:crypto");
const { bad } = require("./util.cjs");

const RULES = [
  // SQL injection
  ["sqli", "union_select", /\bunion\b[\s/*()]+(all[\s/*()]+)?select\b/i, 70],
  ["sqli", "tautology", /['"`)]\s*(or|and)\s+['"`(]?\s*\d+['"`)]?\s*(=|like|<|>)\s*['"`(]?\s*\d+/i, 60],
  ["sqli", "quote_comment", /['"`]\s*(--|#|\/\*)/, 40],
  ["sqli", "stacked_ddl", /;\s*(drop|delete|insert|update|alter|truncate|create|exec(ute)?)\b/i, 70],
  ["sqli", "time_based", /\b(sleep\s*\(\s*\d|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay)\b/i, 70],
  ["sqli", "schema_probe", /\b(information_schema|pg_catalog|sqlite_master|sys\.objects|xp_cmdshell|load_file\s*\()/i, 60],
  ["sqli", "extract", /\b(extractvalue|updatexml)\s*\(/i, 60],
  // XSS
  ["xss", "script_tag", /<\s*script\b/i, 70],
  ["xss", "event_handler", /<[a-z][^>]{0,200}?\son[a-z]{3,20}\s*=/i, 70],
  ["xss", "js_url", /\b(javascript|vbscript)\s*:/i, 60],
  ["xss", "dangerous_tag", /<\s*(iframe|object|embed|svg|math|meta|base|link)\b[^>]*>/i, 40],
  ["xss", "data_html", /\bdata\s*:\s*text\/html/i, 50],
  ["xss", "cookie_read", /document\s*\.\s*(cookie|domain)\b/i, 50],
  // path traversal
  ["traversal", "dotdot", /(^|[\\/])\.\.([\\/]|$)/, 60],
  ["traversal", "sensitive_file", /(\/etc\/(passwd|shadow|hosts)|\\windows\\(system32|win\.ini)|\/proc\/self\/|\bboot\.ini\b)/i, 70],
  ["traversal", "null_byte", /\u0000/, 60],
  // command injection
  ["cmdi", "chain_command", /[;&|`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|powershell|cmd(\.exe)?|python3?|perl|php|rm|chmod|ping|nslookup)\b(\s|$)/i, 70],
  ["cmdi", "subshell", /\$\([^)]{1,200}\)|`[^`]{1,200}`/, 40],
  ["cmdi", "pipe_shell", /\|\s*(sh|bash|zsh)\b/i, 70],
  // template / log injection
  ["jndi", "log4shell", /\$\{\s*(jndi|env|sys|lower|upper)\s*:/i, 80],
  ["ssti", "template_expr", /(\{\{\s*[\d(]+[^}]{0,40}\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}|<%=?\s*[\d(])/, 40],
];

const MAX_STRINGS = 2000, MAX_LEN = 8192, MAX_DEPTH = 20;

function decodeLayers(s) {
  const out = [s]; let cur = s;
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(cur.replace(/\+/g, " ")); if (d === cur) break; out.push(d); cur = d; } catch (_) { break; }
  }
  return out;
}
function collectStrings(v, where, out, depth = 0) {
  if (out.length >= MAX_STRINGS || depth > MAX_DEPTH) return;
  if (typeof v === "string") out.push([where, v.length > MAX_LEN ? v.slice(0, MAX_LEN) : v]);
  else if (Array.isArray(v)) v.forEach((x, i) => collectStrings(x, where + "[" + i + "]", out, depth + 1));
  else if (v && typeof v === "object") for (const k of Object.keys(v)) { collectStrings(k, where + ".<key>", out, depth + 1); collectStrings(v[k], where + "." + k, out, depth + 1); }
}

/**
 * Inspect a request. input: { path, query (object or string), body (parsed JSON or string), headers (optional: only referer/user-agent/x-forwarded-host are checked) }.
 * opts: { threshold (default 60), mode ("report" | "block" | "off") }.
 * Returns { score (0-100), findings:[{type, rule, where, weight}], block, mode }.
 */
function inspect(input, opts = {}) {
  const mode = opts.mode || "report";
  if (mode === "off") return { score: 0, findings: [], block: false, mode };
  const threshold = opts.threshold || 60;
  const strings = [];
  if (input.path) strings.push(["path", String(input.path).slice(0, MAX_LEN)]);
  if (typeof input.query === "string") strings.push(["query", input.query.slice(0, MAX_LEN)]);
  else if (input.query) collectStrings(input.query, "query", strings);
  if (input.body !== undefined && input.body !== null) collectStrings(input.body, "body", strings);
  const h = input.headers || {};
  for (const k of ["referer", "user-agent", "x-forwarded-host", "x-forwarded-for"]) if (typeof h[k] === "string") strings.push(["header." + k, h[k].slice(0, 1024)]);
  const findings = [], seen = new Set();
  for (const [where, s] of strings) {
    if (s.length < 3) continue;
    for (const layer of decodeLayers(s)) {
      for (const [type, rule, re, weight] of RULES) {
        if (re.test(layer)) { const key = type + rule + where; if (!seen.has(key)) { seen.add(key); findings.push({ type, rule, where, weight }); } }
      }
    }
  }
  // damped sum: strongest finding counts in full, each further one at half the previous
  const ws = findings.map((f) => f.weight).sort((a, b) => b - a);
  let score = 0, k = 1;
  for (const w of ws) { score += w * k; k *= 0.5; }
  score = Math.min(100, Math.round(score));
  return { score, findings, block: mode === "block" && score >= threshold, mode };
}

// ------------------------------------------------------------------------------------------------ security headers
const cspVal = (s) => { if (/[;\r\n,]/.test(s)) throw bad("invalid_csp", "CSP source values cannot contain ; , or newlines"); return s; };
/**
 * Build the hardened response header set. Returns `{ headers, nonce }`; put `nonce` on your inline <script nonce> and <style nonce> tags.
 * opts: { nonce (string, or false to omit), csp: { directive: [sources] } overrides/extends the defaults (value `null` removes one),
 *         hsts: { maxAge, includeSubDomains, preload } | false, frameAncestors, cacheControl (default "no-store"), reportUri, extra }
 */
function secure(opts = {}) {
  const nonce = opts.nonce === false ? null : opts.nonce || crypto.randomBytes(16).toString("base64");
  const n = nonce ? ` 'nonce-${cspVal(nonce)}'` : "";
  const d = {
    "default-src": ["'self'"],
    "script-src": ["'self'" + n, "'strict-dynamic'"],
    "style-src": ["'self'" + n],
    "img-src": ["'self'", "data:"],
    "connect-src": ["'self'"],
    "font-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": [opts.frameAncestors || "'none'"],
    "upgrade-insecure-requests": [],
  };
  if (!nonce) d["script-src"] = ["'self'"];
  for (const [k, v] of Object.entries(opts.csp || {})) { if (v === null) delete d[k]; else d[k] = Array.isArray(v) ? v : [v]; }
  const csp = Object.entries(d).map(([k, v]) => { if (!/^[a-z-]+$/.test(k)) throw bad("invalid_csp", "bad directive name"); return [k, ...v.map(cspVal)].join(" "); }).join("; ")
    + (opts.reportUri ? "; report-uri " + cspVal(opts.reportUri) : "");
  const headers = {
    "Content-Security-Policy": csp,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Origin-Agent-Cluster": "?1",
    "Cache-Control": opts.cacheControl || "no-store",
  };
  if (opts.hsts !== false) {
    const h = opts.hsts || {};
    headers["Strict-Transport-Security"] = `max-age=${h.maxAge === undefined ? 63072000 : h.maxAge}` + (h.includeSubDomains === false ? "" : "; includeSubDomains") + (h.preload ? "; preload" : "");
  }
  if (opts.frameAncestors && opts.frameAncestors !== "'none'") delete headers["X-Frame-Options"];
  Object.assign(headers, opts.extra || {});
  return { headers, nonce };
}

module.exports = { waf: { inspect, RULES: RULES.map((r) => ({ type: r[0], rule: r[1], weight: r[3] })) }, headers: { secure } };
