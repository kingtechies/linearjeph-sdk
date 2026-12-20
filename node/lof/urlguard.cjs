"use strict";
/**
 * SSRF guard (`safeOutbound`, `safeFetch`) and open-redirect guard (`safeRedirect`). Contract: docs/lof/CONTRACT-v2.md section J.
 * safeOutbound resolves DNS itself, refuses when ANY answer is private/loopback/link-local/metadata, and returns the vetted address so the
 * caller connects to it (no second lookup, so no DNS rebinding window). Redirects are never followed.
 */
const dns = require("node:dns");
const net = require("node:net");
const http = require("node:http");
const https = require("node:https");
const { bad } = require("./util.cjs");

const V4_BLOCKED = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
  "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
];
const V6_BLOCKED = ["::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"];
const blocklist = new net.BlockList();
for (const c of V4_BLOCKED) { const [a, p] = c.split("/"); blocklist.addSubnet(a, Number(p), "ipv4"); }
for (const c of V6_BLOCKED) { const [a, p] = c.split("/"); blocklist.addSubnet(a, Number(p), "ipv6"); }

/** Groups of an IPv6 address (8 numbers), or null. Accepts dotted tails and `::`. */
function groups6(ip) {
  let s = String(ip).toLowerCase();
  if (!net.isIPv6(s)) return null;
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (m) { const p = m[2].split(".").map(Number); s = m[1] + ((p[0] << 8) | p[1]).toString(16) + ":" + ((p[2] << 8) | p[3]).toString(16); }
  const i = s.indexOf("::");
  let g;
  if (i >= 0) {
    const head = s.slice(0, i) ? s.slice(0, i).split(":") : [], tail = s.slice(i + 2) ? s.slice(i + 2).split(":") : [];
    g = [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail];
  } else g = s.split(":");
  return g.length === 8 ? g.map((x) => parseInt(x, 16)) : null;
}
const v4From = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

/** True when `ip` must never be contacted from a server (private, loopback, link-local, metadata, reserved, multicast, or a v6 form embedding such a v4). */
function isBlockedIp(ip) {
  const s = String(ip).trim().replace(/^\[|\]$/g, "");
  if (net.isIPv4(s)) return blocklist.check(s, "ipv4");
  const g = groups6(s);
  if (!g) return true;                                             // not an IP: refuse
  const zeros5 = g.slice(0, 5).every((x) => x === 0);
  if (zeros5 && (g[5] === 0xffff || g[5] === 0)) return isBlockedIp(v4From(g[6], g[7]));   // ::ffff:a.b.c.d and ::a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isBlockedIp(v4From(g[6], g[7]));   // NAT64
  if (g[0] === 0x2002) return isBlockedIp(v4From(g[1], g[2]));     // 6to4
  return blocklist.check(s, "ipv6");
}

const BAD_HOSTS = /(^|\.)(localhost|local|internal|localdomain|home\.arpa)$/i;

/**
 * Validate an outbound URL. Resolves to { url, hostname, address, family, addresses, port }.
 * opts: { schemes: ["https"], ports, allowHosts: [exact or "*.example.com"], resolver (async host -> [{address,family}]), allowPrivate (tests only) }
 * Throws LofError ssrf_blocked / invalid_url.
 */
async function safeOutbound(input, opts = {}) {
  let u;
  try { u = new URL(String(input)); } catch (_) { throw bad("invalid_url", "not a valid URL"); }
  const schemes = (opts.schemes || ["https"]).map((x) => x.replace(/:$/, "").toLowerCase());
  if (!schemes.includes(u.protocol.replace(":", ""))) throw bad("ssrf_blocked", "URL scheme is not allowed");
  if (u.username || u.password) throw bad("ssrf_blocked", "URLs with credentials are not allowed");
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (!host) throw bad("invalid_url", "URL has no host");
  const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
  const ports = opts.ports || (u.protocol === "https:" ? [443] : [80]);
  if (!ports.includes(port)) throw bad("ssrf_blocked", "URL port is not allowed");
  if (opts.allowHosts && !opts.allowHosts.some((h) => (h.startsWith("*.") ? host.endsWith(h.slice(1)) && host.length > h.length - 1 : host === h.toLowerCase()))) throw bad("ssrf_blocked", "host is not on the allowlist");
  if (!opts.allowPrivate && BAD_HOSTS.test(host)) throw bad("ssrf_blocked", "internal host names are not allowed");
  let addrs;
  if (net.isIP(host)) addrs = [{ address: host, family: net.isIP(host) }];
  else {
    const resolver = opts.resolver || ((h) => dns.promises.lookup(h, { all: true, verbatim: true }));
    try { addrs = await resolver(host); } catch (_) { throw bad("ssrf_blocked", "host did not resolve"); }
    if (!Array.isArray(addrs) || !addrs.length) throw bad("ssrf_blocked", "host did not resolve");
  }
  if (!opts.allowPrivate) for (const a of addrs) if (isBlockedIp(a.address)) throw bad("ssrf_blocked", "host resolves to a private or reserved address");
  return { url: u.toString(), hostname: host, address: addrs[0].address, family: addrs[0].family || net.isIP(addrs[0].address), addresses: addrs.map((a) => a.address), port };
}

/**
 * One HTTP(S) request to a vetted URL, connecting to the address safeOutbound approved. No redirects. Body capped.
 * opts: safeOutbound opts + { method, headers, body, timeoutMs (default 10000), maxBytes (default 1 MiB) }.
 * Resolves { status, headers, body: Buffer }.
 */
async function safeFetch(url, opts = {}) {
  const v = await safeOutbound(url, opts);
  const u = new URL(v.url);
  const mod = u.protocol === "https:" ? https : http;
  const maxBytes = opts.maxBytes || 1 << 20;
  return new Promise((resolve, reject) => {
    const req = mod.request({
      method: opts.method || "GET", hostname: v.hostname, port: v.port, path: u.pathname + u.search, headers: { host: u.host, ...(opts.headers || {}) },
      servername: net.isIP(v.hostname) ? undefined : v.hostname,
      lookup: (_h, _o, cb) => (_o && _o.all ? cb(null, [{ address: v.address, family: v.family }]) : cb(null, v.address, v.family)),
      timeout: opts.timeoutMs || 10000,
    }, (res) => {
      const chunks = []; let n = 0;
      res.on("data", (c) => { n += c.length; if (n > maxBytes) { req.destroy(bad("response_too_large", "response exceeded maxBytes")); return; } chunks.push(c); });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(bad("timeout", "request timed out")));
    req.on("error", reject);
    if (opts.body !== undefined && opts.body !== null) req.write(opts.body);
    req.end();
  });
}

/**
 * Open-redirect guard. Returns `target` when it is a same-site path or an http(s) URL whose host is in `allowedHosts`
 * (exact, or "*.example.com" for subdomains), otherwise `fallback` (default "/"). Never throws.
 */
function safeRedirect(target, allowedHosts = [], fallback = "/") {
  try {
    if (typeof target !== "string" || !target || target.length > 2048) return fallback;
    if (/[\u0000-\u001f\u007f\\]/.test(target) || /[\u0085\u2028\u2029]/.test(target)) return fallback;
    let dec = target;
    for (let i = 0; i < 3; i++) { try { const d = decodeURIComponent(dec); if (d === dec) break; dec = d; } catch (_) { return fallback; } }
    if (/[\u0000-\u001f\u007f\\]/.test(dec)) return fallback;
    if (target.startsWith("/")) {
      if (target.startsWith("//") || dec.startsWith("//")) return fallback;
      return target;
    }
    const u = new URL(target);
    if (u.protocol !== "https:" && u.protocol !== "http:") return fallback;
    if (u.username || u.password) return fallback;
    const host = u.hostname.toLowerCase();
    const okHost = allowedHosts.some((h) => { h = String(h).toLowerCase(); return h.startsWith("*.") ? host.endsWith(h.slice(1)) && host.length > h.length - 1 : host === h; });
    return okHost ? target : fallback;
  } catch (_) { return fallback; }
}

module.exports = { safeOutbound, safeFetch, safeRedirect, isBlockedIp, groups6 };
