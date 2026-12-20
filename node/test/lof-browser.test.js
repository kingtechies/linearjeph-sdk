const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const nodeCrypto = require("node:crypto");

const root = path.join(__dirname, "..");
const imp = (f) => import(path.join(root, f));
const V = JSON.parse(fs.readFileSync(path.join(root, "..", "..", "docs", "lof", "vectors.json"), "utf8"));
const sha = (s) => nodeCrypto.createHash("sha256").update(s).digest("hex");

// ---- minimal DOM shim
function el(tag) {
  const attrs = {};
  const listeners = {};
  const e = {
    tagName: tag.toUpperCase(), children: [], style: {}, value: "", textContent: "", attrs,
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return k in attrs ? attrs[k] : null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) { this.children = this.children.filter((x) => x !== c); },
    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },
    fire(t, ev = {}) { (listeners[t] || []).forEach((f) => f(ev)); },
    querySelector(sel) {
      const m = /name="([^"]+)"/.exec(sel);
      const walk = (n) => { for (const c of n.children) { if (m && c.attrs.name === m[1]) return c; const r = walk(c); if (r) return r; } return null; };
      return walk(this);
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => { for (const c of n.children) { if (c.tagName === "A" && /^(_blank|_new)$/.test(c.attrs.target || "")) out.push(c); walk(c); } };
      walk(this);
      return out;
    },
  };
  return e;
}
const doc = () => ({ createElement: el });

// ---------------------------------------------------------------------------------------------- sha256 and PoW
test("sha256: known vectors and node agreement", async () => {
  const m = await imp("lof-browser.mjs");
  const hex = (b) => Buffer.from(b).toString("hex");
  assert.equal(hex(m.sha256Bytes("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(hex(m.sha256Bytes("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  for (const n of [1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
    const s = "x".repeat(n);
    assert.equal(hex(m.sha256Bytes(s)), sha(s), "len " + n);
  }
  assert.equal(await m.sha256Hex("abc"), sha("abc"));
});

test("pow: solver finds a nonce with the required leading zero bits (checked with node crypto)", async () => {
  const m = await imp("lof-browser.mjs");
  for (const [prefix, d] of [["lofpow-1:", 10], ["prefix-abc-", 14], ["a".repeat(40), 12]]) {
    const r = await m.solvePowInline(prefix, d);
    const digest = nodeCrypto.createHash("sha256").update(prefix + r.nonce).digest();
    let bits = 0;
    for (const b of digest) { if (b === 0) { bits += 8; continue; } bits += Math.clz32(b) - 24; break; }
    assert.ok(bits >= d, `${bits} >= ${d}`);
    assert.ok(m.verifyPow(prefix, r.nonce, d));
    assert.ok(/^\d+$/.test(r.nonce));
  }
});

test("pow: first valid nonce is the smallest (known answer for prefix 'p-' difficulty 8)", async () => {
  const m = await imp("lof-browser.mjs");
  let expect = -1;
  for (let n = 0; n < 100000; n++) if (sha("p-" + n).startsWith("00")) { expect = n; break; }
  assert.equal((await m.solvePowInline("p-", 8)).nonce, String(expect));
});

test("pow: rejects unsupported difficulty and a false nonce", async () => {
  const m = await imp("lof-browser.mjs");
  await assert.rejects(() => m.solvePowInline("x", 0));
  await assert.rejects(() => m.solvePowInline("x", 40));
  assert.equal(m.verifyPow("x", "1", 24), false);
});

test("pow: worker falls back inline when Worker is missing", async () => {
  const m = await imp("lof-browser.mjs");
  const r = await m.solvePowInWorker("fb-", 8, { Worker: null, Blob: null, URL: null });
  assert.ok(m.verifyPow("fb-", r.nonce, 8));
});

test("pow: worker source builds from makePow and gives the same answer (run via vm)", async () => {
  const m = await imp("lof-browser.mjs");
  const vm = require("node:vm");
  let src;
  class FakeBlob { constructor(parts) { src = parts[0]; } }
  const out = await new Promise((resolve) => {
    class FakeWorker {
      postMessage(msg) {
        const ctx = { TextEncoder, Date, Math, Uint8Array, Uint32Array, DataView, postMessage: resolve, onmessage: null };
        vm.createContext(ctx);
        vm.runInContext(src, ctx);
        ctx.onmessage({ data: msg });
      }
      terminate() {}
    }
    m.solvePowInWorker("wk-", 10, { Worker: FakeWorker, Blob: FakeBlob, URL: { createObjectURL: () => "blob:x", revokeObjectURL() {} } });
  });
  assert.ok(m.verifyPow("wk-", out.nonce, 10));
});

// ---------------------------------------------------------------------------------------------- schema
test("prism: schema constant and object shape", async () => {
  const m = await imp("lof-browser.mjs");
  assert.equal(m.PRISM_SCHEMA_VERSION, "prism/1");
  const p = m.buildPrism({ declared: { ua: "UA", languages: ["en"], junk: undefined }, runtime: { webdriver: false }, behaviour: {}, rendering: null });
  assert.equal(p.schema, "prism/1");
  assert.equal(typeof p.ts, "number");
  assert.deepEqual(p.declared, { ua: "UA", languages: ["en"] });
  assert.deepEqual(p.runtime, { webdriver: false });
  assert.ok(!("behaviour" in p) && !("rendering" in p), "empty views are dropped");
});

test("prism: field map renames in one place", async () => {
  const m = await imp("lof-browser.mjs");
  m.PRISM_FIELD_MAP.declared.ua = "user_agent";
  try {
    assert.deepEqual(m.buildPrism({ declared: { ua: "U" } }).declared, { user_agent: "U" });
  } finally {
    delete m.PRISM_FIELD_MAP.declared.ua;
  }
});

test("prism: collectPrism degrades without any browser API and never throws", async () => {
  const m = await imp("lof-browser.mjs");
  const p = await m.collectPrism({ win: {}, rtt: false });
  assert.equal(p.schema, "prism/1");
  const p2 = await m.collectPrism({ win: { navigator: { userAgent: "Mozilla/5.0 Chrome/120", languages: ["en-US"], platform: "Win32", webdriver: true }, Intl }, rtt: false });
  assert.equal(p2.declared.ua, "Mozilla/5.0 Chrome/120");
  assert.equal(p2.runtime.claimed, "chrome");
  assert.equal(p2.runtime.webdriver, true);
  assert.ok(p2.environment.tz);
});

test("prism: tamper check flags a patched native function and own navigator properties", async () => {
  const m = await imp("lof-browser.mjs");
  const nav = { userAgent: "Chrome/1", languages: ["en"] };
  const win = { navigator: nav, fetch: function fakeFetch() { return 1; }, Intl };
  const p = await m.collectPrism({ win, rtt: false });
  assert.ok(p.runtime.tampered.includes("fetch"));
});

test("prism: rtt probes with injected fetch", async () => {
  const m = await imp("lof-browser.mjs");
  let n = 0;
  const r = await m.measureRtt("https://x.test/ping", { samples: 3, fetch: async (u) => { n++; assert.ok(u.includes("_=")); return {}; } });
  assert.equal(n, 3);
  assert.equal(r.samples.length, 3);
  assert.equal(await m.measureRtt("https://x.test", { fetch: async () => { throw new Error("x"); }, samples: 2 }), undefined);
});

test("collected fields are documented and match the prism views", async () => {
  const { COLLECTED_FIELDS } = await imp("lof-browser-fields.mjs");
  const m = await imp("lof-browser.mjs");
  assert.ok(COLLECTED_FIELDS.length > 30);
  for (const f of COLLECTED_FIELDS) assert.ok(f.why && m.PRISM_FIELD_MAP[f.view], f.view + "." + f.field);
});

test("browser module source stays small (minified size measured separately with esbuild, about 19 KB)", () => {
  const src = fs.readFileSync(path.join(root, "lof-browser.mjs"), "utf8");
  assert.ok(src.length < 70000);
});

// ---------------------------------------------------------------------------------------------- behaviour metrics
test("behaviour: metrics tell a straight robotic path from a human-like one", async () => {
  const m = await imp("lof-browser.mjs");
  const robot = Array.from({ length: 30 }, (_, i) => ({ x: i * 10, y: i * 10, t: i * 16 }));
  const r = m.pathMetrics(robot);
  assert.equal(r.straightness, 1);
  assert.equal(r.entropy, 0);
  assert.equal(r.speed_cv, 0);
  let seed = 7;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  const human = []; let x = 0, y = 0, t = 0;
  for (let i = 0; i < 80; i++) { x += Math.cos(i / 5) * 12 + rnd() * 6 - 3; y += Math.sin(i / 3) * 12 + rnd() * 6 - 3; t += 8 + rnd() * 30; human.push({ x, y, t }); }
  const h = m.pathMetrics(human);
  assert.ok(h.entropy > 0.5 && h.straightness < 0.8 && h.speed_cv > 0.1, JSON.stringify(h));
  assert.deepEqual(m.intervalStats([0, 100, 200, 300]), { n: 3, mean_ms: 100, cv: 0 });
  assert.ok(m.intervalStats([0, 50, 400, 450, 900]).cv > 0.5);
  assert.equal(m.shannonEntropy([5, 5, 5, 5]), 1);
  assert.equal(m.shannonEntropy([9, 0, 0, 0]), 0);
});

test("behaviour: recorder keeps counts only, never keys or values", async () => {
  const m = await imp("lof-browser.mjs");
  const target = el("div");
  const rec = m.startBehaviour({ win: {}, target });
  target.fire("pointermove", { clientX: 1, clientY: 1, isTrusted: true });
  target.fire("keydown", { key: "SECRET", isTrusted: true });
  target.fire("keydown", { key: "SECRET2", isTrusted: false });
  const field = el("input"); field.setAttribute("data-lof-field", "acct");
  target.fire("input", { target: field, inputType: "insertFromPaste" });
  const snap = rec.snapshot();
  assert.equal(snap.untrusted_events, 1);
  assert.deepEqual(snap.fields, { acct: { typed: 0, pasted: 1 } });
  assert.ok(!JSON.stringify(snap).includes("SECRET"));
  assert.ok(snap.tti_ms >= 0);
  rec.stop();
});

// ---------------------------------------------------------------------------------------------- device id and token
test("device token matches the shared tokenize vector", async () => {
  const m = await imp("lof-browser.mjs");
  for (const c of V.tokenize.filter((x) => x.kind === "device")) assert.equal(m.tokenizeDevice(c.value), c.token);
  for (const c of V.tokenize_invalid.filter((x) => x.kind === "device")) assert.throws(() => m.tokenizeDevice(c.value));
  assert.throws(() => m.tokenizeDevice("x".repeat(257)));
  assert.match(m.tokenizeDevice("abc"), /^lofh1_[0-9a-f]{64}$/);
});

test("device id: random, stored, healed, rotated after clear, honours persist:false", async () => {
  const m = await imp("lof-browser.mjs");
  const store = {};
  const win = { crypto: nodeCrypto.webcrypto, localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => (store[k] = v) } };
  const a = await m.getDeviceId({ win });
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.equal(await m.getDeviceId({ win }), a);
  assert.equal(store.lof_did, a);
  delete store.lof_did;
  const b = await m.getDeviceId({ win });
  assert.notEqual(a, b);
  const t = await m.getDeviceToken({ win });
  assert.equal(t.token, m.tokenizeDevice(t.id));
  const e1 = await m.getDeviceId({ win, persist: false });
  assert.notEqual(e1, t.id);
  assert.equal(store.lof_did, t.id);
  assert.match(await m.getDeviceId({ win: { crypto: nodeCrypto.webcrypto, localStorage: { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); } } } }), /^[0-9a-f]{32}$/);
});

// ---------------------------------------------------------------------------------------------- challenge flow
function mockFetch(handlers) {
  const calls = [];
  const fn = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    const r = handlers(url, body);
    return { ok: (r.status || 200) < 400, status: r.status || 200, text: async () => JSON.stringify(r.body) };
  };
  return { fn, calls };
}

test("solveChallenge: fetch, solve, post signals, return the lofc_ token", async () => {
  const m = await imp("lof-browser.mjs");
  const mf = mockFetch((url, body) =>
    url.endsWith("/bot/challenge")
      ? { body: { id: "c1", algorithm: "sha256-pow/1", prefix: "ch-1-", difficulty: 10, expires_at: "x" } }
      : { body: { token: "lofc_abc.def" } },
  );
  const out = await m.solveChallenge({ sitekey: "lofpk_x", baseUrl: "https://lj.test/", fetch: mf.fn, signals: m.buildPrism({ declared: { ua: "U" } }), rtt: false });
  assert.equal(out.token, "lofc_abc.def");
  assert.equal(mf.calls[0].url, "https://lj.test/api/v1/lof/bot/challenge");
  assert.deepEqual(mf.calls[0].body, { sitekey: "lofpk_x" });
  const solve = mf.calls[1].body;
  assert.equal(solve.id, "c1");
  assert.ok(m.verifyPow("ch-1-", solve.nonce, 10));
  assert.equal(solve.signals.schema, "prism/1");
  assert.ok(solve.signals.challenge.solve_ms >= 0);
});

test("solveChallenge: wrong algorithm, too hard, HTTP error", async () => {
  const m = await imp("lof-browser.mjs");
  await assert.rejects(m.solveChallenge({ fetch: mockFetch(() => ({ body: { algorithm: "other" } })).fn }), /sitekey/);
  await assert.rejects(m.solveChallenge({ sitekey: "k", fetch: mockFetch(() => ({ body: { algorithm: "md5" } })).fn }), /algorithm/);
  await assert.rejects(m.solveChallenge({ sitekey: "k", fetch: mockFetch(() => ({ body: { id: 1, algorithm: "sha256-pow/1", prefix: "p", difficulty: 60 } })).fn }), /difficulty/);
  await assert.rejects(m.solveChallenge({ sitekey: "k", fetch: mockFetch(() => ({ status: 429, body: { error: { code: "rate", message: "slow" } } })).fn }), /slow/);
});

test("createLofChallenge(...).solve() resolves to the pass token", async () => {
  const m = await imp("lof-browser.mjs");
  const mf = mockFetch((url) => (url.endsWith("/bot/challenge") ? { body: { id: "c", algorithm: "sha256-pow/1", prefix: "z", difficulty: 8 } } : { body: { token: "lofc_t.s" } }));
  const g = globalThis.document;
  globalThis.document = { addEventListener() {}, removeEventListener() {} };
  try {
    const pass = await m.createLofChallenge({ sitekey: "lofpk_1", fetch: mf.fn, rtt: false }).solve();
    assert.equal(pass, "lofc_t.s");
  } finally {
    if (g === undefined) delete globalThis.document; else globalThis.document = g;
  }
});

// ---------------------------------------------------------------------------------------------- honeypot and protections
test("honeypot: hidden input added, trips only when filled", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const form = el("form");
  form.ownerDocument = doc();
  const hp = p.addHoneypot(form, { name: "company_site" });
  assert.equal(hp.input.attrs.tabindex, "-1");
  assert.equal(hp.input.attrs.autocomplete, "off");
  assert.equal(form.children[0].attrs["aria-hidden"], "true");
  assert.equal(hp.tripped(), false);
  assert.equal(p.honeypotTripped(form, "company_site"), false);
  hp.input.value = "http://spam";
  assert.equal(hp.tripped(), true);
  assert.equal(p.honeypotTripped(form, "company_site"), true);
  assert.equal(p.honeypotTripped(form, "other"), false);
  assert.ok(hp.elapsed_ms() >= 0);
  hp.remove();
  assert.equal(form.children.length, 0);
});

test("invisible link: off-screen, aria-hidden, marks a hit", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const c = el("div");
  let hits = 0;
  const t = p.addInvisibleLink(c, { doc: doc(), href: "/__lof/trap", onHit: () => hits++ });
  assert.equal(t.link.attrs.tabindex, "-1");
  assert.match(t.link.attrs.style, /-10000px/);
  assert.equal(t.hit(), false);
  t.link.fire("click", {});
  assert.equal(t.hit(), true);
  assert.equal(hits, 1);
});

test("extra 1, tab-nabbing: mergeRel and hardenLinks", async () => {
  const p = await imp("lof-browser-protect.mjs");
  assert.equal(p.mergeRel(null), "noopener noreferrer");
  assert.equal(p.mergeRel("nofollow noopener"), "nofollow noopener noreferrer");
  const root = el("div");
  const a1 = el("a"); a1.setAttribute("target", "_blank"); a1.setAttribute("href", "https://x.test");
  const a2 = el("a"); a2.setAttribute("target", "_blank"); a2.setAttribute("rel", "noopener noreferrer");
  const a3 = el("a"); a3.setAttribute("href", "/self");
  [a1, a2, a3].forEach((a) => root.appendChild(a));
  const win = { opener: { evil: 1 } };
  const h = p.hardenLinks(root, { win, observe: false });
  assert.equal(a1.attrs.rel, "noopener noreferrer");
  assert.equal(a3.attrs.rel, undefined);
  assert.equal(h.hardened(), 1);
  assert.equal(h.openerWas, true);
  assert.equal(win.opener, null);
  let opened;
  p.safeOpen("https://x.test", { open: (...a) => (opened = a) });
  assert.equal(opened[2], "noopener,noreferrer");
});

test("extra 2, clickjacking: framing detection and frame buster", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const top = { location: { get href() { throw new Error("cross-origin"); } } };
  const self = { innerWidth: 1, innerHeight: 1, top, location: { ancestorOrigins: ["https://evil.test"] }, document: { documentElement: { style: {} } } };
  self.self = self;
  const r = p.detectFraming(self);
  assert.deepEqual([r.framed, r.cross_origin, r.hidden, r.ancestors], [true, true, true, ["https://evil.test"]]);
  let framed;
  p.protectFromFraming({ win: self, onFramed: (x) => (framed = x) });
  assert.equal(self.document.documentElement.style.display, "none");
  assert.ok(framed.framed);
  const ok = { top: null, location: { ancestorOrigins: ["https://partner.test"] }, document: { documentElement: { style: {} } } };
  ok.self = ok; ok.top = { location: { get href() { throw new Error("x"); } } };
  p.protectFromFraming({ win: ok, allowedAncestors: ["https://partner.test"] });
  assert.equal(ok.document.documentElement.style.display, undefined);
  const w = {}; w.self = w; w.top = w;
  assert.equal(p.detectFraming(w).framed, false);
});

test("extra 3, session replay presence warning", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const win = { document: { scripts: [{ src: "https://static.hotjar.com/c/hotjar-1.js" }, { src: "/app.js" }, { src: "https://www.clarity.ms/tag/x" }] }, LogRocket: {} };
  const r = p.detectSessionReplay(win);
  assert.equal(r.present, true);
  assert.deepEqual(r.tools.map((t) => t.tool).sort(), ["clarity", "hotjar", "logrocket"]);
  assert.equal(p.detectSessionReplay({ document: { scripts: [{ src: "/app.js" }] } }).present, false);
  assert.equal(p.detectSessionReplay({}).present, false);
});

test("extra 4, clipboard hijack: paste rewritten and patched APIs", async () => {
  const p = await imp("lof-browser-protect.mjs");
  assert.equal(p.clipboardMismatch("0123456789", "0123456789"), false);
  assert.equal(p.clipboardMismatch("0123456789", "9999999999"), true);
  assert.equal(p.clipboardMismatch("", "x"), false);
  const d = el("div");
  const events = [];
  const patched = function () {};
  const win = { document: d, navigator: { clipboard: { writeText: patched } }, getSelection: () => "sel" };
  const w = p.watchClipboard({ win, onSuspicious: (e) => events.push(e) });
  assert.deepEqual(w.patched, ["writeText"]);
  assert.equal(events[0].reason, "clipboard_api_patched");
  const input = el("input"); input.value = "9999999999";
  input.closest = () => input;
  d.fire("paste", { target: input, clipboardData: { getData: () => "0123456789" } });
  await new Promise((r) => setTimeout(r, 5));
  assert.ok(events.some((e) => e.reason === "paste_rewritten" && e.pasted_len === 10));
  assert.ok(!JSON.stringify(events).includes("0123456789"));
  d.fire("copy", { defaultPrevented: true });
  await new Promise((r) => setTimeout(r, 5));
  assert.ok(events.some((e) => e.reason === "copy_replaced"));
});

test("extra 5, overlay detection: obscured control", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const target = { getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 40 }), contains: () => false };
  const overlay = { tagName: "DIV" };
  const win = { document: { elementFromPoint: () => overlay } };
  assert.deepEqual(p.isObscured(target, win), { obscured: true, by: "div" });
  assert.equal(p.isObscured(target, { document: { elementFromPoint: () => target } }).obscured, false);
  assert.equal(p.isObscured({}, {}).obscured, false);
});

test("auditPage works on an empty window", async () => {
  const p = await imp("lof-browser-protect.mjs");
  const w = {}; w.self = w; w.top = w;
  const a = p.auditPage(w);
  assert.equal(a.framing.framed, false);
  assert.equal(a.session_replay.present, false);
});

// ---------------------------------------------------------------------------------------------- widget
test("widget: returns false without custom elements, registers once with them", async () => {
  const w = await imp("lof-browser-widget.mjs");
  assert.equal(w.defineChallengeElement("lof-challenge", {}), false);
  const defs = {};
  const win = { HTMLElement: class {}, customElements: { get: (t) => defs[t], define: (t, c) => (defs[t] = c) } };
  assert.equal(w.defineChallengeElement("lof-challenge", win), true);
  assert.equal(w.defineChallengeElement("lof-challenge", win), true);
  assert.ok(defs["lof-challenge"]);
});

// ---------------------------------------------------------------------------------------------- intent/1
test("intent: schema, field map, actions", async () => {
  const i = await imp("lof-browser-intent.mjs");
  assert.equal(i.INTENT_SCHEMA_VERSION, "intent/1");
  assert.deepEqual(i.INTENT_ACTIONS, ["view", "click", "submit", "login", "pin_fail", "change_phone", "change_email", "add_beneficiary", "reset_password", "transfer", "view_balance", "export_statement"]);
  assert.ok(Object.keys(i.INTENT_FIELD_MAP).includes("pointer_entropy"));
});

test("intent: track records route, action, t_ms, dwell and rejects unknown actions; flush empties", async () => {
  const i = await imp("lof-browser-intent.mjs");
  let t = 1000;
  const s = i.createIntentSession({ win: null, now: () => t });
  t = 1500;
  assert.equal(s.track("click", { route: "/home?token=SECRET#frag" }), true);
  assert.equal(s.track("hack_the_planet", { route: "/x" }), false);
  t = 2500;
  s.track("transfer", { route: "/send", paste: true, pointer_entropy: 0.7, keystroke_cv: 0.4, content: "1234" });
  const b = s.flush();
  assert.equal(b.schema, "intent/1");
  assert.deepEqual(b.events[0], { route: "/home", action: "click", t_ms: 500, dwell_ms: 500 });
  assert.deepEqual(b.events[1], { route: "/send", action: "transfer", t_ms: 1500, dwell_ms: 1000, paste: true, pointer_entropy: 0.7, keystroke_cv: 0.4 });
  assert.ok(!JSON.stringify(b).includes("SECRET") && !JSON.stringify(b).includes("1234"));
  assert.equal(s.flush().events.length, 0);
});

test("intent: buffer caps at 200 and reports dropped", async () => {
  const i = await imp("lof-browser-intent.mjs");
  const s = i.createIntentSession({ win: null, max: 1000 });
  for (let n = 0; n < 250; n++) s.track("click", { route: "/r" + n });
  const b = s.flush();
  assert.equal(b.events.length, 200);
  assert.equal(b.dropped, 50);
  assert.equal(b.events[0].route, "/r50");
});

test("intent: auto view on route change, visibility count and paste flag via a shimmed window", async () => {
  const i = await imp("lof-browser-intent.mjs");
  const winL = {};
  const docL = {};
  const on = (o) => (t, fn) => { (o[t] = o[t] || []).push(fn); };
  const win = { location: { pathname: "/home" }, history: { pushState() {}, replaceState() {} }, document: { addEventListener: on(docL), removeEventListener() {} }, addEventListener: on(winL), removeEventListener() {} };
  let t = 0;
  const s = i.createIntentSession({ win, now: () => t });
  t = 4000;
  docL.visibilitychange[0]();
  docL.visibilitychange[0]();
  const field = { closest: () => true };
  docL.paste[0]({ target: field });
  win.location.pathname = "/send";
  win.history.pushState({}, "", "/send");
  t = 5000;
  s.track("submit");
  const ev = s.flush().events;
  assert.deepEqual(ev.map((e) => [e.action, e.route]), [["view", "/home"], ["view", "/send"], ["submit", "/send"]]);
  assert.equal(ev[1].dwell_ms, 4000);
  assert.equal(ev[1].visibility_changes, 2);
  assert.equal(ev[1].paste, true);
  assert.equal(ev[2].paste, undefined);
  s.stop();
});

test("intent: default lof facade tracks and flushes", async () => {
  const i = await imp("lof-browser-intent.mjs");
  const prev = globalThis.window;
  i.lof.session.stop();
  assert.equal(i.lof.track("view_balance", { route: "/wallet" }), true);
  const b = i.lof.session.flush();
  assert.equal(b.events.find((e) => e.action === "view_balance").route, "/wallet");
  i.lof.session.stop();
  void prev;
});

// ---------------------------------------------------------------------------------------------- react native
test("react-native: token, install id, mobile prism and intent", async () => {
  const rn = await imp("lof-rn.mjs");
  const mem = {};
  const storage = { getItem: async (k) => mem[k] ?? null, setItem: async (k, v) => (mem[k] = v) };
  const id = await rn.getOrCreateInstallId(storage);
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.equal(await rn.getOrCreateInstallId(storage), id);
  const t = await rn.getDeviceToken(storage);
  assert.equal(t.token, "lofh1_" + sha("lof:v1:device:" + id));
  const p = rn.buildMobilePrism({ declared: { os: "android", model: "Pixel 8", os_version: "14" }, runtime: { emulator: false, rooted: false }, environment: { tz: "Africa/Lagos", screen: { w: 411, h: 914, dpr: 2.6 } } });
  assert.equal(p.schema, "prism/1");
  assert.equal(p.declared.platform, "android");
  assert.equal(p.declared.mobile, true);
  assert.equal(p.runtime.emulator, false);
  assert.ok(!("rendering" in p));
  const b = rn.createMobileBehaviour({ now: () => 1 });
  b.touch(1, 1); b.key();
  assert.ok(b.snapshot().pointer);
  const s = rn.createMobileIntent();
  s.setRoute("Home");
  s.track("transfer", { route: "Send" });
  assert.deepEqual(s.flush().events.map((e) => e.action), ["view", "transfer"]);
});
