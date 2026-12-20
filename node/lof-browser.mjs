/**
 * @linearjeph/sdk/lof/browser: LOF browser module.
 *
 * ESM, zero dependencies, no API key, no side effects on import (tree-shakeable). It runs in the visitor's browser and
 * produces: (1) the LOF Prism views (schema "prism/1", docs/lof/CONTRACT-v2.md section Q), (2) a proof-of-work solver for
 * the LOF Challenge (section H), (3) a stable random device id and its `lofh1_` device token, (4) honeypot helpers,
 * (5) an optional `<lof-challenge>` element and (6) client-side protections (clickjacking, tab-nabbing, session replay,
 * clipboard hijack, overlay clicks).
 *
 * Privacy: nothing here reads form values, keystroke content, cookies, or any identifier. Every collected field is
 * listed in COLLECTED_FIELDS. Behaviour capture stores timing and geometry numbers only. Every collector degrades to an
 * omitted field when an API is missing; collectors never throw.
 */

export const PRISM_SCHEMA_VERSION = "prism/1";
export const CHALLENGE_ALGORITHM = "sha256-pow/1";
export const DEFAULT_BASE_URL = "https://linearjeph.cc";
const MAX_DIFFICULTY = 28;

/**
 * Renames applied when the Prism object is emitted. Keys are this module's internal field names, values are the
 * wire names. Keep the wire names here: if the server schema (apps/api-core/lofbot/prism) differs, edit only this object.
 */
export const PRISM_FIELD_MAP = {
  declared: {},
  runtime: {},
  rendering: {},
  environment: {},
  network: {},
  behaviour: {},
  challenge: {},
};

// ------------------------------------------------------------------------------------------------ small helpers
const G = globalThis;
const safe = (fn, fallback) => {
  try {
    return fn();
  } catch (_) {
    return fallback;
  }
};
const asyncSafe = async (fn, fallback) => {
  try {
    return await fn();
  } catch (_) {
    return fallback;
  }
};
const withTimeout = (p, ms, fallback) =>
  new Promise((resolve) => {
    const t = setTimeout(() => resolve(fallback), ms);
    Promise.resolve(p).then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      () => {
        clearTimeout(t);
        resolve(fallback);
      },
    );
  });
const now = () => (G.performance && typeof G.performance.now === "function" ? G.performance.now() : Date.now());
const toHex = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
  return s;
};
const utf8 = (s) => new TextEncoder().encode(s);
const prune = (o) => {
  const out = {};
  for (const k of Object.keys(o)) if (o[k] !== undefined && o[k] !== null) out[k] = o[k];
  return out;
};
const rename = (view, obj) => {
  const map = PRISM_FIELD_MAP[view] || {};
  const out = {};
  for (const k of Object.keys(obj)) out[map[k] || k] = obj[k];
  return out;
};

// ------------------------------------------------------------------------------------------------ SHA-256 and PoW
/**
 * Self-contained factory: its source is also embedded in the PoW Web Worker through Function.prototype.toString, so it
 * must not reference anything outside itself.
 */
function makePow() {
  const K = new Uint32Array(64);
  const H0 = new Uint32Array(8);
  {
    const primes = [];
    for (let n = 2; primes.length < 64; n++) {
      let p = true;
      for (let i = 0; i < primes.length && primes[i] * primes[i] <= n; i++) if (n % primes[i] === 0) p = false;
      if (p) primes.push(n);
    }
    const frac = (x) => Math.floor((x - Math.floor(x)) * 4294967296);
    for (let i = 0; i < 64; i++) K[i] = frac(Math.cbrt(primes[i]));
    for (let i = 0; i < 8; i++) H0[i] = frac(Math.sqrt(primes[i]));
  }
  const W = new Uint32Array(64);
  let scratch = null;
  let scratchView = null;
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  /** SHA-256 of msg[0..len). Returns a 32-byte Uint8Array. */
  function sha256(msg, len) {
    if (len === undefined) len = msg.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    if (!scratch || scratch.length !== total) {
      scratch = new Uint8Array(total);
      scratchView = new DataView(scratch.buffer);
    }
    scratch.set(len === msg.length ? msg : msg.subarray(0, len));
    scratch[len] = 0x80;
    scratch.fill(0, len + 1);
    scratchView.setUint32(total - 8, Math.floor(len / 0x20000000));
    scratchView.setUint32(total - 4, (len << 3) >>> 0);
    let h0 = H0[0], h1 = H0[1], h2 = H0[2], h3 = H0[3], h4 = H0[4], h5 = H0[5], h6 = H0[6], h7 = H0[7];
    for (let off = 0; off < total; off += 64) {
      for (let t = 0; t < 16; t++) W[t] = scratchView.getUint32(off + t * 4);
      for (let t = 16; t < 64; t++) {
        const a = W[t - 15], b = W[t - 2];
        W[t] = (W[t - 16] + (rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3)) + W[t - 7] + (rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10))) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let t = 0; t < 64; t++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + W[t]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => dv.setUint32(i * 4, v >>> 0));
    return out;
  }
  function zeroBits(d) {
    let n = 0;
    for (let i = 0; i < d.length; i++) {
      if (d[i] === 0) {
        n += 8;
        continue;
      }
      return n + Math.clz32(d[i]) - 24;
    }
    return n;
  }
  /** Search nonces from..from+count for SHA256(prefix + decimal(nonce)) with `difficulty` leading zero bits. */
  function search(prefixBytes, difficulty, from, count) {
    const pl = prefixBytes.length;
    const buf = new Uint8Array(pl + 20);
    buf.set(prefixBytes);
    for (let n = from; n < from + count; n++) {
      let len = pl;
      if (n === 0) buf[len++] = 48;
      else {
        let digits = 0;
        for (let x = n; x > 0; x = Math.floor(x / 10)) digits++;
        len += digits;
        for (let x = n, i = len - 1; x > 0; x = Math.floor(x / 10), i--) buf[i] = 48 + (x % 10);
      }
      if (zeroBits(sha256(buf, len)) >= difficulty) return n;
    }
    return -1;
  }
  return { sha256, zeroBits, search };
}

let POW;
const pow = () => POW || (POW = makePow());

/** Synchronous SHA-256 (pure JS) of bytes or a string. Returns a Uint8Array. */
export function sha256Bytes(input) {
  return pow().sha256(typeof input === "string" ? utf8(input) : input);
}
/** SHA-256 hex of bytes or a string. Uses SubtleCrypto when present, else the JS implementation. */
export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? utf8(input) : input;
  const subtle = G.crypto && G.crypto.subtle;
  if (subtle) {
    const out = await asyncSafe(async () => new Uint8Array(await subtle.digest("SHA-256", bytes)), null);
    if (out) return toHex(out);
  }
  return toHex(pow().sha256(bytes));
}
/** Count of leading zero bits of a digest. */
export function leadingZeroBits(digest) {
  return pow().zeroBits(digest);
}
/** True if SHA256(prefix + nonce) has at least `difficulty` leading zero bits. */
export function verifyPow(prefix, nonce, difficulty) {
  return leadingZeroBits(sha256Bytes(String(prefix) + String(nonce))) >= difficulty;
}

/**
 * Find a nonce on the current thread, yielding to the event loop between chunks. Returns {nonce, attempts, ms}.
 * The nonce is a decimal string: the hashed message is utf8(prefix + nonce).
 */
export async function solvePowInline(prefix, difficulty, opts = {}) {
  checkDifficulty(difficulty);
  const p = pow();
  const pb = utf8(String(prefix));
  const chunk = opts.chunk || 20000;
  const t0 = now();
  for (let from = 0; ; from += chunk) {
    const n = p.search(pb, difficulty, from, chunk);
    if (n >= 0) return { nonce: String(n), attempts: n + 1, ms: Math.round(now() - t0) };
    if (opts.signal && opts.signal.aborted) throw new Error("aborted");
    await new Promise((r) => setTimeout(r, 0));
  }
}

function checkDifficulty(d) {
  if (!Number.isInteger(d) || d < 1 || d > MAX_DIFFICULTY) throw new Error("unsupported challenge difficulty");
}

const WORKER_SRC = () =>
  `const P=(${makePow.toString()})();onmessage=(e)=>{const{prefix,difficulty}=e.data;const pb=new TextEncoder().encode(prefix);const t0=Date.now();for(let from=0;;from+=50000){const n=P.search(pb,difficulty,from,50000);if(n>=0){postMessage({nonce:String(n),attempts:n+1,ms:Date.now()-t0});return}}};`;

/**
 * Solve a challenge in a Web Worker so the page stays responsive. Falls back to solvePowInline when Workers or Blob URLs
 * are unavailable (or blocked by CSP). Returns {nonce, attempts, ms}.
 */
export async function solvePowInWorker(prefix, difficulty, opts = {}) {
  checkDifficulty(difficulty);
  const W = opts.Worker || G.Worker;
  const B = opts.Blob || G.Blob;
  const U = opts.URL || G.URL;
  if (!W || !B || !U || !U.createObjectURL) return solvePowInline(prefix, difficulty, opts);
  let url, worker;
  try {
    url = U.createObjectURL(new B([WORKER_SRC()], { type: "text/javascript" }));
    worker = new W(url);
  } catch (_) {
    if (url) safe(() => U.revokeObjectURL(url));
    return solvePowInline(prefix, difficulty, opts);
  }
  return new Promise((resolve, reject) => {
    const done = (fn, v) => {
      safe(() => worker.terminate());
      safe(() => U.revokeObjectURL(url));
      fn(v);
    };
    worker.onmessage = (e) => done(resolve, e.data);
    worker.onerror = () => {
      safe(() => worker.terminate());
      safe(() => U.revokeObjectURL(url));
      solvePowInline(prefix, difficulty, opts).then(resolve, reject);
    };
    worker.postMessage({ prefix: String(prefix), difficulty });
    if (opts.signal) opts.signal.addEventListener("abort", () => done(reject, new Error("aborted")));
  });
}

// ------------------------------------------------------------------------------------------------ device id and token
const DID_KEY = "lof_did";
const idb = (win) => win.indexedDB;
function idbGet(win) {
  return new Promise((resolve) => {
    try {
      const req = idb(win).open("lof", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("kv");
      req.onerror = () => resolve(null);
      req.onsuccess = () => {
        try {
          const g = req.result.transaction("kv").objectStore("kv").get(DID_KEY);
          g.onsuccess = () => resolve(typeof g.result === "string" ? g.result : null);
          g.onerror = () => resolve(null);
        } catch (_) {
          resolve(null);
        }
      };
    } catch (_) {
      resolve(null);
    }
  });
}
function idbSet(win, value) {
  return new Promise((resolve) => {
    try {
      const req = idb(win).open("lof", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("kv");
      req.onerror = () => resolve(false);
      req.onsuccess = () => {
        try {
          const tx = req.result.transaction("kv", "readwrite");
          tx.objectStore("kv").put(value, DID_KEY);
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => resolve(false);
        } catch (_) {
          resolve(false);
        }
      };
    } catch (_) {
      resolve(false);
    }
  });
}
/** 128 random bits as 32 hex chars (crypto.getRandomValues; Math.random only if the platform has no CSPRNG). */
export function randomId(win = G) {
  const bytes = new Uint8Array(16);
  const c = win.crypto;
  if (c && c.getRandomValues) c.getRandomValues(bytes);
  else for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  return toHex(bytes);
}
const ID_RE = /^[0-9a-f]{32}$/;
/**
 * A random device id kept in localStorage and IndexedDB. If either store still has it the other is healed; if the visitor
 * cleared both, a new id is created (rotation on clear). The id is random, not derived from the hardware.
 * Pass {persist:false} to get an in-memory id only (consent not given).
 */
export async function getDeviceId(opts = {}) {
  const win = opts.win || G;
  if (opts.persist === false) return randomId(win);
  const fromLs = safe(() => win.localStorage.getItem(DID_KEY), null);
  const fromIdb = win.indexedDB ? await withTimeout(idbGet(win), 800, null) : null;
  let id = [fromLs, fromIdb].find((v) => typeof v === "string" && ID_RE.test(v));
  if (!id) id = randomId(win);
  if (fromLs !== id) safe(() => win.localStorage.setItem(DID_KEY, id));
  if (fromIdb !== id && win.indexedDB) await withTimeout(idbSet(win, id), 800, false);
  return id;
}
/**
 * `lofh1_` token for a device id, the same value the server tokenizer gives for kind "device":
 * "lofh1_" + hex(sha256("lof:v1:device:" + trim(id))). The id is trimmed and must be 1 to 256 characters.
 */
export function tokenizeDevice(id) {
  const s = String(id).trim();
  if (s.length < 1 || s.length > 256) throw new Error("not a valid device");
  return "lofh1_" + toHex(sha256Bytes("lof:v1:device:" + s));
}
/** Device id plus its `lofh1_` token. */
export async function getDeviceToken(opts = {}) {
  const id = await getDeviceId(opts);
  return { id, token: tokenizeDevice(id) };
}

// ------------------------------------------------------------------------------------------------ metrics (pure)
/** Mean, standard deviation and coefficient of variation of the gaps between sorted timestamps (ms). */
export function intervalStats(times) {
  const gaps = [];
  for (let i = 1; i < times.length; i++) gaps.push(times[i] - times[i - 1]);
  const n = gaps.length;
  if (!n) return { n: 0, mean_ms: 0, cv: 0 };
  const mean = gaps.reduce((a, b) => a + b, 0) / n;
  const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / n);
  return { n, mean_ms: Math.round(mean), cv: mean > 0 ? +(sd / mean).toFixed(3) : 0 };
}
/** Normalised Shannon entropy (0..1) of a histogram. */
export function shannonEntropy(counts) {
  const total = counts.reduce((a, b) => a + b, 0);
  if (!total || counts.length < 2) return 0;
  let h = 0;
  for (const c of counts) if (c > 0) h -= (c / total) * Math.log2(c / total);
  return +(h / Math.log2(counts.length)).toFixed(3);
}
/** Shape metrics of a pointer or touch path [{x, y, t}]. Returns numbers only. */
export function pathMetrics(points) {
  const n = points.length;
  if (n < 3) return { n, entropy: 0, turn: 0, straightness: 1, speed_cv: 0, length: 0 };
  const bins = new Array(8).fill(0);
  let length = 0, turn = 0, turns = 0, prevAngle = null;
  const speeds = [];
  for (let i = 1; i < n; i++) {
    const dx = points[i].x - points[i - 1].x, dy = points[i].y - points[i - 1].y;
    const d = Math.hypot(dx, dy);
    if (d === 0) continue;
    length += d;
    const a = Math.atan2(dy, dx);
    bins[Math.floor((((a + Math.PI) / (2 * Math.PI)) * 8) % 8)]++;
    if (prevAngle !== null) {
      let da = Math.abs(a - prevAngle);
      if (da > Math.PI) da = 2 * Math.PI - da;
      turn += da;
      turns++;
    }
    prevAngle = a;
    const dt = points[i].t - points[i - 1].t;
    if (dt > 0) speeds.push(d / dt);
  }
  const disp = Math.hypot(points[n - 1].x - points[0].x, points[n - 1].y - points[0].y);
  const mean = speeds.length ? speeds.reduce((a, b) => a + b, 0) / speeds.length : 0;
  const sd = speeds.length ? Math.sqrt(speeds.reduce((a, b) => a + (b - mean) ** 2, 0) / speeds.length) : 0;
  return {
    n,
    entropy: shannonEntropy(bins),
    turn: turns ? +(turn / turns).toFixed(3) : 0,
    straightness: length ? +(disp / length).toFixed(3) : 1,
    speed_cv: mean > 0 ? +(sd / mean).toFixed(3) : 0,
    length: Math.round(length),
  };
}

// ------------------------------------------------------------------------------------------------ behaviour recorder
/**
 * Records interaction metrics on `target` (default document). Keeps timing and geometry only: key events store a time,
 * never the key; field events store counts, never values. `snapshot()` returns the behaviour view; `stop()` detaches.
 */
export function startBehaviour(opts = {}) {
  const win = opts.win || G;
  const target = opts.target || win.document;
  const t0 = now();
  const st = { pts: [], keys: [], scroll: [], first: -1, untrusted: 0, focus: 0, blur: 0, fields: {} };
  const MAX = 300;
  const touch = (e) => {
    if (e.isTrusted === false) st.untrusted++;
    if (st.first < 0) st.first = Math.round(now() - t0);
  };
  const on = [];
  const add = (type, fn) => {
    if (!target || !target.addEventListener) return;
    target.addEventListener(type, fn, { passive: true, capture: true });
    on.push([type, fn]);
  };
  const point = (e) => {
    touch(e);
    const p = e.touches && e.touches[0] ? e.touches[0] : e;
    if (st.pts.length < MAX && typeof p.clientX === "number") st.pts.push({ x: p.clientX, y: p.clientY, t: now() });
  };
  add("pointermove", point);
  add("touchmove", point);
  add("mousemove", point);
  add("pointerdown", touch);
  add("click", touch);
  add("keydown", (e) => {
    touch(e);
    if (st.keys.length < MAX) st.keys.push(now());
  });
  const scr = (e) => {
    touch(e);
    if (st.scroll.length < MAX) st.scroll.push(now());
  };
  add("scroll", scr);
  add("wheel", scr);
  add("focusin", () => st.focus++);
  add("focusout", () => st.blur++);
  const fieldOf = (e) => {
    const el = e.target;
    const name = el && el.getAttribute && el.getAttribute("data-lof-field");
    return name ? (st.fields[name] = st.fields[name] || { typed: 0, pasted: 0 }) : null;
  };
  add("input", (e) => {
    const f = fieldOf(e);
    if (!f) return;
    const t = e.inputType || "";
    if (t === "insertFromPaste" || t === "insertFromDrop") f.pasted++;
    else f.typed++;
  });
  add("paste", (e) => {
    const f = fieldOf(e);
    if (f && !(e.inputType || "")) f.pasted = Math.max(f.pasted, 1);
  });
  return {
    snapshot() {
      return prune({
        pointer: pathMetrics(st.pts),
        keys: intervalStats(st.keys),
        scroll: intervalStats(st.scroll),
        tti_ms: st.first >= 0 ? st.first : null,
        untrusted_events: st.untrusted,
        focus_changes: st.focus + st.blur,
        fields: Object.keys(st.fields).length ? st.fields : null,
        elapsed_ms: Math.round(now() - t0),
      });
    },
    stop() {
      for (const [t, fn] of on) safe(() => target.removeEventListener(t, fn, { capture: true }));
      on.length = 0;
    },
  };
}

// ------------------------------------------------------------------------------------------------ Prism collectors
const NATIVE_RE = /\{\s*\[native code\]\s*\}\s*$/;
const isNative = (fn) => typeof fn === "function" && safe(() => NATIVE_RE.test(Function.prototype.toString.call(fn)), false);

function claimedBrowser(ua) {
  if (/Edg(e|A|iOS)?\//.test(ua)) return "edge";
  if (/Firefox\/|FxiOS\//.test(ua)) return "firefox";
  if (/Chrome\/|CriOS\//.test(ua) || /HeadlessChrome/.test(ua)) return "chrome";
  if (/Safari\//.test(ua)) return "safari";
  return "other";
}

function collectDeclared(win) {
  const n = win.navigator || {};
  return prune({
    ua: n.userAgent,
    languages: safe(() => Array.from(n.languages || []), undefined),
    platform: n.platform,
    vendor: n.vendor,
  });
}
async function collectUaData(win) {
  const d = win.navigator && win.navigator.userAgentData;
  if (!d) return undefined;
  const base = { brands: safe(() => d.brands.map((b) => ({ brand: b.brand, version: b.version })), []), mobile: d.mobile, platform: d.platform };
  const high = await withTimeout(asyncSafe(() => d.getHighEntropyValues(["architecture", "bitness", "platformVersion", "model"]), null), 500, null);
  if (high) Object.assign(base, { architecture: high.architecture, bitness: high.bitness, platform_version: high.platformVersion, model: high.model });
  return prune(base);
}

const AUTOMATION_GLOBALS = [
  "__nightmare", "_phantom", "callPhantom", "__selenium_unwrapped", "__webdriver_evaluate", "__driver_evaluate", "_Selenium_IDE_Recorder",
  "domAutomation", "domAutomationController", "__playwright", "__pw_manual", "__PW_inspect", "_playwrightInstance", "puppeteer", "__puppeteer_evaluation_script__",
  "__lastWatirAlert", "cdc_adoQpoasnfa76pfcZLmcfl_Array", "__fxdriver_unwrapped", "_selenium", "__webdriverFunc", "$cdc_asdjflasutopfhvcZLmcfl_",
];
/** Probes live in a lazily loaded chunk (lof-browser-probes.mjs) to keep this file small. */
const featureProbes = (win) => import("./lof-browser-probes.mjs").then((m) => m.featureProbes(win));

function tamperChecks(win) {
  const bad = [];
  const nav = win.navigator;
  const P = (C, k) => safe(() => win[C].prototype[k], undefined);
  const gt = (k) => safe(() => Object.getOwnPropertyDescriptor(win.Navigator.prototype, k).get, undefined);
  const checks = [
    ["Function.toString", Function.prototype.toString], ["fetch", win.fetch], ["Date.tz", P("Date", "getTimezoneOffset")],
    ["Canvas.toDataURL", P("HTMLCanvasElement", "toDataURL")], ["Canvas.getImageData", P("CanvasRenderingContext2D", "getImageData")],
    ["WebGL.getParameter", P("WebGLRenderingContext", "getParameter")], ["Permissions.query", P("Permissions", "query")],
    ...["languages", "webdriver", "userAgent", "hardwareConcurrency"].map((k) => ["Navigator." + k, gt(k)]),
  ];
  for (const [name, fn] of checks) if (typeof fn === "function" && !isNative(fn)) bad.push(name);
  // Stealth kits define own properties on the navigator instance; a real browser keeps them on Navigator.prototype.
  const own = safe(() => Object.getOwnPropertyNames(nav), []);
  for (const k of own) if (["webdriver", "languages", "platform", "userAgent", "hardwareConcurrency", "plugins", "vendor"].includes(k)) bad.push("own:navigator." + k);
  return bad;
}

function iframeMismatch(win) {
  const doc = win.document;
  if (!doc || !doc.createElement || !doc.body) return undefined;
  const f = doc.createElement("iframe");
  f.style.cssText = "position:absolute;width:0;height:0;border:0;visibility:hidden";
  f.setAttribute("aria-hidden", "true");
  doc.body.appendChild(f);
  try {
    const w = f.contentWindow;
    if (!w) return undefined;
    const diff = [];
    for (const k of ["userAgent", "platform", "hardwareConcurrency", "vendor", "webdriver"]) if (safe(() => w.navigator[k] !== win.navigator[k], false)) diff.push(k);
    if (safe(() => String(w.navigator.languages) !== String(win.navigator.languages), false)) diff.push("languages");
    if (safe(() => w.navigator.plugins.length !== win.navigator.plugins.length, false)) diff.push("plugins");
    return diff;
  } finally {
    safe(() => doc.body.removeChild(f));
  }
}

const WORKER_PROBE = `postMessage({ua:navigator.userAgent,platform:navigator.platform,hardware_concurrency:navigator.hardwareConcurrency,languages:Array.from(navigator.languages||[]),tz:(Intl.DateTimeFormat().resolvedOptions()||{}).timeZone,device_memory:navigator.deviceMemory})`;
function workerContext(win) {
  return new Promise((resolve) => {
    if (!win.Worker || !win.Blob || !win.URL || !win.URL.createObjectURL) return resolve(undefined);
    let url, w;
    const finish = (v) => {
      safe(() => w && w.terminate());
      safe(() => url && win.URL.revokeObjectURL(url));
      resolve(v);
    };
    try {
      url = win.URL.createObjectURL(new win.Blob([WORKER_PROBE], { type: "text/javascript" }));
      w = new win.Worker(url);
      w.onmessage = (e) => finish(e.data);
      w.onerror = () => finish(undefined);
    } catch (_) {
      finish(undefined);
    }
  });
}

async function collectRuntime(win, claimed) {
  const nav = win.navigator || {};
  const perm = await withTimeout(
    asyncSafe(async () => (nav.permissions ? (await nav.permissions.query({ name: "notifications" })).state : undefined), undefined),
    500,
    undefined,
  );
  const notification = safe(() => win.Notification.permission, undefined);
  return prune({
    claimed,
    features: await withTimeout(asyncSafe(() => featureProbes(win), undefined), 1500, undefined),
    webdriver: safe(() => nav.webdriver === true, undefined),
    automation_globals: AUTOMATION_GLOBALS.filter((k) => safe(() => k in win, false)),
    tampered: safe(() => tamperChecks(win), []),
    frame_mismatch: safe(() => iframeMismatch(win), undefined),
    worker: await withTimeout(workerContext(win), 1500, undefined),
    notification_permission: notification && perm ? { notification, permissions_api: perm } : undefined,
    hardware_concurrency: nav.hardwareConcurrency,
    device_memory: nav.deviceMemory,
    plugins_count: safe(() => nav.plugins.length, undefined),
  });
}

function drawCanvas(doc) {
  const c = doc.createElement("canvas");
  c.width = 240;
  c.height = 60;
  const x = c.getContext("2d");
  if (!x) return null;
  x.textBaseline = "alphabetic";
  const g = x.createLinearGradient(0, 0, 240, 60);
  g.addColorStop(0, "#f60");
  g.addColorStop(1, "#069");
  x.fillStyle = g;
  x.fillRect(0, 0, 240, 60);
  x.fillStyle = "#fff";
  x.font = "16px Arial, sans-serif";
  x.fillText("LOF prism 0123456789 éü☃", 6, 24);
  x.strokeStyle = "rgba(10,200,120,0.7)";
  x.beginPath();
  x.arc(180, 36, 18, 0, Math.PI * 1.7);
  x.stroke();
  x.font = "italic 14px serif";
  x.fillText("\u{1F600} ffi", 120, 52);
  return c.toDataURL();
}
function collectWebgl(doc) {
  const c = doc.createElement("canvas");
  const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
  if (!gl) return undefined;
  const ext = gl.getExtension("WEBGL_debug_renderer_info");
  return prune({
    webgl_vendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
    webgl_renderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
    webgl_max_texture: gl.getParameter(gl.MAX_TEXTURE_SIZE),
  });
}
async function renderAudio(win) {
  const Ctx = win.OfflineAudioContext || win.webkitOfflineAudioContext;
  if (!Ctx) return null;
  const ctx = new Ctx(1, 5000, 44100);
  const osc = ctx.createOscillator();
  osc.type = "triangle";
  osc.frequency.value = 10000;
  const comp = ctx.createDynamicsCompressor();
  osc.connect(comp);
  comp.connect(ctx.destination);
  osc.start(0);
  const buf = await ctx.startRendering();
  const data = buf.getChannelData(0).slice(4500);
  return sha256Hex(new Uint8Array(new Float32Array(data).buffer)).then((h) => h.slice(0, 32));
}
async function collectRendering(win) {
  const doc = win.document;
  const out = {};
  if (doc && doc.createElement) {
    const a = safe(() => drawCanvas(doc), null);
    const b = safe(() => drawCanvas(doc), null);
    if (a && b) {
      out.canvas_hash = (await sha256Hex(a)).slice(0, 32);
      out.canvas_noise = a !== b;
    }
    Object.assign(out, safe(() => collectWebgl(doc), {}));
  }
  const a1 = await withTimeout(asyncSafe(() => renderAudio(win), null), 1500, null);
  if (a1) {
    const a2 = await withTimeout(asyncSafe(() => renderAudio(win), null), 1500, null);
    out.audio_hash = a1;
    if (a2) out.audio_stable = a1 === a2;
  }
  return prune(out);
}

function collectEnvironment(win) {
  const s = win.screen || {};
  const tz = safe(() => Intl.DateTimeFormat().resolvedOptions(), {});
  return prune({
    tz_offset: safe(() => new Date().getTimezoneOffset(), undefined),
    tz: tz.timeZone,
    locale: tz.locale,
    screen: prune({
      w: s.width, h: s.height, avail_w: s.availWidth, avail_h: s.availHeight, depth: s.colorDepth,
      inner_w: win.innerWidth, inner_h: win.innerHeight, outer_w: win.outerWidth, outer_h: win.outerHeight,
      dpr: win.devicePixelRatio, touch: safe(() => win.navigator.maxTouchPoints, undefined),
    }),
    battery_api: safe(() => "getBattery" in win.navigator, undefined),
    sensors: safe(() => "DeviceMotionEvent" in win || "ondeviceorientation" in win, undefined),
    pointer_coarse: safe(() => win.matchMedia("(pointer: coarse)").matches, undefined),
    hover: safe(() => win.matchMedia("(hover: hover)").matches, undefined),
  });
}

/** Measure round trips to a LOF URL with performance.now. Returns {samples, min, median}. */
export async function measureRtt(url, opts = {}) {
  const f = opts.fetch || G.fetch;
  if (typeof f !== "function") return undefined;
  const n = opts.samples || 5;
  const samples = [];
  for (let i = 0; i < n; i++) {
    const t = now();
    const ok = await withTimeout(
      asyncSafe(async () => {
        await f(url + (url.includes("?") ? "&" : "?") + "_=" + i + Math.floor(Math.random() * 1e6), { method: "GET", cache: "no-store", mode: opts.mode || "no-cors", credentials: "omit" });
        return true;
      }, false),
      opts.timeoutMs || 3000,
      false,
    );
    if (ok) samples.push(Math.round(now() - t));
  }
  if (!samples.length) return undefined;
  const sorted = [...samples].sort((a, b) => a - b);
  return { samples, min: sorted[0], median: sorted[sorted.length >> 1] };
}
async function collectNetwork(win, o) {
  const conn = safe(() => win.navigator.connection, null);
  const ping = o.pingUrl || (o.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "") + "/api/v1/lof/bot/ping";
  const rtt = o.rtt === false ? undefined : await measureRtt(ping, { fetch: o.fetch, samples: o.rttSamples });
  return prune({
    rtt_ms: rtt,
    connection: conn ? prune({ type: conn.effectiveType, rtt: conn.rtt, downlink: conn.downlink, save_data: conn.saveData }) : undefined,
    ...(o.network ? await withTimeout(asyncSafe(() => o.network(win), undefined), 2000, undefined) : undefined),
  });
}

/**
 * Collect the Prism views. Options: baseUrl, pingUrl, fetch, rtt (false to skip), rttSamples, network (async (win) => object merged into the network view; see webrtcCandidates in the protect module),
 * behaviour (a recorder from startBehaviour), win, timeoutMs (overall cap, default 6000). Never throws; a view that cannot
 * be collected is omitted.
 */
export async function collectPrism(opts = {}) {
  const win = opts.win || G;
  const run = async () => {
    const declared = collectDeclared(win);
    const claimed = claimedBrowser(declared.ua || "");
    const [uaData, runtime, rendering, network] = await Promise.all([
      asyncSafe(() => collectUaData(win), undefined),
      asyncSafe(() => collectRuntime(win, claimed), undefined),
      asyncSafe(() => collectRendering(win), undefined),
      asyncSafe(() => collectNetwork(win, opts), undefined),
    ]);
    if (uaData) declared.ua_data = uaData;
    const view = (name, v) => (v && Object.keys(v).length ? { [name]: rename(name, v) } : {});
    return {
      schema: PRISM_SCHEMA_VERSION,
      ts: Date.now(),
      ...view("declared", declared),
      ...view("runtime", runtime),
      ...view("rendering", rendering),
      ...view("environment", safe(() => collectEnvironment(win), undefined)),
      ...view("network", network),
      ...view("behaviour", opts.behaviour ? opts.behaviour.snapshot() : undefined),
    };
  };
  return withTimeout(run(), opts.timeoutMs || 6000, { schema: PRISM_SCHEMA_VERSION, ts: Date.now(), partial: true });
}

/** Build a Prism object from views you already have (used by the React Native helper and by tests). Empty views are dropped. */
export function buildPrism(views = {}) {
  const out = { schema: PRISM_SCHEMA_VERSION, ts: Date.now() };
  for (const name of Object.keys(PRISM_FIELD_MAP)) {
    const v = views[name];
    if (v && typeof v === "object" && Object.keys(v).length) out[name] = rename(name, prune(v));
  }
  return out;
}

// ------------------------------------------------------------------------------------------------ challenge flow
/**
 * Full LOF Challenge: POST bot/challenge, solve the proof of work in a Worker, POST bot/challenge/solve with the Prism
 * signals, return {token, expires_in?, solve_ms}. `token` is the `lofc_` pass token to send to your own backend, which
 * checks it with bot/verify. Options: sitekey (required), baseUrl, fetch, signals (a Prism object; default is collected),
 * behaviour, signal (AbortSignal).
 */
export async function solveChallenge(opts) {
  if (!opts || !opts.sitekey) throw new Error("sitekey is required");
  const base = (opts.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "") + "/api/v1/lof/bot";
  const f = opts.fetch || G.fetch;
  const post = async (path, body) => {
    const res = await f(base + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), credentials: "omit", signal: opts.signal });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {}
    if (!res.ok) {
      const err = new Error((data.error && data.error.message) || `challenge failed (HTTP ${res.status})`);
      err.status = res.status;
      err.code = data.error && data.error.code;
      throw err;
    }
    return data;
  };
  const ch = await post("/challenge", { sitekey: opts.sitekey });
  if (ch.algorithm !== CHALLENGE_ALGORITHM) throw new Error("unsupported challenge algorithm");
  const solved = await solvePowInWorker(ch.prefix, ch.difficulty, { signal: opts.signal });
  const signals = opts.signals || (await collectPrism({ baseUrl: opts.baseUrl, fetch: opts.fetch, behaviour: opts.behaviour, rtt: opts.rtt }));
  signals.challenge = rename("challenge", { solve_ms: solved.ms, attempts: solved.attempts, difficulty_bits: ch.difficulty, hw_concurrency: safe(() => G.navigator.hardwareConcurrency, undefined) });
  const out = await post("/challenge/solve", { id: ch.id, nonce: solved.nonce, signals });
  const token = out.token || out.pass_token;
  if (typeof token !== "string" || !token.startsWith("lofc_")) throw new Error("no pass token in the response");
  return { token, expires_at: out.expires_at, solve_ms: solved.ms };
}

/**
 * Convenience wrapper: `createLofChallenge({sitekey, baseUrl?}).solve()` resolves to the `lofc_` pass token string.
 * It records behaviour from creation until solve(), so create it when the form is shown. `.stop()` detaches listeners.
 */
export function createLofChallenge(opts) {
  if (!opts || !opts.sitekey) throw new Error("sitekey is required");
  const behaviour = startBehaviour();
  return {
    behaviour,
    async solve(extra = {}) {
      try {
        return (await solveChallenge({ ...opts, ...extra, behaviour })).token;
      } finally {
        behaviour.stop();
      }
    },
    stop: () => behaviour.stop(),
  };
}
