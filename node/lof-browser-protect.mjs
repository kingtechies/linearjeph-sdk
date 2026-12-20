/**
 * @linearjeph/sdk/lof/browser/protect: client-side protections that need no LOF account or network call.
 * Clickjacking and hidden-iframe detection, overlay clicks, tab-nabbing, session-replay warning, clipboard hijack hints.
 * Zero dependencies, no side effects on import. Reports contain booleans, lengths and tool names, never page text.
 */
const G = globalThis;
const safe = (fn, fallback) => {
  try {
    return fn();
  } catch (_) {
    return fallback;
  }
};
const NATIVE_RE = /\{\s*\[native code\]\s*\}\s*$/;
const isNative = (fn) => typeof fn === "function" && safe(() => NATIVE_RE.test(Function.prototype.toString.call(fn)), false);

// ------------------------------------------------------------------------------------------------ client protections
/** Detect whether the page is framed and by whom. Cross-origin ancestors are listed by origin only. */
export function detectFraming(win = G) {
  const framed = safe(() => win.self !== win.top, true);
  if (!framed) return { framed: false, cross_origin: false, hidden: false, ancestors: [] };
  let cross = false;
  let hiddenHint = false;
  try {
    void win.top.location.href;
  } catch (_) {
    cross = true;
  }
  const w = safe(() => win.innerWidth, 0), h = safe(() => win.innerHeight, 0);
  if (w <= 2 || h <= 2) hiddenHint = true;
  if (!cross) {
    const fe = safe(() => win.frameElement, null);
    const cs = fe && safe(() => win.top.getComputedStyle(fe), null);
    if (cs && (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) < 0.05)) hiddenHint = true;
  }
  const ancestors = safe(() => Array.from(win.location.ancestorOrigins || []), []);
  return { framed: true, cross_origin: cross, hidden: hiddenHint, ancestors, size: { w, h } };
}
/**
 * Client-side frame buster for pages that cannot send `Content-Security-Policy: frame-ancestors` (send the header where you
 * can; it is the real fix). When framed by another origin it hides the page and calls onFramed. Returns the detection.
 */
export function protectFromFraming(opts = {}) {
  const win = opts.win || G;
  const r = detectFraming(win);
  const allowed = (opts.allowedAncestors || []).map(String);
  const trusted = r.ancestors.length > 0 && r.ancestors.every((o) => allowed.includes(o));
  if (r.framed && r.cross_origin && !trusted) {
    safe(() => (win.document.documentElement.style.display = "none"));
    if (opts.onFramed) safe(() => opts.onFramed(r));
    if (opts.breakOut) safe(() => (win.top.location = win.location.href));
  }
  return r;
}
/** Check whether something sits on top of `el` at its centre and corners (overlay or click-jacking layer). */
export function isObscured(el, win = G) {
  const doc = win.document;
  const r = safe(() => el.getBoundingClientRect(), null);
  if (!r || !doc || !doc.elementFromPoint || r.width === 0 || r.height === 0) return { obscured: false, by: null };
  const pts = [[0.5, 0.5], [0.1, 0.1], [0.9, 0.1], [0.1, 0.9], [0.9, 0.9]];
  for (const [fx, fy] of pts) {
    const top = safe(() => doc.elementFromPoint(r.left + r.width * fx, r.top + r.height * fy), null);
    if (top && top !== el && !(el.contains && el.contains(top))) return { obscured: true, by: String(top.tagName || "").toLowerCase() };
  }
  return { obscured: false, by: null };
}
/**
 * Watch clicks on sensitive controls (selector, default [data-lof-sensitive]). If the element under the pointer is not the
 * control, or the control is covered or has pointer events disabled by a layer, onSuspicious({reason}) fires and the click
 * is cancelled when opts.block is true.
 */
export function watchOverlayClicks(opts = {}) {
  const win = opts.win || G;
  const doc = win.document;
  const sel = opts.selector || "[data-lof-sensitive]";
  const h = (e) => {
    const t = e.target && e.target.closest ? e.target.closest(sel) : null;
    if (!t) {
      const under = safe(() => doc.elementFromPoint(e.clientX, e.clientY), null);
      const hit = under && under.closest ? under.closest(sel) : null;
      if (hit && opts.onSuspicious) {
        opts.onSuspicious({ reason: "overlay_over_sensitive_control" });
        if (opts.block) e.preventDefault(), e.stopPropagation();
      }
      return;
    }
    if (e.isTrusted === false && opts.onSuspicious) opts.onSuspicious({ reason: "synthetic_click" });
  };
  doc.addEventListener("pointerdown", h, true);
  return () => doc.removeEventListener("pointerdown", h, true);
}

/** Merge `noopener noreferrer` into a rel attribute string. */
export function mergeRel(rel) {
  const set = new Set(String(rel || "").split(/\s+/).filter(Boolean));
  set.add("noopener");
  set.add("noreferrer");
  return Array.from(set).join(" ");
}
/**
 * Tab-nabbing protection: give every target=_blank link rel="noopener noreferrer" (also for links added later), and null
 * window.opener when the page itself was opened by another site. Returns {hardened, stop, openerWas}.
 */
export function hardenLinks(root = G.document, opts = {}) {
  const win = opts.win || G;
  let count = 0;
  const fix = (scope) => {
    const links = safe(() => Array.from(scope.querySelectorAll('a[target="_blank"],a[target="_new"],area[target="_blank"]')), []);
    for (const a of links) {
      const next = mergeRel(a.getAttribute("rel"));
      if (a.getAttribute("rel") !== next) {
        a.setAttribute("rel", next);
        count++;
      }
    }
  };
  fix(root);
  const openerWas = safe(() => !!win.opener, false);
  if (openerWas) safe(() => (win.opener = null));
  let mo;
  if (opts.observe !== false && win.MutationObserver && root.documentElement !== undefined) {
    mo = new win.MutationObserver(() => fix(root));
    mo.observe(root.documentElement || root, { childList: true, subtree: true });
  }
  return { hardened: () => count, openerWas, stop: () => mo && mo.disconnect() };
}
/** window.open that never exposes window.opener. */
export function safeOpen(url, win = G) {
  const w = win.open(url, "_blank", "noopener,noreferrer");
  return w;
}

const REPLAY_TOOLS = [
  ["hotjar", /static\.hotjar\.com|script\.hotjar\.com|hotjar\.io/i, ["hj", "_hjSettings"]],
  ["fullstory", /fullstory\.com|edge\.fullstory/i, ["FS", "_fs_namespace"]],
  ["logrocket", /logrocket\.(com|io)|lr-ingest|lrkt-in/i, ["LogRocket", "_lrAsyncScript"]],
  ["smartlook", /smartlook\.(com|cloud)/i, ["smartlook"]],
  ["clarity", /clarity\.ms/i, ["clarity"]],
  ["mouseflow", /mouseflow\.com/i, ["_mfq", "mouseflow"]],
  ["inspectlet", /inspectlet\.com/i, ["__insp", "__inspld"]],
  ["luckyorange", /luckyorange\.(com|net)/i, ["__lo_cs_added", "_loq"]],
  ["posthog_replay", /posthog\.com|i\.posthog|us-assets\.i\.posthog/i, ["posthog"]],
  ["heap", /heap(analytics)?\.(com|io)/i, ["heap"]],
  ["sessioncam", /sessioncam\.com/i, ["sessioncamRecorder"]],
  ["contentsquare", /contentsquare\.net|c\.contentsquare/i, ["_uxa", "CS_CONF"]],
  ["openreplay", /openreplay\.com/i, ["__OPENREPLAY__"]],
];
/**
 * Warn when a session-replay or screen-recording script is present. On a page that shows account numbers, balances or
 * card forms such scripts can capture them; mask those fields or load the script only on pages without them.
 */
export function detectSessionReplay(win = G) {
  const hosts = safe(() => Array.from(win.document.scripts || []).map((s) => s.src || ""), []);
  const found = [];
  for (const [name, re, globals] of REPLAY_TOOLS) {
    const byScript = hosts.some((h) => re.test(h));
    const byGlobal = globals.some((g) => safe(() => g in win && win[g] !== undefined, false));
    if (byScript || (byGlobal && name !== "heap" && name !== "posthog_replay")) found.push({ tool: name, by: byScript ? "script" : "global" });
  }
  return { present: found.length > 0, tools: found };
}

/** True when pasted text is missing from the field value afterwards (something rewrote the paste, as address-swapping malware does). */
export function clipboardMismatch(pasted, value) {
  if (!pasted) return false;
  return !String(value).includes(String(pasted).trim());
}
/**
 * Clipboard-hijack hints. (1) On fields matching `selector` (default [data-lof-field]) it compares what the user pasted
 * with what lands in the field and reports a mismatch (clipper malware and hostile extensions). (2) It reports when a
 * page script cancels a copy and replaces the clipboard (`copy` default prevented while text is selected). (3) It lists
 * clipboard APIs whose functions are no longer native. Only booleans and lengths are reported, never the text.
 */
export function watchClipboard(opts = {}) {
  const win = opts.win || G;
  const doc = win.document;
  const sel = opts.selector || "[data-lof-field]";
  const report = (reason, extra) => opts.onSuspicious && opts.onSuspicious({ reason, ...extra });
  const onPaste = (e) => {
    const el = e.target;
    if (!el || !el.closest || !el.closest(sel)) return;
    const text = safe(() => e.clipboardData.getData("text"), "");
    setTimeout(() => {
      if (clipboardMismatch(text, el.value)) report("paste_rewritten", { pasted_len: text.length, value_len: String(el.value).length });
    }, 0);
  };
  const onCopy = (e) => {
    const selected = safe(() => String(win.getSelection()), "");
    if (!selected) return;
    setTimeout(() => {
      if (e.defaultPrevented) report("copy_replaced", { selected_len: selected.length });
    }, 0);
  };
  doc.addEventListener("paste", onPaste, true);
  doc.addEventListener("copy", onCopy, false);
  const patched = [];
  const cb = safe(() => win.navigator.clipboard, null);
  if (cb) {
    for (const k of ["writeText", "write", "readText"]) if (typeof cb[k] === "function" && !isNative(cb[k])) patched.push(k);
    if (patched.length) report("clipboard_api_patched", { apis: patched });
  }
  return { patched, stop: () => (doc.removeEventListener("paste", onPaste, true), doc.removeEventListener("copy", onCopy, false)) };
}

/** One call that reports page-level exposure: framing, session replay, opener, and non-native clipboard APIs. */
export function auditPage(win = G) {
  return {
    framing: detectFraming(win),
    session_replay: detectSessionReplay(win),
    opener: safe(() => !!win.opener, false),
    clipboard_patched: safe(() => ["writeText", "write", "readText"].filter((k) => win.navigator.clipboard && typeof win.navigator.clipboard[k] === "function" && !isNative(win.navigator.clipboard[k])), []),
  };
}

/**
 * Opt-in: local and public candidate addresses from WebRTC, to compare with the request IP (a VPN or proxy leak shows two
 * different public addresses). Use as `collectPrism({network: async (win) => ({webrtc_ips: await webrtcCandidates(win)})})`.
 */
export async function webrtcCandidates(win, stun) {
  const PC = win.RTCPeerConnection;
  if (!PC) return undefined;
  const ips = new Set();
  const pc = new PC({ iceServers: stun ? [{ urls: stun }] : [] });
  pc.createDataChannel("lof");
  pc.onicecandidate = (e) => {
    const m = e.candidate && /(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,})\s+\d+\s+typ\s+(\w+)/i.exec(e.candidate.candidate);
    if (m && !m[1].endsWith(".local")) ips.add(m[1]);
  };
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((r) => setTimeout(r, 800));
  pc.close();
  return Array.from(ips).slice(0, 6);
}

// ------------------------------------------------------------------------------------------------ honeypots
const HP_STYLE = "position:absolute!important;left:-10000px!important;top:auto!important;width:1px!important;height:1px!important;overflow:hidden!important;opacity:0!important";
/**
 * Add a honeypot text input to a form. People never see or reach it (off-screen, aria-hidden, tabindex -1, autocomplete
 * off); form fillers and LLM agents tend to fill it. Returns a handle; `tripped()` is true if it holds any value.
 */
export function addHoneypot(form, opts = {}) {
  const doc = opts.doc || form.ownerDocument || G.document;
  const name = opts.name || "website_url";
  const wrap = doc.createElement("div");
  wrap.setAttribute("aria-hidden", "true");
  wrap.setAttribute("style", HP_STYLE);
  const input = doc.createElement("input");
  input.setAttribute("type", "text");
  input.setAttribute("name", name);
  input.setAttribute("tabindex", "-1");
  input.setAttribute("autocomplete", "off");
  input.setAttribute("data-lof-hp", "1");
  input.value = "";
  wrap.appendChild(input);
  form.appendChild(wrap);
  const added = performance.now();
  return {
    input,
    name,
    tripped: () => honeypotTripped(form, name),
    elapsed_ms: () => Math.round(performance.now() - added),
    remove: () => safe(() => form.removeChild(wrap)),
  };
}
/** True if the honeypot input named `name` inside `form` has a value. */
export function honeypotTripped(form, name = "website_url") {
  const el = safe(() => form.querySelector(`input[name="${name}"][data-lof-hp]`), null);
  return !!(el && el.value !== undefined && String(el.value).length > 0);
}
/**
 * Add an invisible link a person cannot see, focus or click but a crawler or agent that follows every anchor will. Point
 * `href` at a path your server logs and bans (for example /__lof/trap). Returns a handle with `hit()`.
 */
export function addInvisibleLink(container, opts = {}) {
  const doc = opts.doc || container.ownerDocument || G.document;
  const a = doc.createElement("a");
  a.setAttribute("href", opts.href || "/__lof/trap");
  a.setAttribute("rel", "nofollow noopener noreferrer");
  a.setAttribute("tabindex", "-1");
  a.setAttribute("aria-hidden", "true");
  a.setAttribute("data-lof-trap", "1");
  a.setAttribute("style", HP_STYLE);
  a.textContent = opts.text || "more";
  let hit = false;
  const mark = (e) => {
    hit = true;
    if (opts.onHit) opts.onHit(e);
  };
  a.addEventListener("click", mark);
  a.addEventListener("focus", mark);
  container.appendChild(a);
  return { link: a, hit: () => hit };
}

