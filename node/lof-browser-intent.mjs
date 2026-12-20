/**
 * @linearjeph/sdk/lof/browser/intent: session event capture in the `intent/1` schema, for the LOF intent model.
 *
 * `lof.track("transfer", {route: "/send"})` records an action; route changes add a `view` automatically. `lof.session.flush()`
 * returns the batch for your backend to attach to its assess or classify call. No content is ever captured: events hold a
 * route id (path only, query and hash dropped), an action name from a fixed list, and numbers. Buffer cap: 200 events.
 * Zero dependencies; nothing runs on import (the default session starts on the first `lof.track` call).
 */
export const INTENT_SCHEMA_VERSION = "intent/1";
export const INTENT_ACTIONS = ["view", "click", "submit", "login", "pin_fail", "change_phone", "change_email", "add_beneficiary", "reset_password", "transfer", "view_balance", "export_statement"];
export const INTENT_MAX_EVENTS = 200;

/** Internal event field to wire name. The only place the wire names live; edit here to follow the server schema. */
export const INTENT_FIELD_MAP = {
  route: "route",
  action: "action",
  t_ms: "t_ms",
  dwell_ms: "dwell_ms",
  paste: "paste",
  visibility_changes: "visibility_changes",
  pointer_entropy: "pointer_entropy",
  keystroke_cv: "keystroke_cv",
  amount_ratio: "amount_ratio",
};

const safe = (fn, fb) => {
  try {
    return fn();
  } catch (_) {
    return fb;
  }
};
const clock = () => (globalThis.performance && globalThis.performance.now ? globalThis.performance.now() : Date.now());

/** Route id: the path only (no query, no hash, which can hold tokens or personal data), capped at 120 characters. */
export function routeId(value) {
  let s = String(value == null ? "" : value);
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "").split(/[?#]/)[0] || "/";
  return s.slice(0, 120);
}

/**
 * Create an intent session. Options: win (window-like; null for React Native), autoViews (default true when a window
 * exists), behaviour (a recorder from startBehaviour, for pointer_entropy and keystroke_cv), max (<= 200), now (clock).
 */
export function createIntentSession(opts = {}) {
  const win = opts.win === undefined ? globalThis : opts.win;
  const now = opts.now || clock;
  const max = Math.min(opts.max || INTENT_MAX_EVENTS, INTENT_MAX_EVENTS);
  const t0 = now();
  const buf = [];
  let dropped = 0;
  let lastAt = t0;
  let pageSince = t0;
  let curRoute = win ? safe(() => routeId(win.location.pathname), "/") : "/";
  let visChanges = 0;
  let pasted = false;
  const cleanups = [];

  const emit = (action, route, extra) => {
    const t = now();
    const raw = {
      route,
      action,
      t_ms: Math.round(t - t0),
      dwell_ms: Math.round(t - (action === "view" ? pageSince : lastAt)),
      paste: pasted ? true : undefined,
      visibility_changes: visChanges || undefined,
      ...extra,
    };
    if (opts.behaviour) {
      const b = safe(() => opts.behaviour.snapshot(), {});
      if (b.pointer && b.pointer.n >= 3) raw.pointer_entropy = raw.pointer_entropy ?? b.pointer.entropy;
      if (b.keys && b.keys.n >= 2) raw.keystroke_cv = raw.keystroke_cv ?? b.keys.cv;
    }
    const ev = {};
    for (const k of Object.keys(raw)) if (raw[k] !== undefined && raw[k] !== null && INTENT_FIELD_MAP[k]) ev[INTENT_FIELD_MAP[k]] = raw[k];
    if (buf.length >= max) {
      buf.shift();
      dropped++;
    }
    buf.push(ev);
    lastAt = t;
    visChanges = 0;
    pasted = false;
    return ev;
  };

  /** Record an action. Returns false (and records nothing) for an action outside INTENT_ACTIONS. */
  const track = (action, o = {}) => {
    if (!INTENT_ACTIONS.includes(action)) return false;
    const route = routeId(o.route !== undefined ? o.route : curRoute);
    const extra = {};
    for (const k of ["dwell_ms", "paste", "pointer_entropy", "keystroke_cv", "visibility_changes", "amount_ratio"]) {
      const v = o[k];
      if (k === "paste" ? typeof v === "boolean" : typeof v === "number" && Number.isFinite(v)) extra[k] = k === "amount_ratio" ? Math.min(1, Math.max(0, v)) : v;
    }
    emit(action, route, extra);
    return true;
  };

  /** Tell the session the route changed (use this from React Native or any router without history events). */
  const setRoute = (value) => {
    const next = routeId(value);
    if (next === curRoute && buf.length) return;
    curRoute = next;
    emit("view", next, {});
    pageSince = now();
  };

  if (win && opts.autoViews !== false) {
    const onNav = () => setRoute(safe(() => win.location.pathname, curRoute));
    const hist = win.history;
    if (hist) {
      for (const m of ["pushState", "replaceState"]) {
        const orig = hist[m];
        if (typeof orig !== "function") continue;
        hist[m] = function (...a) {
          const r = orig.apply(this, a);
          onNav();
          return r;
        };
        cleanups.push(() => (hist[m] = orig));
      }
    }
    const on = (target, type, fn, capture) => {
      if (!target || !target.addEventListener) return;
      target.addEventListener(type, fn, capture);
      cleanups.push(() => safe(() => target.removeEventListener(type, fn, capture)));
    };
    on(win, "popstate", onNav);
    on(win, "hashchange", onNav);
    on(win.document, "visibilitychange", () => visChanges++);
    on(win.document, "paste", (e) => {
      if (safe(() => e.target.closest("[data-lof-field]"), null)) pasted = true;
    }, true);
    emit("view", curRoute, {});
    pageSince = now();
  }

  return {
    track,
    setRoute,
    /** Return the batch `{schema, events, dropped}` and empty the buffer. */
    flush() {
      const out = { schema: INTENT_SCHEMA_VERSION, events: buf.splice(0, buf.length), dropped };
      dropped = 0;
      return out;
    },
    /** Same as flush() without emptying the buffer. */
    peek: () => ({ schema: INTENT_SCHEMA_VERSION, events: buf.slice(), dropped }),
    size: () => buf.length,
    stop() {
      while (cleanups.length) cleanups.pop()();
    },
  };
}

let DEFAULT;
const def = () => DEFAULT || (DEFAULT = createIntentSession());
/**
 * Default session facade: `lof.track(action, {route})`, `lof.session.flush()`. The session starts on first use. Call
 * `lof.session.stop()` to detach and reset.
 */
export const lof = {
  track: (action, o) => def().track(action, o),
  session: {
    flush: () => def().flush(),
    peek: () => def().peek(),
    stop: () => {
      if (DEFAULT) DEFAULT.stop();
      DEFAULT = undefined;
    },
  },
};
