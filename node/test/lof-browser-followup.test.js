const test = require("node:test");
const assert = require("node:assert");
const path = require("node:path");

const imp = (f) => import(path.join(__dirname, "..", f));

// Probe names from the Prism server (apps/api-core/lofbot/prism/profiles.py PROBES).
const PRISM_PROBES = [
  "Object.hasOwn", "Array.prototype.at", "Array.prototype.findLast", "structuredClone", "Array.prototype.toSorted", "Array.fromAsync",
  "Object.groupBy", "Promise.withResolvers", "Set.prototype.union", "Iterator.prototype.map", "Promise.try", "RegExp.escape",
  "Uint8Array.fromBase64", "Error.captureStackTrace", "navigator.userAgentData", "window.chrome", "navigator.deviceMemory",
  "navigator.bluetooth", "window.mozInnerScreenX", "navigator.oscpu", "window.GestureEvent", "navigator.serial", "navigator.hid",
  "window.showOpenFilePicker", "window.EyeDropper", "navigator.contacts", "navigator.getBattery", "window.DeviceOrientationEvent",
];

function mockFetch(handlers) {
  const calls = [];
  const fn = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    const r = handlers(url, body);
    return { ok: true, status: 200, text: async () => JSON.stringify(r.body) };
  };
  return { fn, calls };
}

test("probes: cover every server probe name as booleans", async () => {
  const p = await imp("lof-browser-probes.mjs");
  assert.deepEqual([...p.PROBE_NAMES].sort(), [...PRISM_PROBES].sort());
  const f = p.featureProbes(globalThis);
  for (const n of PRISM_PROBES) assert.equal(typeof f[n], "boolean", n);
  assert.equal(f["Object.hasOwn"], true);
  assert.equal(f["Error.captureStackTrace"], true); // node is V8
  assert.equal(f["navigator.serial"], false);
});

test("probes: desktop-only and engine markers follow the window shape; presence is tested without invoking getters", async () => {
  const p = await imp("lof-browser-probes.mjs");
  const win = {
    Object: {}, Array: {}, Promise: {}, RegExp: {}, Uint8Array: {}, Error: {}, Set: { prototype: {} },
    chrome: { runtime: {} }, showOpenFilePicker() {}, EyeDropper() {},
    navigator: { serial: {}, hid: {}, userAgentData: undefined, get bluetooth() { throw new Error("blocked"); } },
  };
  const f = p.featureProbes(win);
  assert.deepEqual([f["window.chrome"], f["window.showOpenFilePicker"], f["window.EyeDropper"], f["navigator.serial"], f["navigator.hid"]], [true, true, true, true, true]);
  assert.equal(f["navigator.userAgentData"], false);
  assert.equal(f["navigator.contacts"], false);
  assert.equal(f["Object.groupBy"], false);
  assert.equal(f["navigator.bluetooth"], true); // presence only: the getter is never invoked
  assert.equal(f["Array.prototype.at"], false);
});

test("collectPrism sends every probe in runtime.features through the lazy chunk", async () => {
  const m = await imp("lof-browser.mjs");
  const win = { navigator: { userAgent: "Mozilla/5.0 Chrome/140", contacts: {} }, Intl, Object, Array, Promise, RegExp, Uint8Array, Error, Set };
  const p = await m.collectPrism({ win, rtt: false });
  for (const n of PRISM_PROBES) assert.equal(typeof p.runtime.features[n], "boolean", n);
  assert.equal(p.runtime.features["navigator.contacts"], true);
});

test("solveChallenge reports challenge.attempts and difficulty_bits", async () => {
  const m = await imp("lof-browser.mjs");
  const mf = mockFetch((url) => (url.endsWith("/bot/challenge") ? { body: { id: "c", algorithm: "sha256-pow/1", prefix: "at-", difficulty: 9 } } : { body: { token: "lofc_a.b" } }));
  await m.solveChallenge({ sitekey: "k", fetch: mf.fn, signals: m.buildPrism({ declared: { ua: "U" } }), rtt: false });
  const ch = mf.calls[1].body.signals.challenge;
  assert.equal(ch.difficulty_bits, 9);
  assert.ok(Number.isInteger(ch.attempts) && ch.attempts === Number(mf.calls[1].body.nonce) + 1);
  assert.equal(typeof ch.solve_ms, "number");
});

test("intent: login and pin_fail actions and amount_ratio (clamped, ratio only)", async () => {
  const i = await imp("lof-browser-intent.mjs");
  assert.ok(i.INTENT_ACTIONS.includes("login") && i.INTENT_ACTIONS.includes("pin_fail"));
  assert.equal(i.INTENT_FIELD_MAP.amount_ratio, "amount_ratio");
  const s = i.createIntentSession({ win: null });
  assert.equal(s.track("pin_fail", { route: "/login" }), true);
  assert.equal(s.track("login", { route: "/login" }), true);
  s.track("transfer", { route: "/send", amount_ratio: 0.8 });
  s.track("transfer", { route: "/send", amount_ratio: 7 });
  s.track("transfer", { route: "/send", amount_ratio: "250000" });
  const ev = s.flush().events;
  assert.deepEqual(ev.map((e) => e.action), ["pin_fail", "login", "transfer", "transfer", "transfer"]);
  assert.deepEqual(ev.slice(2).map((e) => e.amount_ratio), [0.8, 1, undefined]);
  assert.ok(!JSON.stringify(ev).includes("250000"));
});

test("react-native: mobile intent accepts login, pin_fail and amount_ratio", async () => {
  const rn = await imp("lof-rn.mjs");
  const s = rn.createMobileIntent();
  s.track("pin_fail", { route: "Login" });
  s.track("login", { route: "Login" });
  s.track("transfer", { route: "Send", amount_ratio: 0.95 });
  const ev = s.flush().events;
  assert.deepEqual(ev.map((e) => e.action), ["pin_fail", "login", "transfer"]);
  assert.equal(ev[2].amount_ratio, 0.95);
});
