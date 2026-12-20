/**
 * Feature probes for runtime.features, loaded lazily by lof-browser.mjs (dynamic import) so the core stays small.
 * Names are the canonical probe names used by the Prism server (lofbot/prism/profiles.py PROBES). Values are booleans;
 * a probe that throws is reported false. Only presence is tested, nothing is called.
 */
export const PROBE_NAMES = [
  "Object.hasOwn", "Array.prototype.at", "Array.prototype.findLast", "structuredClone", "Array.prototype.toSorted", "Array.fromAsync",
  "Object.groupBy", "Promise.withResolvers", "Set.prototype.union", "Iterator.prototype.map", "Promise.try", "RegExp.escape",
  "Uint8Array.fromBase64", "Error.captureStackTrace", "navigator.userAgentData", "window.chrome", "navigator.deviceMemory",
  "navigator.bluetooth", "window.mozInnerScreenX", "navigator.oscpu", "window.GestureEvent", "navigator.serial", "navigator.hid",
  "window.showOpenFilePicker", "window.EyeDropper", "navigator.contacts", "navigator.getBattery", "window.DeviceOrientationEvent",
];
const TRUTHY = new Set(["navigator.userAgentData", "window.chrome"]);

function has(win, name) {
  if (name.startsWith("navigator.")) {
    const k = name.slice(10);
    return TRUTHY.has(name) ? !!win.navigator[k] : k in win.navigator;
  }
  if (name.startsWith("window.")) {
    const k = name.slice(7);
    return TRUTHY.has(name) ? !!win[k] : k in win;
  }
  let o = win;
  for (const part of name.split(".")) o = o[part];
  return typeof o === "function";
}

/** Evaluate every probe in `win` (default globalThis). Returns {probeName: boolean}. */
export function featureProbes(win = globalThis) {
  const out = {};
  for (const n of PROBE_NAMES) {
    try {
      out[n] = !!has(win, n);
    } catch (_) {
      out[n] = false;
    }
  }
  return out;
}
