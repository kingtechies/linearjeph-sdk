/**
 * @linearjeph/sdk/lof/react-native: mobile Prism view and device token for React Native. No native dependencies and no
 * imports of device libraries: your app reads the values with its own libraries and passes them in. Nothing is read from
 * the device by this file.
 *
 * Which library can supply what (all optional; a missing value just lowers confidence, it never raises risk):
 *   react-native-device-info   brand, model, manufacturer, systemName, systemVersion, buildNumber/version, isEmulator(),
 *                              isTablet(), getFingerprint() (Android build fingerprint), getHardware(), getTotalMemory(),
 *                              supported ABIs, isPinOrFingerprintSet(), hasGms()
 *   expo-device                brand, modelName, osName, osVersion, isDevice (false on an emulator), totalMemory
 *   expo-application / react-native-device-info   install-scoped id (use getOrCreateInstallId below instead of ANDROID_ID)
 *   react-native-jail-monkey   isJailBroken(), canMockLocation(), hookDetected(), isDebuggedMode(), isOnExternalStorage()
 *   expo-localization / react-native-localize   locale, timezone, calendar
 *   react-native (core)        Dimensions (width, height, scale), PixelRatio, Platform.OS and Platform.Version
 *   react-native-sensors / expo-sensors        pass hasAccelerometer / hasGyroscope booleans (sensor absence suggests an emulator)
 *   @react-native-community/netinfo            connection type
 *   react-native-get-random-values             install once so crypto.getRandomValues exists for getOrCreateInstallId
 *   @react-native-async-storage/async-storage, react-native-mmkv, expo-secure-store   storage adapters for the install id
 */
import { PRISM_SCHEMA_VERSION, buildPrism, intervalStats, pathMetrics, tokenizeDevice } from "./lof-browser.mjs";
import { createIntentSession } from "./lof-browser-intent.mjs";

export { PRISM_SCHEMA_VERSION, tokenizeDevice };

const KEY = "lof_install_id";
const ID_RE = /^[0-9a-f]{32}$/;
const hex = (bytes) => Array.from(bytes, (b) => (b < 16 ? "0" : "") + b.toString(16)).join("");

/**
 * Stable random install id. `storage` is any {getItem(key), setItem(key, value)} (sync or async: AsyncStorage, MMKV adapter,
 * SecureStore wrapper). The id is random, never derived from hardware, and resets when the app data is cleared.
 * `random` may supply a (n) => Uint8Array source; otherwise crypto.getRandomValues is used, and Math.random only as a last
 * resort (then `weak` is true on the result of getInstallIdInfo).
 */
export async function getOrCreateInstallId(storage, opts = {}) {
  let id = null;
  try {
    id = await storage.getItem(KEY);
  } catch (_) {}
  if (typeof id === "string" && ID_RE.test(id)) return id;
  const n = 16;
  let bytes;
  if (opts.random) bytes = opts.random(n);
  else if (globalThis.crypto && globalThis.crypto.getRandomValues) bytes = globalThis.crypto.getRandomValues(new Uint8Array(n));
  else bytes = Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256));
  id = hex(bytes);
  try {
    await storage.setItem(KEY, id);
  } catch (_) {}
  return id;
}

/** `{id, token}` where token is the `lofh1_` device token for the install id. */
export async function getDeviceToken(storage, opts = {}) {
  const id = await getOrCreateInstallId(storage, opts);
  return { id, token: tokenizeDevice(id) };
}

/**
 * Build the mobile Prism object from values your app passes in. Every property is optional.
 *  declared:    {os ("ios"|"android"), os_version, brand, model, manufacturer, app_version, locale, languages[]}
 *  runtime:     {emulator, rooted, jailbroken, debugger, hook_detected, mock_location, build_fingerprint, build_tags,
 *                abis[], hardware, app_attested, installer, hardware_concurrency}
 *  environment: {tz, tz_offset, locale, screen:{w,h,dpr}, touch, battery_api, sensors:{accelerometer, gyroscope}}
 *  network:     {connection, rtt_ms}
 *  behaviour:   a snapshot from createMobileBehaviour().snapshot()
 * No identifiers, phone numbers, advertising ids, or contacts belong here.
 */
export function buildMobilePrism(v = {}) {
  const d = v.declared || {};
  const declared = { platform: d.os, os_version: d.os_version, brand: d.brand, model: d.model, manufacturer: d.manufacturer, app_version: d.app_version, locale: d.locale, languages: d.languages, mobile: true };
  return buildPrism({ declared, runtime: v.runtime, environment: v.environment, network: v.network, behaviour: v.behaviour, challenge: v.challenge });
}

/** Feed touch and key timing from your own gesture handlers. Stores numbers only, never characters or coordinates. */
export function createMobileBehaviour(opts = {}) {
  const now = opts.now || (() => Date.now());
  const t0 = now();
  const pts = [], keys = [];
  let first = -1;
  const mark = () => {
    if (first < 0) first = now() - t0;
  };
  return {
    touch(x, y) {
      mark();
      if (pts.length < 300) pts.push({ x, y, t: now() });
    },
    key() {
      mark();
      if (keys.length < 300) keys.push(now());
    },
    snapshot() {
      return { pointer: pathMetrics(pts), keys: intervalStats(keys), tti_ms: first >= 0 ? Math.round(first) : undefined };
    },
  };
}

/**
 * Intent session for apps without a browser history (intent/1). Call `track(action, {route})`; call `setRoute(name)` from your
 * navigation state listener to add the automatic `view`; `flush()` returns the batch for your backend.
 */
export function createMobileIntent(opts = {}) {
  return createIntentSession({ ...opts, win: null, autoViews: false });
}
