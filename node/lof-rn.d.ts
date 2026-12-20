import type { Prism, PrismView } from "./lof-browser";
import type { IntentSession } from "./lof-browser-intent";

export const PRISM_SCHEMA_VERSION: "prism/1";
export function tokenizeDevice(id: string): string;
export interface InstallStorage {
  getItem(key: string): string | null | undefined | Promise<string | null | undefined>;
  setItem(key: string, value: string): unknown;
}
export function getOrCreateInstallId(storage: InstallStorage, opts?: { random?: (n: number) => Uint8Array }): Promise<string>;
export function getDeviceToken(storage: InstallStorage, opts?: { random?: (n: number) => Uint8Array }): Promise<{ id: string; token: string }>;

export interface MobilePrismInput {
  declared?: { os?: "ios" | "android"; os_version?: string; brand?: string; model?: string; manufacturer?: string; app_version?: string; locale?: string; languages?: string[] };
  runtime?: { emulator?: boolean; rooted?: boolean; jailbroken?: boolean; debugger?: boolean; hook_detected?: boolean; mock_location?: boolean; build_fingerprint?: string; build_tags?: string; abis?: string[]; hardware?: string; app_attested?: boolean; installer?: string; hardware_concurrency?: number };
  environment?: { tz?: string; tz_offset?: number; locale?: string; screen?: { w?: number; h?: number; dpr?: number }; touch?: number; battery_api?: boolean; sensors?: { accelerometer?: boolean; gyroscope?: boolean } };
  network?: { connection?: string; rtt_ms?: number };
  behaviour?: PrismView;
  challenge?: PrismView;
}
export function buildMobilePrism(v?: MobilePrismInput): Prism;
export function createMobileBehaviour(opts?: { now?: () => number }): { touch(x: number, y: number): void; key(): void; snapshot(): PrismView };
export function createMobileIntent(opts?: { behaviour?: { snapshot(): Record<string, any> }; max?: number; now?: () => number }): IntentSession;
