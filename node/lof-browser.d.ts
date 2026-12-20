/** @linearjeph/sdk/lof/browser: LOF browser module (no API key). See lof-browser.mjs for the privacy notes. */
export const PRISM_SCHEMA_VERSION: "prism/1";
export const CHALLENGE_ALGORITHM: "sha256-pow/1";
export const DEFAULT_BASE_URL: string;

export type PrismViewName = "declared" | "runtime" | "rendering" | "environment" | "network" | "behaviour" | "challenge";
/** Internal field name to wire name, per view. Edit here to follow the server schema. */
export const PRISM_FIELD_MAP: Record<PrismViewName, Record<string, string>>;

export type PrismView = Record<string, unknown>;
export interface Prism {
  schema: "prism/1";
  ts: number;
  partial?: boolean;
  declared?: PrismView;
  runtime?: PrismView;
  rendering?: PrismView;
  environment?: PrismView;
  network?: PrismView;
  behaviour?: PrismView;
  challenge?: PrismView;
}

export function sha256Bytes(input: string | Uint8Array): Uint8Array;
export function sha256Hex(input: string | Uint8Array): Promise<string>;
export function leadingZeroBits(digest: Uint8Array): number;
export function verifyPow(prefix: string, nonce: string | number, difficulty: number): boolean;
export interface PowResult { nonce: string; attempts: number; ms: number }
export interface PowOptions { chunk?: number; signal?: AbortSignal; Worker?: unknown; Blob?: unknown; URL?: unknown }
export function solvePowInline(prefix: string, difficulty: number, opts?: PowOptions): Promise<PowResult>;
export function solvePowInWorker(prefix: string, difficulty: number, opts?: PowOptions): Promise<PowResult>;

export function randomId(win?: unknown): string;
export function getDeviceId(opts?: { persist?: boolean; win?: unknown }): Promise<string>;
export function tokenizeDevice(id: string): string;
export function getDeviceToken(opts?: { persist?: boolean; win?: unknown }): Promise<{ id: string; token: string }>;

export function intervalStats(times: number[]): { n: number; mean_ms: number; cv: number };
export function shannonEntropy(counts: number[]): number;
export function pathMetrics(points: { x: number; y: number; t: number }[]): { n: number; entropy: number; turn: number; straightness: number; speed_cv: number; length: number };
export interface BehaviourRecorder { snapshot(): PrismView; stop(): void }
export function startBehaviour(opts?: { win?: unknown; target?: unknown }): BehaviourRecorder;

export function measureRtt(url: string, opts?: { fetch?: typeof fetch; samples?: number; timeoutMs?: number; mode?: RequestMode }): Promise<{ samples: number[]; min: number; median: number } | undefined>;
export interface CollectOptions {
  baseUrl?: string;
  pingUrl?: string;
  fetch?: typeof fetch;
  rtt?: boolean;
  rttSamples?: number;
  network?: (win: unknown) => Promise<Record<string, unknown>>;
  behaviour?: BehaviourRecorder;
  win?: unknown;
  timeoutMs?: number;
}
export function collectPrism(opts?: CollectOptions): Promise<Prism>;
export function buildPrism(views?: Partial<Record<PrismViewName, PrismView>>): Prism;

export interface SolveOptions {
  sitekey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
  signals?: Prism;
  behaviour?: BehaviourRecorder;
  rtt?: boolean;
  signal?: AbortSignal;
}
export function solveChallenge(opts: SolveOptions): Promise<{ token: string; expires_at?: string; solve_ms: number }>;
export function createLofChallenge(opts: Omit<SolveOptions, "behaviour">): {
  behaviour: BehaviourRecorder;
  solve(extra?: Partial<SolveOptions>): Promise<string>;
  stop(): void;
};
