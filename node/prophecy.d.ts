/** LINEARJEPH Prophecy: growth-intelligence tracking, codebase scan, history import, report access and Oracle tools. */
export const SDK_VERSION: string;

export type ProphecyKind = "signup" | "login" | "active" | "feature" | "payment" | "refund" | "subscription" | "churn" | "pageview" | "request" | "error" | "custom";

export interface ProphecyInitOptions {
  /** Application ingest key (write-only). Falls back to env LINEARJEPH_INGEST_KEY. Keys starting with ljp_sk_ are refused. */
  ingestKey?: string;
  /** Project secret key (ljp_sk_...), server side only. Falls back to env LINEARJEPH_SECRET_KEY. Ignored in a browser. */
  secretKey?: string;
  /** Default "https://linearjeph.cc" (or env LINEARJEPH_ENDPOINT). */
  endpoint?: string;
  /** Replace user ids with their SHA-256 hex before sending. Default true. */
  hashUserIds?: boolean;
  /** Events per request (1..500). Default 100. */
  batchSize?: number;
  /** Flush interval in ms. Default 2000. */
  flushIntervalMs?: number;
  /** Retries after the first attempt for 429/5xx/network errors. Default 4. */
  retries?: number;
  /** Base backoff in ms. Default 500. */
  backoffMs?: number;
  /** Per-request timeout in ms. Default 10000. */
  timeoutMs?: number;
  /** Flush on beforeExit. Default true. */
  handlers?: boolean;
  debug?: boolean;
}

export interface TrackOptions {
  uid?: string | number;
  kind?: ProphecyKind;
  feature?: string;
  amount?: number;
  currency?: string;
  /** Max 2 KB serialised; larger props are dropped. */
  props?: Record<string, unknown>;
  /** Date, ISO string or epoch ms. Default now. */
  ts?: Date | string | number;
}

export interface SignupOptions { plan?: string; channel?: string; country?: string; ts?: Date | string | number }
export interface PaymentOptions { plan?: string; currency?: string; ts?: Date | string | number }
export interface SubscriptionOptions { plan: string; mrr: number; status?: "active" | "cancelled" | "paused" }
export interface Traits { signup_at?: string; plan?: string; mrr?: number; country?: string; channel?: string; [trait: string]: unknown }

export interface MiddlewareOptions {
  /** Path prefixes not tracked, e.g. ["/health"]. */
  ignorePaths?: string[];
  /** Resolve the signed-in user id (hashed like every uid). */
  uid?: (req: any) => string | number | undefined;
}
export type Next = (err?: unknown) => void;

export interface Manifest {
  schema: 1;
  scanned_at: string;
  root_name: string;
  languages: Record<string, number>;
  loc: number;
  frameworks: string[];
  dependencies: { ecosystem: "npm" | "pypi" | "go" | "composer" | "gem" | "maven"; name: string; version: string }[];
  routes: { method: string; path: string; file: string }[];
  features: { name: string; source: "route" | "flag" | "dir" | "config"; paths: string[] }[];
  integrations: string[];
  infra: { docker: boolean; compose: boolean; kubernetes: boolean; terraform: boolean; serverless: boolean; ci: string[]; hosting_hints: string[] };
  env_names: string[];
  pricing_hints: { plan: string; amount: number; currency: string }[];
  description: string;
  tests: { files: number; frameworks: string[] };
  security: { lockfile: boolean; env_committed: boolean; secrets_suspected: number };
}

export interface EventRow { ts: string | number; uid?: string; name: string; kind?: ProphecyKind; feature?: string; amount?: number | string; currency?: string; props?: Record<string, unknown> | string; id?: string }
export interface CustomerRow { uid: string; signup_at?: string; plan?: string; mrr?: number | string; country?: string; channel?: string; traits?: Record<string, unknown>; id?: string }
export interface ImportProgress { done: number; total: number; accepted: number; rejected: number }
export interface ImportResult { accepted: number; rejected: number; errors: unknown[]; jobs: unknown[] }

export function init(options: ProphecyInitOptions): boolean;
export function track(name: string, options?: TrackOptions): void;
export function feature(featureName: string, uid?: string | number): void;
export function signup(uid: string | number, options?: SignupOptions): void;
export function payment(uid: string | number, amount: number, currency?: string, options?: PaymentOptions): void;
export function payment(uid: string | number, amount: number, options?: PaymentOptions): void;
export function subscription(uid: string | number, options: SubscriptionOptions): void;
export function churn(uid: string | number, reason?: string): void;
export function identify(uid: string | number, traits?: Traits): void;
/** Express/Connect middleware: records route template, method, status and duration. Never bodies, headers or query strings. */
export function middleware(options?: MiddlewareOptions): (req: any, res: any, next: Next) => void;
/** Wrap a Next.js route handler (app router). Pass `route` for an exact template. */
export function nextMiddleware<F extends (req: any, ctx?: any) => any>(handler: F, options?: { route?: string }): F;
export function scan(rootDir?: string, options?: { maxFiles?: number }): Manifest;
export function sendManifest(manifest: Manifest): Promise<boolean>;
export function importHistory(kind: "events", rows: EventRow[], options?: { onProgress?: (p: ImportProgress) => void }): Promise<ImportResult>;
export function importHistory(kind: "customers", rows: CustomerRow[], options?: { onProgress?: (p: ImportProgress) => void }): Promise<ImportResult>;
export function report(section?: string): Promise<{ report: any; created_at: string; stale: boolean }>;
export function refresh(): Promise<{ queued: boolean }>;
export function live(): Promise<any>;
/** Signed URL for an iframe in your own admin panel (ttl seconds, 60..86400, default 3600). */
export function embedUrl(ttlSeconds?: number): Promise<string>;
// ------------------------------------------------------------------ Oracle
/** "evidence": your data or cited research. "framework": an established method applied to what you entered.
 *  "tradition": symbolic, for reflection; it is not evidence and never changes the forecast. */
export type OracleBasis = "evidence" | "framework" | "tradition";
/** Field names are the server's (see oracleTools()). Date objects are converted to the format each field takes. */
export type OracleInput = Record<string, unknown>;
export interface OracleOptions {
  /** Keep the result in the project history. Default false. */
  save?: boolean;
  /** With save: sent as Idempotency-Key. A random one is made per call and reused by its retries. */
  idempotencyKey?: string;
}
export interface OracleSection {
  title: string;
  kind: "text" | "list" | "table" | "scores" | "timeline" | "cards" | "wheel" | "checklist" | "stats";
  /** Shape depends on kind. */
  data: any;
  note?: string;
}
/** The result in everyday words, for someone with no business or technical training. */
export interface OraclePlain {
  what: string;
  means: string;
  next: string;
  /** How far to rely on the result. */
  trust: string;
  words: { term: string; meaning: string }[];
}
/** Within version 1.x fields and tools are only added, never renamed or removed. Ignore fields you do not know. */
export interface OracleResult {
  tool: string;
  title: string;
  basis: OracleBasis;
  /** One sentence on how much weight to put on this result. Show it with the result. */
  note: string;
  version: string;
  summary: string;
  sections: OracleSection[];
  actions: { do: string; why: string; when?: string }[];
  sources: { title: string; url: string }[];
  confidence: "" | "low" | "medium" | "high";
  /** What the tool could not know. */
  limits: string[];
  /** Compact machine-readable values. */
  data: Record<string, any>;
  plain?: OraclePlain;
  /** Set when save was asked for and the result was stored. */
  saved?: { id: string; created_at: string } | null;
  /** Why a requested save was refused (for example birth details). */
  save_note?: string;
}
export interface OracleParam {
  name: string; kind: string; label: string; required: boolean;
  default?: unknown; choices?: { value: any; label: string }[]; max?: number; min?: number; help?: string; fields?: OracleParam[];
}
export interface OracleToolInfo { key: string; title: string; blurb: string; group: string; basis: OracleBasis; tradition?: string; params: OracleParam[]; example: OracleInput }
export interface OracleCatalogue { version: string; groups: { key: string; label: string }[]; tools: OracleToolInfo[] }
export type OracleHelper = (input?: OracleInput, options?: OracleOptions) => Promise<OracleResult>;

/** Run any Oracle tool by key, including tools added after this SDK was released. Secret key, server side only. */
export function oracle(tool: string, input?: OracleInput, options?: OracleOptions): Promise<OracleResult>;
/** The tool catalogue. No key needed. */
export function oracleTools(): Promise<OracleCatalogue>;
/** Ask in everyday words, or pick a topic (a key from start.topics). One of question or topic is needed. Shortcut for oracle("start.ask"). */
export function ask(question?: string, traditions?: string[], topic?: string): Promise<OracleResult>;
export const start: { ask: OracleHelper; topics: OracleHelper; explainReport: OracleHelper; glossary: OracleHelper; vision: OracleHelper; brief: OracleHelper; connect: OracleHelper; seer: OracleHelper; };
/** Quantum algorithms, simulated on our servers. */
export const quantum: { futures: OracleHelper; choose: OracleHelper; search: OracleHelper; cycles: OracleHelper; circuit: OracleHelper; links: OracleHelper; similarDays: OracleHelper; mind: OracleHelper; learn: OracleHelper; entangle: OracleHelper; };
/** Physics of business. */
export const physics: { momentum: OracleHelper; waves: OracleHelper; cooling: OracleHelper; aftershocks: OracleHelper; tipping: OracleHelper; futures: OracleHelper; spread: OracleHelper; gravity: OracleHelper; flow: OracleHelper; equilibrium: OracleHelper; entropy: OracleHelper; magnet: OracleHelper; };
export const patterns: { find: OracleHelper; relations: OracleHelper; sequences: OracleHelper; baskets: OracleHelper; anomaly: OracleHelper; skyTest: OracleHelper; myReport: OracleHelper; };
export const learn: { segments: OracleHelper; predict: OracleHelper; drivers: OracleHelper; nextBest: OracleHelper; paymentsWatch: OracleHelper; };
export const craft: { geomancy: OracleHelper; ifa: OracleHelper; dream: OracleHelper; wheel: OracleHelper; elements: OracleHelper; spellbook: OracleHelper; coloursHerbsStones: OracleHelper; traditions: OracleHelper; practice: OracleHelper; compare: OracleHelper; love: OracleHelper; space: OracleHelper; };
export const faith: { scripture: OracleHelper; discern: OracleHelper; calendar: OracleHelper; stewardship: OracleHelper; prayerAndReflection: OracleHelper; ethicsCheck: OracleHelper; };
export const sky: { businessChart: OracleHelper; forecast: OracleHelper; timing: OracleHelper; partners: OracleHelper; vedic: OracleHelper; chinese: OracleHelper; tonight: OracleHelper; events: OracleHelper; patterns: OracleHelper; lots: OracleHelper; returns: OracleHelper; progressions: OracleHelper; profections: OracleHelper; fixedStars: OracleHelper; horary: OracleHelper; electional: OracleHelper; relationship: OracleHelper; vedicDeep: OracleHelper; bazi: OracleHelper; nineStarKi: OracleHelper; relocation: OracleHelper; };
export const almanac: { today: OracleHelper; planetaryHours: OracleHelper; moonPlan: OracleHelper; ritual: OracleHelper; };
export const cards: { tarot: OracleHelper; iching: OracleHelper; runes: OracleHelper; numerology: OracleHelper; nameCompare: OracleHelper; intuition: OracleHelper; };
export const mind: { message: OracleHelper; customer: OracleHelper; pricing: OracleHelper; churn: OracleHelper; journey: OracleHelper; founderBias: OracleHelper; negotiation: OracleHelper; interests: OracleHelper; };
export const seo: { page: OracleHelper; keywords: OracleHelper; topicalMap: OracleHelper; aiAnswers: OracleHelper; brief: OracleHelper; decay: OracleHelper; opportunity: OracleHelper; schema: OracleHelper; };
export const decide: { choice: OracleHelper; simulate: OracleHelper; premortem: OracleHelper; priceChange: OracleHelper; runway: OracleHelper; experiment: OracleHelper; priorities: OracleHelper; council: OracleHelper; forecast: OracleHelper; commit: OracleHelper; review: OracleHelper; };
export const machines: { fleet: OracleHelper; failure: OracleHelper; maintenance: OracleHelper; sensor: OracleHelper; oee: OracleHelper; yield: OracleHelper; robotics: OracleHelper; unitCost: OracleHelper; supply: OracleHelper; warranty: OracleHelper; rollout: OracleHelper; };
export const industry: { playbook: OracleHelper; lifeStage: OracleHelper; risks: OracleHelper; metrics: OracleHelper; unitEconomics: OracleHelper; };
// ------------------------------------------------------------------ Decision log
export type DecisionStatus = "open" | "due" | "reviewed" | "dropped";
export interface Decision {
  id: number; title: string; metric: string; metric_label: string; unit: string;
  baseline: number | null; low: number | null; likely: number | null; high: number | null; probability: number | null; kill_value: number | null;
  review_on: string; status: DecisionStatus; actual: number | null;
  /** {} until reviewed. */
  outcome: { verdict?: string; in_range?: boolean; beyond_noise?: boolean; error?: number; brier?: number; summary?: string; plain?: string | OraclePlain; source?: string; reviewed_at?: string };
  note: string; created_at: string;
}
export interface NewDecision {
  title: string; metric: string; low: number; likely: number; high: number;
  baseline?: number; review_on?: Date | string; probability?: number; kill_value?: number; note?: string;
}
export interface DecisionChanges { actual?: number; status?: "open" | "dropped" | "reviewed"; review_on?: Date | string; note?: string }
export function decisions(status?: DecisionStatus): Promise<{ decisions: Decision[]; max: number }>;
export function createDecision(decision: NewDecision, options?: { idempotencyKey?: string }): Promise<{ decision: Decision; /** Absent when an idempotencyKey was replayed. */ result?: OracleResult }>;
export function updateDecision(id: number, changes: DecisionChanges): Promise<{ decision: Decision }>;
export function flush(timeoutMs?: number): Promise<boolean>;
export function close(timeoutMs?: number): Promise<boolean>;
export function normalizePath(path: string): string;

declare const prophecy: {
  SDK_VERSION: string; init: typeof init; track: typeof track; feature: typeof feature; signup: typeof signup; payment: typeof payment;
  subscription: typeof subscription; churn: typeof churn; identify: typeof identify; middleware: typeof middleware;
  nextMiddleware: typeof nextMiddleware; scan: typeof scan; sendManifest: typeof sendManifest; importHistory: typeof importHistory;
  report: typeof report; refresh: typeof refresh; live: typeof live; embedUrl: typeof embedUrl; oracle: typeof oracle; oracleTools: typeof oracleTools; ask: typeof ask; decisions: typeof decisions; createDecision: typeof createDecision; updateDecision: typeof updateDecision;
  start: typeof start; quantum: typeof quantum; physics: typeof physics; patterns: typeof patterns; learn: typeof learn; craft: typeof craft; faith: typeof faith; sky: typeof sky; almanac: typeof almanac; cards: typeof cards; mind: typeof mind; seo: typeof seo; decide: typeof decide; industry: typeof industry; machines: typeof machines; flush: typeof flush; close: typeof close;
  normalizePath: typeof normalizePath;
};
export default prophecy;
