/** LOF (Layers of Fintech). Money is integer kobo (bigint) everywhere; a float never crosses this API. */
export type IdentifierKind = "bvn" | "nin" | "phone" | "email" | "account" | "device" | "ip";
export type Decision = "allow" | "step_up" | "review" | "deny";
export type ReportCategory = "fraud_confirmed" | "account_takeover" | "mule" | "synthetic_identity" | "chargeback_abuse" | "insider" | "attack_ip" | "phishing" | "leaked_identity";
export type Outcome = "fraud" | "legit" | "chargeback" | "mule";
type Json = Record<string, unknown>;

export class LofError extends Error {
  /** invalid_identifier, invalid_kind, invalid_money, invalid_token, invalid_bank_code, invalid_account, invalid_pin, invalid_key, decrypt_failed, raw_pii, invalid */
  code: string;
}
export const KINDS: IdentifierKind[];
export const CATEGORIES: ReportCategory[];
export const OUTCOMES: Outcome[];
export const ROUTES: Record<string, string>;

/** Canonical form of an identifier (throws LofError). */
export function normalize(kind: IdentifierKind, value: string | number): string;
/** `lofh1_` + hex(SHA-256("lof:v1:" + kind + ":" + normalized)). */
export function tokenize(kind: IdentifierKind, value: string | number): string;
/** Display-safe masked form, for example `222*****678`. */
export function mask(kind: IdentifierKind, value: string | number): string;

export type Kobo = bigint | number;
export const money: {
  /** A string is a naira amount ("12.30" -> 1230n, regex -?(0|[1-9]\d{0,15})(\.\d{1,2})?). A number is already kobo and must be a safe integer. */
  parse(input: string | Kobo): bigint;
  format(kobo: Kobo): string;
  /** Largest remainder, ties to the lower index. The parts sum to `total`. */
  allocate(total: Kobo, ratios: Kobo[]): bigint[];
  /** Half up: (amount * bps + 5000) / 10000. */
  feeBps(amount: Kobo, bps: Kobo): bigint;
  /** Checked: throws RangeError outside int64. */
  add(a: Kobo, b: Kobo): bigint;
  sub(a: Kobo, b: Kobo): bigint;
};
export const nuban: {
  valid(bankCode: string, account: string): boolean;
  checkDigit(bankCode: string, serial9: string): number;
};
declare const cryptoApi: {
  /** `scrypt$N$r$p$salt_b64$hash_b64` (N=2^15, r=8, p=1, 16-byte salt). */
  hashPin(pin: string): Promise<string>;
  verifyPin(pin: string, stored: string): Promise<boolean>;
  /** Header `t=<unix>,v1=<hex>`; `now` is unix seconds (default: current time); tolerance default 300 s. */
  verifyWebhook(secret: string, body: string | Buffer, header: string, now?: number, toleranceS?: number): boolean;
  /** AES-256-GCM, output `lofe1.<nonce_b64>.<ct_b64>`. */
  seal(key32: Buffer | Uint8Array, plaintext: string | Buffer, aad?: string | Buffer): string;
  open(key32: Buffer | Uint8Array, sealed: string, aad?: string | Buffer): Buffer;
};
export { cryptoApi as crypto };

export interface IdentifierInput { kind: IdentifierKind; token?: string; /** tokenised locally, never sent */ value?: string }
export interface AssessRequest {
  event: string; event_id?: string; user_ref?: string; identifiers?: IdentifierInput[]; ip?: string;
  device?: { token?: string; /** tokenised locally */ id?: string; new?: boolean; rooted?: boolean; emulator?: boolean; sim_changed_hours?: number | null; app_attested?: boolean };
  amount_kobo?: number | bigint; currency?: string; kyc_tier?: number; channel?: string;
  beneficiary?: { identifiers?: IdentifierInput[]; new?: boolean; added_minutes_ago?: number };
  account_age_days?: number; geo?: Json; nibss_watchlist?: boolean; admin?: Json; context?: Json;
}
export interface CallOptions { idempotencyKey?: string }
export interface Assessment {
  assessment_id: string; decision: Decision; score: number; layers: Json[]; reasons: { code: string; layer: string; message: string }[];
  consortium: { hits: Json[] }; limits: Json; algorithm: string;
}
export interface Manifest { schema: "lof.manifest/1"; project: { name: string; languages: string[]; frameworks: string[] }; findings: Json; declared: Record<string, boolean> }
export interface PostureRun {
  run_id: string; score: number; frameworks: { id: string; name: string; score: number; red: number; amber: number; green: number }[];
  results: { rule_id: string; title: string; framework: string; severity: string; status: "green" | "red" | "amber" | "unknown"; evidence: string; remediation: string }[];
}
/** Server side only: every method rejects with ApiError code "browser" when `window` exists. POSTs carry an Idempotency-Key and retry on 429/5xx. */
export interface LofApi {
  status(): Promise<{ subscribed: boolean; tier: string; interval: string; current_period_end: string }>;
  overview(): Promise<Json>;
  assess(req: AssessRequest, o?: CallOptions): Promise<Assessment>;
  outcome(assessmentId: string, outcome: Outcome, o?: CallOptions): Promise<{ ok: true }>;
  assessments(query?: { decision?: Decision; event?: string; limit?: number; offset?: number }): Promise<{ count: number; results: Json[] }>;
  check(req: { identifiers?: IdentifierInput[]; ips?: string[] }, o?: CallOptions): Promise<{ hits: Json[] }>;
  report(req: { kind: IdentifierKind; token?: string; value?: string; ip?: string; category: ReportCategory; description?: string; evidence_refs?: string[]; occurred_at?: string }, o?: CallOptions): Promise<{ id: string; status: string }>;
  reports: ReportsApi;
  posture(manifest: Manifest, o?: CallOptions): Promise<PostureRun>;
  latestPosture(): Promise<PostureRun>;
  ledgerSnapshot(snap: { as_of: string; accounts: { ref: string; kind: string; balance_kobo: number | bigint }[]; bank_balance_kobo: number | bigint; tolerance_kobo?: number | bigint }, o?: CallOptions): Promise<{ id: string; status: "balanced" | "break"; difference_kobo: number; explain: string }>;
  sweep(s: { from_ref: string; to_ref: string; amount_kobo: number | bigint; at: string; reference: string }, o?: CallOptions): Promise<Json>;
  ledger(): Promise<Json>;
  policyGet(): Promise<Json>;
  policyPut(policy: Json, o?: CallOptions): Promise<Json>;
  cases: CasesApi; webhooks: WebhooksApi; screen: ScreenApi; screenLists: ScreenListsApi; vault: VaultApi; audit: AuditApi;
  rules: RulesApi; bot: BotApi; net: NetApi; wall: WallApi; ai: AiApi;
}
export function api(client: unknown): LofApi;
export function createClient(opts?: { apiKey?: string; baseUrl?: string; org?: string | number; timeout?: number; retries?: number; backoffMs?: number; fetch?: typeof fetch }): LofApi;

export function scan(dir?: string, opts?: { audit?: boolean; declared?: Record<string, boolean> }): Manifest;
export interface KoboPlan { dialect: "postgres" | "mysql"; columns: { table: string; column: string; kobo_column: string; type: string; file: string; line: number; steps: Record<"expand" | "backfill" | "verify" | "switch" | "contract", string[]> }[]; code_sites: { file: string; line: number; field: string; type: string }[] }
export function koboPlan(dir?: string, opts?: { dialect?: "postgres" | "mysql" }): KoboPlan;
export function renderKoboPlan(plan: KoboPlan): string;

// ---- v2 client namespaces (server side only; every method rejects with ApiError code "browser" in a browser)
type Q = Record<string, string | number | undefined>;
export interface ReportsApi {
  (): Promise<Json>;   // v1: the consortium reports your org filed
  str(r: { case_ids: string[]; narrative?: string }, o?: CallOptions): Promise<Json>;
  ctr(r: { from: string; to: string }, o?: CallOptions): Promise<Json>;
  list(): Promise<Json>;
  download(id: string, format?: "json" | "csv" | "xml"): Promise<Json | string>;
}
export interface CasesApi {
  list(query?: { status?: "open" | "assigned" | "resolved"; limit?: number; offset?: number }): Promise<Json>;
  get(id: string | number): Promise<Json>;
  assign(id: string | number, assigneeEmail: string, o?: CallOptions): Promise<Json>;
  note(id: string | number, text: string, o?: CallOptions): Promise<Json>;
  resolve(id: string | number, r: { resolution: "confirmed_fraud" | "false_positive" | "escalated"; note?: string; report_to_consortium?: boolean; category?: ReportCategory }, o?: CallOptions): Promise<Json>;
}
export type WebhookEvent = "assessment.decided" | "case.opened" | "case.resolved" | "consortium.hit" | "recon.break" | "posture.red";
export interface WebhooksApi {
  list(): Promise<Json>;
  /** The secret `whsec_...` is returned once. */
  create(w: { url: string; events: WebhookEvent[] }, o?: CallOptions): Promise<{ id: string; secret: string } & Json>;
  delete(id: string | number, o?: CallOptions): Promise<Json>;
  test(id: string | number, o?: CallOptions): Promise<Json>;
  deliveries(id: string | number): Promise<Json>;
  /** Synchronous LOF-Signature check, same scheme as crypto.verifyWebhook. */
  verify(secret: string, body: string | Buffer, header: string, now?: number, toleranceS?: number): boolean;
  EVENTS: WebhookEvent[];
}
export interface ScreenApi {
  (name: string | { name: string; kind?: "person" | "entity"; dob?: string; country?: string; threshold?: number }, kind?: "person" | "entity", dob?: string, country?: string, threshold?: number): Promise<{ matches: Json[]; lists: Json }>;
  status(): Promise<Json>;
  lists: ScreenListsApi;
}
export interface ScreenListsApi { list(): Promise<Json>; create(l: { name: string; entries: { name: string; dob?: string; note?: string }[] }, o?: CallOptions): Promise<Json>; delete(id: string | number, o?: CallOptions): Promise<Json> }
export type VaultKind = "bvn" | "nin" | "phone" | "email" | "address" | "dob" | "account" | "id_document" | "free_text";
export interface VaultApi {
  /** The vault is the one call that sends a raw value, by design. Card numbers are refused (LofError "pan_refused"). */
  tokenize(kind: VaultKind, value: string, o?: CallOptions): Promise<{ token: string; masked: string; kind: VaultKind }>;
  detokenize(token: string, reason: string, o?: CallOptions): Promise<{ value: string; kind: VaultKind }>;
  delete(token: string, o?: CallOptions): Promise<Json>;
  stats(): Promise<Json>;
  rotate(o?: CallOptions): Promise<Json>;
}
export interface AuditEvent { seq: number; at: string; actor: string; action: string; target?: string; data: Json; prev_hash?: string; hash: string }
export interface ChainResult { ok: boolean; head_seq: number | null; head_hash: string | null; first_bad_seq: number | null; count: number; reason?: string }
export interface AuditApi {
  append(e: { actor: string; action: string; target?: string; data?: Json; at?: string }, o?: CallOptions): Promise<{ seq: number; hash: string; prev_hash: string }>;
  list(query?: { from_seq?: number; limit?: number }): Promise<Json>;
  verify(): Promise<{ ok: boolean; head_seq: number; head_hash: string; first_bad_seq: number | null }>;
  export(query?: { from_seq?: number }): Promise<AuditEvent[]>;
  /** Local recomputation, synchronous, no network. */
  verifyChain(events: AuditEvent[], opts?: { prevHash?: string; anchor?: string }): ChainResult;
}
export interface RulesApi { list(): Promise<Json>; create(r: Json, o?: CallOptions): Promise<Json>; update(id: string | number, r: Json, o?: CallOptions): Promise<Json>; delete(id: string | number, o?: CallOptions): Promise<Json>; test(rule: Json, request: Json, o?: CallOptions): Promise<Json> }
export type BotVerdict = "human" | "likely_human" | "suspicious" | "bot" | "ai_agent" | "verified_bot";
export interface BotApi {
  classify(r: { ip: string; user_agent: string; headers?: Record<string, string>; signals?: Json; path?: string; account_ref?: string; login_failed?: boolean; header_order?: string[] }, o?: CallOptions): Promise<{ verdict: BotVerdict; bot_score: number; reasons: string[] } & Json>;
  verify(token: string, extra?: { ip?: string; user_agent?: string }, o?: CallOptions): Promise<{ valid: boolean; bot_score: number; verdict: BotVerdict; reasons: string[] }>;
  sitekeys: { list(): Promise<Json>; create(s: { name?: string; origins: string[] }, o?: CallOptions): Promise<Json>; delete(id: string | number, o?: CallOptions): Promise<Json> };
  overview(): Promise<Json>; surge(): Promise<Json>;
}
export interface NetApi {
  lookup(ips: string[], o?: CallOptions): Promise<Json[]>;
  observe(r: { account_ref: string; ip: string; device_token?: string; at?: string; geo?: Json }, o?: CallOptions): Promise<Json>;
  graph(query?: { account_ref?: string; ip?: string; device?: string; hours?: number }): Promise<Json>;
  overview(): Promise<Json>;
  indicators: { list(query?: Q): Promise<Json>; create(i: Json, o?: CallOptions): Promise<Json> };
}
export type BanKind = "ip" | "cidr" | "country" | "asn" | "device" | "account" | "identifier" | "user_agent" | "ja3" | "ja4" | "indicator";
export interface RouteRules {
  ip_allow?: string[]; ip_deny?: string[]; country_allow?: string[]; country_deny?: string[]; asn_deny?: (string | number)[]; block_tor?: boolean; block_datacenter?: boolean;
  ai_agents?: "allow" | "challenge" | "block"; bots?: "allow_verified" | "challenge" | "block"; rate?: { per_ip?: number; per_account?: number; window_s?: number };
  require_challenge?: boolean; max_body_kb?: number; hours?: { tz: string; allow: [string, string][] }; assess_event?: string; waf?: "off" | "report" | "block";
}
export interface WallApi {
  routes: { list(): Promise<Json>; create(r: { pattern: string; methods?: string[]; rules: RouteRules }, o?: CallOptions): Promise<Json>; update(id: string | number, r: Json, o?: CallOptions): Promise<Json>; delete(id: string | number, o?: CallOptions): Promise<Json> };
  bans: { list(query?: Q): Promise<Json>; create(b: { kind: BanKind; value: string; action?: "block" | "challenge" | "step_up" | "review"; scope?: string[] | null; reason?: string; expires_at?: string | null }, o?: CallOptions): Promise<Json>; delete(id: string | number, o?: CallOptions): Promise<Json> };
  blocks: { list(): Promise<Json>; lift(id: string | number, o?: CallOptions): Promise<Json> };
  /** Returns the bundle key once (`lofbk_...`): store it as a secret. */
  createBundleKey(o?: CallOptions): Promise<{ key: string } & Json>;
  /** Fetches the signed policy bundle and verifies it; throws LofError "bundle_signature" when it does not verify. */
  bundle(bundleKey: string): Promise<PolicyBundle>;
  events(events: { ip: string; path: string; status: number; ua?: string; at: string }[], o?: CallOptions): Promise<Json>;
}
export interface AiApi {
  inspect(r: { direction: "input" | "output"; text: string; context?: { tools?: string[]; user_ref?: string } }, o?: CallOptions): Promise<{ verdict: "allow" | "flag" | "block"; score: number; findings: Json[] }>;
  toolGuard(r: { tool: string; args?: Json; user_ref?: string; policy?: Json }, o?: CallOptions): Promise<{ decision: "allow" | "deny"; reasons: Json[] } & Json>;
  overview(): Promise<Json>;
}

// ---- section J server helpers (docs/lof/CONTRACT-v2.md)
export interface JwtOptions { algorithms: ("HS256" | "RS256" | "ES256" | "EdDSA")[]; issuer?: string | string[]; audience?: string | string[]; maxAge?: number; leeway?: number; now?: number; requireExp?: boolean; typ?: string; maxTokenBytes?: number }
type KeyInput = string | Buffer | import("node:crypto").KeyObject | Json;
export interface JwtApi {
  /** Synchronous. Throws LofError (jwt_*). `none`, alg/key confusion, crit, oversize tokens and unknown kid are always rejected. */
  verify(token: string, keys: KeyInput | KeyInput[] | Record<string, KeyInput>, opts: JwtOptions): { header: Json; payload: Json; kid?: string; alg: string };
  sign(payload: Json, key: KeyInput, opts?: { alg?: string; kid?: string; expiresIn?: number; notBefore?: number; issuer?: string; audience?: string | string[]; subject?: string; jwtId?: string; now?: number; header?: Json }): string;
  decodeUnverified(token: string): { header: Json; payload: Json };
  ALGS: string[];
}
export interface RefreshStore { put(hash: string, rec: Json): Promise<void>; consume(hash: string): Promise<{ state: "missing" | "ok" | "used"; rec?: Json }>; revokeFamily(f: string): Promise<void>; familyRevoked(f: string): Promise<boolean> }
export interface NonceStore { setIfAbsent(key: string, ttlSeconds: number): Promise<boolean> }
export interface PolicyBundle { version: number; issued_at?: number; routes: { id: number | string; pattern: string; methods?: string[]; mode?: "enforce" | "report"; money?: boolean; label?: string; rules: RouteRules }[]; bans?: Json[]; allow?: { kind: BanKind; value: string; expires_at?: number | null }[]; intel?: Json; lockdown?: { maintenance?: { active: boolean; allow_ips?: string[]; allow_paths?: string[] }; money?: { active: boolean } }; vpatch?: { mode: "off" | "report" | "block"; rules: { id: string; path: string; methods?: string[] }[] }; ai_agent_uas?: string[]; ttl_s?: number; fail_open?: boolean; signature: string }
export interface EvalContext { method: string; path: string; ip?: string; country?: string; asn?: number | string; ua?: string; account?: string; device?: string; identifiers?: string[]; bodyKb?: number; now?: number; tor?: boolean; datacenter?: boolean; bot?: { verdict: BotVerdict | "unknown" }; waf?: { score: number }; challengePassed?: boolean; limiter?: { hit(key: string, limit: number, windowS: number): { allowed: boolean; retryAfter: number } }; unknownGeo?: "allow" | "block"; ja3?: string; ja4?: string; rateIpCount?: number; rateAccountCount?: number; wafHit?: string | null; botVerdict?: BotVerdict }
export interface FirewallRequest { method?: string; path?: string; ip?: string; country?: string; asn?: number | null; ua?: string; account_ref?: string; device_token?: string; ja3?: string; ja4?: string; body_kb?: number | null; at?: number; bot_verdict?: BotVerdict | null; rate_ip_count?: number; rate_account_count?: number; waf_hit?: string | null; challenge_passed?: boolean }
export interface FirewallDecision { decision: "allow" | "challenge" | "block" | "rate_limited"; rule: string | null; reason: string }
export interface EvalResult { decision?: string; rule?: string | null; action: "allow" | "challenge" | "block" | "rate_limited" | "tarpit" | "pending"; reason: string; route: string | null; status?: number; retryAfter?: number; assess_event?: string; need?: "bot" | "waf" | "challenge"; review?: boolean }
export interface GuardOptions {
  client?: unknown; apiKey?: string; baseUrl?: string; fetch?: typeof fetch; bundleKey?: string; timeoutMs?: number; failClosed?: boolean; onWarn?(msg: string): void;
  trustProxy?: boolean | number | string[]; ipHeader?: string; getIp?(r: Json): string | undefined; getCountry?(r: Json): string | undefined; getAsn?(r: Json): string | number | undefined;
  getAccount?(r: Json): string | undefined; getDevice?(r: Json): string | undefined; getIdentifiers?(r: Json): string[];
  rateLimit?: false | { perIp?: number; windowS?: number }; maxBodyKb?: number; costBudget?: { charge(key: string, path: string, method?: string): { allowed: boolean; retryAfter: number } };
  csrf?: { secret: string; getSessionId(r: Json): string | undefined; cookieName?: string; headerName?: string; exempt?: string[] };
  waf?: false | { mode?: "report" | "block" | "off"; threshold?: number }; onWafFinding?(w: Json, ctx: Json): void;
  bot?: { routes?: string[]; onBot?: "block" | "challenge" | "allow"; challengeHeader?: string };
  assess?: { routes?: { pattern: string; methods?: string[]; event: string; build?(r: Json, ctx: Json): Json | Promise<Json> }[]; build?(r: Json, event: string, ctx: Json): Json | Promise<Json>; onReview?: "allow" | "challenge" | "block" } | { pattern: string; methods?: string[]; event: string }[];
  headers?: false | { csp?: Record<string, string[] | null>; hsts?: false | { maxAge?: number; includeSubDomains?: boolean; preload?: boolean } };
  tarpit?: boolean | { enabled?: boolean; minMs?: number; maxMs?: number; maxConcurrent?: number };
  slowRequest?: false | { bodyTimeoutMs?: number; minBytesPerSec?: number; graceMs?: number };
  events?: false | { maxQueue?: number; batchSize?: number; flushMs?: number };
}
export interface Guard {
  handle(r: Json): Promise<Json>;
  /** Express/Connect middleware. */ express(): (req: unknown, res: unknown, next: (e?: unknown) => void) => void;
  /** Fastify plugin (applies to the whole app). */ fastify(): (app: unknown) => Promise<void>;
  /** Plain class, no @nestjs dependency: `new guard.NestGuard()`; use with @UseGuards. */ NestGuard: new () => { canActivate(ctx: unknown): Promise<boolean> };
  /** Wrap a Next.js route handler. */ next<H extends (...a: any[]) => any>(handler: H): H;
  stats: Record<string, number>; close(): Promise<void>;
}
export interface Extras {
  idempotency(o?: { store?: Json; ttl?: number; header?: string; scope?: string }): { execute(key: string, fingerprint: string, fn: () => Promise<{ status: number; headers?: Json; body: unknown }>): Promise<{ status: number; body: unknown; replayed: boolean }>; express(o?: { required?: boolean }): (req: unknown, res: unknown, next: () => void) => void; fingerprintOf(method: string, path: string, body: unknown): string };
  memoryIdempotencyStore(o?: { max?: number }): Json;
  costBudget(o?: { capacity?: number; refillPerS?: number; costs?: Record<string, number>; default?: number }): { costOf(path: string): number; charge(key: string, path: string): { allowed: boolean; cost: number; remaining: number; retryAfter: number } };
  securityTxt(o: { contact: string | string[]; expires?: string | Date; encryption?: string | string[]; acknowledgments?: string | string[]; preferredLanguages?: string; canonical?: string | string[]; policy?: string | string[]; hiring?: string | string[]; now?: number }): { text: string; path: string; express(): (req: unknown, res: unknown, next: () => void) => void };
  signWebhook(secret: string, body: string | Buffer, now?: number): string;
  sendWebhook(url: string, event: unknown, opts: { secret: string; header?: string; attempts?: number; backoffMs?: number }): Promise<{ ok: boolean; status: number; attempts: number }>;
  redact<T>(v: T): T; redactString(s: string): string; redactingFormatter(o?: { now?(): string }): (level: string, message: string, fields?: Json) => string;
}
export const jwt: JwtApi;
export const session: { sign(value: string, secret: string | Buffer, ttlSeconds: number, o?: { now?: number }): string; verify(token: string, secret: string | Buffer | (string | Buffer)[], o?: { now?: number }): { value: string; iat: number; exp: number } };
export const cookie: { build(name: string, value: string, o?: { maxAge?: number; expires?: Date; path?: string; domain?: string; secure?: boolean; httpOnly?: boolean; sameSite?: "Lax" | "Strict" | "None"; hostPrefix?: boolean; securePrefix?: boolean; partitioned?: boolean }): string; clear(name: string, o?: Json): string; parse(header: string): Record<string, string> };
export const refresh: { memoryStore(): RefreshStore; issue(family: string, store: RefreshStore, o?: { ttl?: number; now?: number; meta?: unknown }): Promise<{ token: string; family: string; expiresAt: number }>; rotate(token: string, store: RefreshStore, o?: { now?: number; ttl?: number }): Promise<{ token: string; family: string; expiresAt: number }>; revoke(family: string, store: RefreshStore): Promise<void> };
export const csrf: { issue(sessionId: string, secret: string | Buffer, o?: { nonce?: string }): string; verify(token: string, sessionId: string, secret: string | Buffer): boolean; check(cookieToken: string, headerToken: string, sessionId: string, secret: string | Buffer): boolean };
export const nonce: { memoryStore(o?: { max?: number }): NonceStore; check(store: NonceStore, value: string, ttl?: number): Promise<boolean> };
export const signRequest: { sign(r: { method: string; path: string; body?: unknown; secret: string | Buffer; now?: number }): string; verify(r: { method: string; path: string; body?: unknown; header: string; secret: string | Buffer; now?: number; tolerance?: number; replay?: NonceStore }): Promise<boolean> };
export const headers: { secure(o?: { nonce?: string | false; csp?: Record<string, string[] | string | null>; hsts?: false | { maxAge?: number; includeSubDomains?: boolean; preload?: boolean }; frameAncestors?: string; cacheControl?: string; reportUri?: string; extra?: Record<string, string> }): { headers: Record<string, string>; nonce: string | null } };
export const waf: { inspect(input: { path?: string; query?: Json | string; body?: unknown; headers?: Record<string, string> }, o?: { mode?: "report" | "block" | "off"; threshold?: number }): { score: number; findings: { type: string; rule: string; where: string; weight: number }[]; block: boolean; mode: string }; RULES: { type: string; rule: string; weight: number }[] };
export const url: { safeOutbound(url: string, o?: { schemes?: string[]; ports?: number[]; allowHosts?: string[]; resolver?: (h: string) => Promise<{ address: string; family: number }[]>; allowPrivate?: boolean }): Promise<{ url: string; hostname: string; address: string; family: number; addresses: string[]; port: number }>; safeFetch(url: string, o?: Json): Promise<{ status: number; headers: Json; body: Buffer }>; safeRedirect(target: string, allowedHosts?: string[], fallback?: string): string; isBlockedIp(ip: string): boolean };
export const bundle: { canonical(v: unknown): string; sign(b: Omit<PolicyBundle, "signature"> | PolicyBundle, key: string): string; verify(b: unknown, key: string): boolean; globMatch(pattern: string, path: string): boolean; matchRoute(b: PolicyBundle, method: string, path: string): PolicyBundle["routes"][number] | null; evaluate(b: PolicyBundle | null, ctx: EvalContext): EvalResult; evaluateRequest(b: PolicyBundle | null, req: FirewallRequest): FirewallDecision; client(o: { baseUrl?: string; apiKey: string; key: string; fetch?: typeof fetch; ttlMs?: number; staleMs?: number; timeoutMs?: number; onWarn?(m: string): void }): { get(): Promise<PolicyBundle | null>; peek(): PolicyBundle | null }; RateLimiter: new (o?: { maxKeys?: number }) => { hit(key: string, limit: number, windowS: number): { allowed: boolean; count: number; retryAfter: number } } };
export const auditChain: { hash(prevHash: string, e: Omit<AuditEvent, "hash" | "prev_hash">): string; verify(events: AuditEvent[], opts?: { prevHash?: string; anchor?: string }): ChainResult; next(prev: AuditEvent | null, f: { at: string; actor: string; action: string; target?: string; data?: Json }): AuditEvent; GENESIS: string };
export const guard: { create(o?: GuardOptions): Guard; hardenServer<S>(server: S, o?: { headersTimeoutMs?: number; requestTimeoutMs?: number; keepAliveTimeoutMs?: number; maxHeadersCount?: number }): S; EventQueue: new (o: Json) => Json };
export const extras: Extras;

declare const lof: {
  tokenize: typeof tokenize; normalize: typeof normalize; mask: typeof mask; money: typeof money; nuban: typeof nuban; crypto: typeof cryptoApi;
  api: typeof api; createClient: typeof createClient; scan: typeof scan; koboPlan: typeof koboPlan; renderKoboPlan: typeof renderKoboPlan; LofError: typeof LofError;
  jwt: typeof jwt; session: typeof session; cookie: typeof cookie; refresh: typeof refresh; csrf: typeof csrf; nonce: typeof nonce; signRequest: typeof signRequest;
  headers: typeof headers; waf: typeof waf; url: typeof url; bundle: typeof bundle; auditChain: typeof auditChain; guard: typeof guard; extras: typeof extras;
};
export default lof;
