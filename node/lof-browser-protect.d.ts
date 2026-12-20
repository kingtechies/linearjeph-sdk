/** @linearjeph/sdk/lof/browser/protect: client-side protections and honeypots. */
export interface FramingReport { framed: boolean; cross_origin: boolean; hidden: boolean; ancestors: string[]; size?: { w: number; h: number } }
export function detectFraming(win?: unknown): FramingReport;
export function protectFromFraming(opts?: { win?: unknown; allowedAncestors?: string[]; onFramed?: (r: FramingReport) => void; breakOut?: boolean }): FramingReport;
export function isObscured(el: unknown, win?: unknown): { obscured: boolean; by: string | null };
export function watchOverlayClicks(opts?: { win?: unknown; selector?: string; block?: boolean; onSuspicious?: (e: { reason: string }) => void }): () => void;
export function mergeRel(rel: string | null | undefined): string;
export function hardenLinks(root?: unknown, opts?: { win?: unknown; observe?: boolean }): { hardened(): number; openerWas: boolean; stop(): void };
export function safeOpen(url: string, win?: unknown): unknown;
export function detectSessionReplay(win?: unknown): { present: boolean; tools: { tool: string; by: "script" | "global" }[] };
export function clipboardMismatch(pasted: string, value: string): boolean;
export function watchClipboard(opts?: { win?: unknown; selector?: string; onSuspicious?: (e: { reason: string; [k: string]: unknown }) => void }): { patched: string[]; stop(): void };
export function auditPage(win?: unknown): { framing: FramingReport; session_replay: ReturnType<typeof detectSessionReplay>; opener: boolean; clipboard_patched: string[] };
export function webrtcCandidates(win: unknown, stun?: string): Promise<string[] | undefined>;
export interface HoneypotHandle { input: unknown; name: string; tripped(): boolean; elapsed_ms(): number; remove(): void }
export function addHoneypot(form: unknown, opts?: { name?: string; doc?: unknown }): HoneypotHandle;
export function honeypotTripped(form: unknown, name?: string): boolean;
export function addInvisibleLink(container: unknown, opts?: { href?: string; text?: string; doc?: unknown; onHit?: (e: unknown) => void }): { link: unknown; hit(): boolean };
