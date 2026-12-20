export const INTENT_SCHEMA_VERSION: "intent/1";
export const INTENT_MAX_EVENTS: 200;
export const INTENT_ACTIONS: readonly ["view", "click", "submit", "login", "pin_fail", "change_phone", "change_email", "add_beneficiary", "reset_password", "transfer", "view_balance", "export_statement"];
export type IntentAction = (typeof INTENT_ACTIONS)[number];
/** Internal event field to wire name. */
export const INTENT_FIELD_MAP: Record<string, string>;

export interface IntentEvent {
  route: string;
  action: IntentAction;
  t_ms: number;
  dwell_ms?: number;
  paste?: boolean;
  visibility_changes?: number;
  pointer_entropy?: number;
  keystroke_cv?: number;
  /** transfer amount / per-transaction limit, 0..1. A ratio only, never an amount. */
  amount_ratio?: number;
}
export interface IntentBatch { schema: "intent/1"; events: IntentEvent[]; dropped: number }
export interface TrackOptions { route?: string; dwell_ms?: number; paste?: boolean; visibility_changes?: number; pointer_entropy?: number; keystroke_cv?: number; amount_ratio?: number }
export interface IntentSession {
  track(action: IntentAction, o?: TrackOptions): boolean;
  setRoute(route: string): void;
  flush(): IntentBatch;
  peek(): IntentBatch;
  size(): number;
  stop(): void;
}
export function routeId(value: unknown): string;
export function createIntentSession(opts?: { win?: unknown; autoViews?: boolean; behaviour?: { snapshot(): Record<string, any> }; max?: number; now?: () => number }): IntentSession;
export const lof: {
  track(action: IntentAction, o?: TrackOptions): boolean;
  session: { flush(): IntentBatch; peek(): IntentBatch; stop(): void };
};
