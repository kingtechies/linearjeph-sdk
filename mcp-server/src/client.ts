/** Minimal LINEARJEPH customer API client. The API key is only ever placed in the Authorization header. */

export const DEFAULT_BASE_URL = "https://linearjeph.cc";
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityRank(value: unknown): number {
  return typeof value === "string" ? SEVERITIES.indexOf(value.toLowerCase() as Severity) : -1;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ClientOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: FetchLike;
  timeoutMs?: number;
  sleep?: (ms: number) => Promise<void>;
  userAgent?: string;
}

type Json = Record<string, unknown>;

export class LjClient {
  private readonly apiKey: string;
  private readonly base: string;
  private readonly fetchFn: FetchLike;
  private readonly timeoutMs: number;
  readonly sleep: (ms: number) => Promise<void>;
  private readonly userAgent: string;

  constructor(opts: ClientOptions) {
    if (!opts.apiKey || !opts.apiKey.startsWith("ljk_")) {
      throw new ApiError(0, "missing_key", "Set LJ_API_KEY to a LINEARJEPH API key (starts with ljk_).");
    }
    this.apiKey = opts.apiKey;
    this.base = (opts.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.fetchFn = opts.fetch ?? ((u, i) => fetch(u, i));
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.userAgent = opts.userAgent ?? "linearjeph-mcp/0.1.0";
  }

  private redact(text: string): string {
    return text.split(this.apiKey).join("[redacted]");
  }

  async request(
    method: "GET" | "POST",
    path: string,
    opts: { body?: unknown; query?: Record<string, string | number | undefined>; headers?: Record<string, string> } = {},
  ): Promise<Json> {
    const url = new URL(`${this.base}/api/v1/${path.replace(/^\/+/, "")}`);
    for (const [k, v] of Object.entries(opts.query ?? {})) {
      if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    }
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      Accept: "application/json",
      "User-Agent": this.userAgent,
      ...opts.headers,
    };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    let res: Response;
    try {
      res = await this.fetchFn(url.toString(), {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      throw new ApiError(0, "network_error", this.redact(`Could not reach ${this.base}: ${(e as Error).message}`));
    }
    const text = await res.text();
    let data: unknown = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text.slice(0, 200) };
      }
    }
    if (!res.ok) {
      const err = (data as { error?: { code?: string; message?: string } }).error;
      throw new ApiError(
        res.status,
        err?.code ?? `http_${res.status}`,
        this.redact(err?.message ?? `HTTP ${res.status}`),
      );
    }
    return (Array.isArray(data) ? { results: data } : data) as Json;
  }

  whoami() {
    return this.request("GET", "apikeys/whoami");
  }
  vibeProjects() {
    return this.request("GET", "shield/vibe/projects");
  }
  vibeScan(projectId: number) {
    return this.request("POST", `shield/vibe/projects/${projectId}/scan`, { body: {} });
  }
  vibeScanDetail(scanId: number) {
    return this.request("GET", `shield/vibe/scans/${scanId}`);
  }
  fixJobs(status?: string) {
    return this.request("GET", "fixops/jobs", { query: { status } });
  }
  fixJob(jobId: number) {
    return this.request("GET", `fixops/jobs/${jobId}`);
  }
  createFixJob(body: Json) {
    return this.request("POST", "fixops/jobs", { body });
  }
  emailUsage() {
    return this.request("GET", "email/usage");
  }
  emailDomains() {
    return this.request("GET", "email/domains");
  }
  sendEmail(body: Json, idempotencyKey?: string) {
    return this.request("POST", "email/send", {
      body,
      headers: idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined,
    });
  }

  /** Poll a vibe scan until status is done or failed, or the deadline passes (returns the last seen state). */
  async waitScan(scanId: number, timeoutMs: number, intervalMs = 3000): Promise<Json> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const scan = await this.vibeScanDetail(scanId);
      if (scan.status === "done" || scan.status === "failed" || Date.now() >= deadline) return scan;
      await this.sleep(intervalMs);
    }
  }
}

export function findingsAtOrAbove(scan: Json, failOn: Severity): Json[] {
  const floor = severityRank(failOn);
  const rows = Array.isArray(scan.findings) ? (scan.findings as Json[]) : [];
  return rows.filter((f) => severityRank(f.severity) >= floor);
}
