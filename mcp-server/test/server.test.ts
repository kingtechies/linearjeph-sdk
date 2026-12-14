import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ApiError, LjClient, findingsAtOrAbove } from "../src/client.js";
import { createServer } from "../src/server.js";

const KEY = "ljk_" + "test1234_" + "x".repeat(32);

type Route = (url: URL, init: RequestInit) => { status?: number; body: unknown };

function mockFetch(route: Route) {
  const calls: { url: URL; init: RequestInit }[] = [];
  const fn = vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input);
    calls.push({ url, init: init ?? {} });
    const r = route(url, init ?? {});
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200 });
  });
  return { fn, calls };
}

async function connect(route: Route, readOnly = false) {
  const m = mockFetch(route);
  const lj = new LjClient({ apiKey: KEY, fetch: m.fn, sleep: async () => {} });
  const server = createServer(lj, { readOnly });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const res = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
    return { text: res.content[0]?.text ?? "", isError: !!res.isError };
  };
  return { client, call, calls: m.calls };
}

describe("client", () => {
  it("rejects a missing or malformed key", () => {
    expect(() => new LjClient({ apiKey: "" })).toThrow(ApiError);
    expect(() => new LjClient({ apiKey: "sk_nope" })).toThrow(/LJ_API_KEY/);
  });

  it("sends the bearer key to /api/v1 and never in the URL", async () => {
    const m = mockFetch(() => ({ body: { organization: { id: 1 } } }));
    const lj = new LjClient({ apiKey: KEY, baseUrl: "https://example.test/", fetch: m.fn });
    await lj.whoami();
    const c = m.calls[0]!;
    expect(c.url.toString()).toBe("https://example.test/api/v1/apikeys/whoami");
    expect((c.init.headers as Record<string, string>).Authorization).toBe(`Bearer ${KEY}`);
    expect(c.url.toString()).not.toContain(KEY);
  });

  it("maps the platform error shape and redacts the key", async () => {
    const m = mockFetch(() => ({ status: 403, body: { error: { code: "scope", message: `bad ${KEY}` } } }));
    const lj = new LjClient({ apiKey: KEY, fetch: m.fn });
    const err = await lj.whoami().catch((e) => e as ApiError);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(403);
    expect(err.code).toBe("scope");
    expect(err.message).not.toContain(KEY);
  });

  it("wraps network failures without leaking the key", async () => {
    const lj = new LjClient({
      apiKey: KEY,
      fetch: async () => {
        throw new Error(`boom ${KEY}`);
      },
    });
    const err = await lj.whoami().catch((e) => e as ApiError);
    expect(err.code).toBe("network_error");
    expect(err.message).not.toContain(KEY);
  });

  it("filters findings by severity", () => {
    const scan = { findings: [{ severity: "low" }, { severity: "high" }, { severity: "critical" }, { severity: "info" }] };
    expect(findingsAtOrAbove(scan, "high")).toHaveLength(2);
    expect(findingsAtOrAbove(scan, "low")).toHaveLength(3);
  });
});

describe("tools", () => {
  it("lists every tool, and hides writers in read-only mode", async () => {
    const full = await connect(() => ({ body: {} }));
    const names = (await full.client.listTools()).tools.map((t) => t.name);
    expect(names).toEqual(
      expect.arrayContaining(["shield_scan", "shield_gate", "shield_findings", "fixops_create_job", "fixops_job_status", "email_send", "email_list_domains", "account_usage", "account_whoami"]),
    );
    const ro = await connect(() => ({ body: {} }), true);
    const roNames = (await ro.client.listTools()).tools.map((t) => t.name);
    expect(roNames).not.toContain("email_send");
    expect(roNames).not.toContain("shield_scan");
    expect(roNames).not.toContain("fixops_create_job");
    expect(roNames).toContain("account_usage");
  });

  it("shield_gate fails on a high finding and passes on clean", async () => {
    let findings: unknown[] = [{ severity: "high", title: "Exposed key" }, { severity: "low", title: "x" }];
    let polls = 0;
    const { call } = await connect((url, init) => {
      if (init.method === "POST") return { body: { id: 9, status: "queued" } };
      polls += 1;
      return { body: { id: 9, status: polls < 2 ? "running" : "done", counts: { high: 1 }, findings } };
    });
    const bad = JSON.parse((await call("shield_gate", { project_id: 3, fail_on: "high" })).text);
    expect(bad.passed).toBe(false);
    expect(bad.findings).toHaveLength(1);
    findings = [{ severity: "low" }];
    polls = 0;
    const good = JSON.parse((await call("shield_gate", { project_id: 3, fail_on: "high" })).text);
    expect(good.passed).toBe(true);
  });

  it("shield_gate treats a failed scan as failed", async () => {
    const { call } = await connect((_u, init) =>
      init.method === "POST" ? { body: { id: 1 } } : { body: { id: 1, status: "failed", error: "clone failed", findings: [] } },
    );
    const r = JSON.parse((await call("shield_gate", { project_id: 1 })).text);
    expect(r.passed).toBe(false);
  });

  it("shield_scan without wait returns the queued scan", async () => {
    const { call, calls } = await connect(() => ({ body: { id: 5, status: "queued" } }));
    const r = JSON.parse((await call("shield_scan", { project_id: 2 })).text);
    expect(r.id).toBe(5);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url.pathname).toBe("/api/v1/shield/vibe/projects/2/scan");
  });

  it("shield_findings reads the latest scan and filters", async () => {
    const { call } = await connect((url) =>
      url.pathname.endsWith("/projects")
        ? { body: { projects: [{ id: 4, last_scan: { id: 77 } }] } }
        : { body: { id: 77, status: "done", findings: [{ severity: "low" }, { severity: "critical" }] } },
    );
    const r = JSON.parse((await call("shield_findings", { project_id: 4, min_severity: "high" })).text);
    expect(r.findings).toHaveLength(1);
    const none = await call("shield_findings", { project_id: 99 });
    expect(none.isError).toBe(true);
    expect(none.text).toContain("no_scan");
  });

  it("fixops_create_job posts a sandbox job; status reads it", async () => {
    const { call, calls } = await connect((_u, init) => ({ body: init.method === "POST" ? { id: 12, status: "queued" } : { id: 12, status: "done" } }));
    await call("fixops_create_job", { source_id: "gh:acme/app", issue: "Checkout returns 500 for empty carts" });
    expect(JSON.parse(calls[0]!.init.body as string)).toMatchObject({ source_id: "gh:acme/app", run_on: "sandbox" });
    const s = JSON.parse((await call("fixops_job_status", { job_id: 12 })).text);
    expect(s.status).toBe("done");
  });

  it("email_send sends the idempotency header and requires a body", async () => {
    const { call, calls } = await connect(() => ({ body: { id: 1, status: "queued" } }));
    const none = await call("email_send", { from: "a@acme.com", to: ["b@example.com"], subject: "Hi" });
    expect(none.isError).toBe(true);
    expect(calls).toHaveLength(0);
    await call("email_send", { from: "a@acme.com", to: ["b@example.com"], subject: "Hi", text: "yo", idempotency_key: "order-42-abc" });
    const h = calls[0]!.init.headers as Record<string, string>;
    expect(h["Idempotency-Key"]).toBe("order-42-abc");
    expect(calls[0]!.url.pathname).toBe("/api/v1/email/send");
  });

  it("email domains and usage are GETs; API errors become tool errors", async () => {
    const ok = await connect(() => ({ body: { results: [{ name: "acme.com" }] } }));
    expect((await ok.call("email_list_domains")).text).toContain("acme.com");
    expect(ok.calls[0]!.init.method).toBe("GET");
    const bad = await connect(() => ({ status: 402, body: { error: { code: "not_subscribed", message: "Subscribe first" } } }));
    const r = await bad.call("account_usage");
    expect(r.isError).toBe(true);
    expect(r.text).toContain("not_subscribed");
    expect(r.text).not.toContain(KEY);
  });
});
