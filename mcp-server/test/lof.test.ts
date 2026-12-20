import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { LjClient } from "../src/client.js";
import { createServer } from "../src/server.js";
import { normalize, tokenize, type Kind } from "../src/lof.js";

const KEY = "ljk_" + "test1234_" + "x".repeat(32);
const V = JSON.parse(readFileSync(new URL("../../../docs/lof/vectors.json", import.meta.url), "utf8")) as {
  tokenize: { kind: Kind; value: string; normalized: string; token: string }[];
  tokenize_invalid: { kind: Kind; value: string }[];
};

type Script = { status?: number; body: unknown }[];

async function connect(script: Script = [], readOnly = false) {
  const calls: { url: URL; init: RequestInit }[] = [];
  const queue = [...script];
  const fn = vi.fn(async (input: string, init?: RequestInit) => {
    calls.push({ url: new URL(input), init: init ?? {} });
    const r = queue.shift() ?? { body: { ok: true } };
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200 });
  });
  const lj = new LjClient({ apiKey: KEY, fetch: fn, sleep: async () => {} });
  const server = createServer(lj, { readOnly });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const res = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
    return { text: res.content[0]?.text ?? "", isError: !!res.isError };
  };
  return { client, call, calls };
}
const body = (c: { init: RequestInit }) => JSON.parse(c.init.body as string) as Record<string, unknown>;
const hdr = (c: { init: RequestInit }) => c.init.headers as Record<string, string>;

describe("lof tokens (TypeScript port)", () => {
  it("passes every tokenize vector", () => {
    for (const c of V.tokenize) {
      expect(normalize(c.kind, c.value)).toBe(c.normalized);
      expect(tokenize(c.kind, c.value)).toBe(c.token);
    }
  });
  it("rejects every invalid vector", () => {
    for (const c of V.tokenize_invalid) expect(() => tokenize(c.kind, c.value)).toThrow(/not a valid/);
  });
});

describe("lof tools", () => {
  it("are listed; the writer is hidden in read-only mode, readers stay", async () => {
    const full = await connect();
    const names = (await full.client.listTools()).tools.map((t) => t.name);
    expect(names).toEqual(expect.arrayContaining(["lof_assess", "lof_check", "lof_posture", "lof_report"]));
    const ro = await connect([], true);
    const roNames = (await ro.client.listTools()).tools.map((t) => t.name);
    expect(roNames).toEqual(expect.arrayContaining(["lof_assess", "lof_check", "lof_posture"]));
    expect(roNames).not.toContain("lof_report");
  });

  it("lof_assess tokenises locally, sends integer kobo and an Idempotency-Key, never raw values", async () => {
    const { call, calls } = await connect([{ body: { assessment_id: "asm_1", decision: "step_up", score: 512 } }]);
    const r = await call("lof_assess", {
      event: "transfer", event_id: "tx-1", user_ref: "u1", amount_kobo: 250000, ip: "2001:DB8:0:0:0:0:0:1",
      identifiers: [{ kind: "bvn", value: "222-1234-5678" }], device: { id: "a1b2c3-device", new: true },
      beneficiary: { identifiers: [{ kind: "account", value: "058:0123456789" }], new: true },
    });
    expect(JSON.parse(r.text).decision).toBe("step_up");
    const c = calls[0]!;
    expect(c.url.pathname).toBe("/api/v1/lof/assess");
    expect(c.init.method).toBe("POST");
    expect(hdr(c)["Idempotency-Key"]).toBe("assess:tx-1");
    const b = body(c) as { identifiers: unknown[]; ip: string; amount_kobo: number; device: Record<string, unknown>; beneficiary: { identifiers: { token: string }[] } };
    expect(b.identifiers[0]).toEqual({ kind: "bvn", token: V.tokenize[0]!.token });
    expect(b.ip).toBe("2001:db8::1");
    expect(b.amount_kobo).toBe(250000);
    expect(b.device.token).toBe(V.tokenize.find((x) => x.kind === "device")!.token);
    expect(b.device.id).toBeUndefined();
    expect(b.beneficiary.identifiers[0]!.token).toMatch(/^lofh1_[0-9a-f]{64}$/);
    for (const raw of ["22212345678", "222-1234", "0123456789", "a1b2c3-device"]) expect(c.init.body as string).not.toContain(raw);
  });

  it("lof_assess refuses a decimal amount and a bad identifier before any request", async () => {
    const { call, calls } = await connect();
    expect((await call("lof_assess", { event: "transfer", event_id: "t", user_ref: "u", amount_kobo: 12.5 })).isError).toBe(true);
    const bad = await call("lof_assess", { event: "login", event_id: "t", user_ref: "u", identifiers: [{ kind: "bvn", value: "1234" }] });
    expect(bad.isError).toBe(true);
    expect(bad.text).toContain("not a valid bvn");
    expect((await call("lof_assess", { event: "login", event_id: "t", user_ref: "u", identifiers: [{ kind: "bvn" }] })).isError).toBe(true);
    expect((await call("lof_assess", { event: "login", event_id: "t", user_ref: "u", identifiers: [{ kind: "bvn", value: "22212345678", token: V.tokenize[0]!.token }] })).isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it("lof_check tokenises and canonicalises ips; needs something to look up", async () => {
    const { call, calls } = await connect([{ body: { hits: [{ kind: "phone", category: "mule", reporters: 2, confirmed: true }] } }]);
    const r = JSON.parse((await call("lof_check", { identifiers: [{ kind: "phone", value: "+234 803 123 4567" }], ips: ["102.89.33.7"] })).text);
    expect(r.hits[0].category).toBe("mule");
    expect(calls[0]!.url.pathname).toBe("/api/v1/lof/consortium/check");
    expect(body(calls[0]!)).toEqual({ identifiers: [{ kind: "phone", token: V.tokenize.find((x) => x.kind === "phone")!.token }], ips: ["102.89.33.7"] });
    expect((await call("lof_check", {})).isError).toBe(true);
    expect((await call("lof_check", { ips: ["999.1.1.1"] })).isError).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it("lof_posture is a GET of the latest run", async () => {
    const { call, calls } = await connect([{ body: { run_id: "r1", score: 63, frameworks: [] } }]);
    expect(JSON.parse((await call("lof_posture")).text).score).toBe(63);
    expect(calls[0]!.init.method).toBe("GET");
    expect(calls[0]!.url.pathname).toBe("/api/v1/lof/posture");
  });

  it("lof_report sends a token (or ip), category and an idempotency key", async () => {
    const { call, calls } = await connect([{ status: 201, body: { id: "rep_1", status: "pending" } }, { status: 201, body: { id: "rep_2", status: "pending" } }]);
    const r = JSON.parse((await call("lof_report", { kind: "bvn", value: "22212345678", category: "mule", description: "cash-out ring confirmed" })).text);
    expect(r.status).toBe("pending");
    const b = body(calls[0]!);
    expect(b).toMatchObject({ kind: "bvn", token: V.tokenize[0]!.token, category: "mule" });
    expect(b.value).toBeUndefined();
    expect(hdr(calls[0]!)["Idempotency-Key"]).toMatch(/^[0-9a-f-]{36}$/);
    await call("lof_report", { kind: "ip", value: "102.89.33.7", category: "attack_ip", description: "credential stuffing", idempotency_key: "my-key-0001" });
    expect(body(calls[1]!)).toMatchObject({ kind: "ip", ip: "102.89.33.7" });
    expect(hdr(calls[1]!)["Idempotency-Key"]).toBe("my-key-0001");
    expect((await call("lof_report", { kind: "bvn", value: "22212345678", category: "nonsense", description: "xxxxxx" })).isError).toBe(true);
    expect((await call("lof_report", { kind: "bvn", category: "mule", description: "no identifier given" })).isError).toBe(true);
  });

  it("retries 503 and 429 with the same Idempotency-Key, and turns API errors into tool errors", async () => {
    const { call, calls } = await connect([{ status: 503, body: {} }, { status: 429, body: {} }, { body: { decision: "allow" } }]);
    expect(JSON.parse((await call("lof_assess", { event: "login", event_id: "e1", user_ref: "u" })).text).decision).toBe("allow");
    expect(calls).toHaveLength(3);
    expect(new Set(calls.map((c) => hdr(c)["Idempotency-Key"])).size).toBe(1);
    const denied = await connect([{ status: 402, body: { error: { code: "plan_required", message: "Subscribe to LOF" } } }]);
    const r = await denied.call("lof_posture");
    expect(r.isError).toBe(true);
    expect(r.text).toContain("plan_required");
    expect(r.text).not.toContain(KEY);
    expect(denied.calls).toHaveLength(1);
  });
});
