import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ApiError, LjClient, SEVERITIES, findingsAtOrAbove, severityRank } from "./client.js";

type ToolResult = { content: { type: "text"; text: string }[]; isError?: boolean };

const MAX_TEXT = 60_000;

export function ok(data: unknown): ToolResult {
  let text = JSON.stringify(data, null, 2);
  if (text.length > MAX_TEXT) text = text.slice(0, MAX_TEXT) + "\n... truncated";
  return { content: [{ type: "text", text }] };
}

export function fail(e: unknown): ToolResult {
  const msg = e instanceof ApiError ? `${e.code} (HTTP ${e.status}): ${e.message}` : (e as Error).message || "Unknown error";
  return { content: [{ type: "text", text: `Error: ${msg}` }], isError: true };
}

async function guard(fn: () => Promise<unknown>): Promise<ToolResult> {
  try {
    return ok(await fn());
  } catch (e) {
    return fail(e);
  }
}

const severity = z.enum(SEVERITIES);
const MAX_WAIT_S = 600;

export interface ToolOptions {
  /** Hide every tool that changes anything (scans, FixOps jobs, email sending). */
  readOnly?: boolean;
}

export function registerTools(server: McpServer, lj: LjClient, opts: ToolOptions = {}): string[] {
  const names: string[] = [];
  const read = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  const add = <S extends z.ZodRawShape>(
    name: string,
    title: string,
    description: string,
    inputSchema: S,
    annotations: Record<string, boolean>,
    run: (args: z.infer<z.ZodObject<S>>) => Promise<unknown>,
    writes: boolean,
  ) => {
    if (writes && opts.readOnly) return;
    names.push(name);
    server.registerTool(name, { title, description, inputSchema, annotations }, (async (args: z.infer<z.ZodObject<S>>) =>
      guard(() => run(args))) as never);
  };

  add("account_whoami", "Who am I", "Show the organization, key name and scopes of the configured LINEARJEPH API key. Read-only.", {}, read, () => lj.whoami(), false);

  add(
    "account_usage",
    "Email usage and limits",
    "Read-only usage for the Email Service: plan, emails used against the limit for the period, domains used, and whether sending is suspended. Needs the email scope. Wallet and billing endpoints are not reachable with an API key, so balance is not shown.",
    {},
    read,
    () => lj.emailUsage(),
    false,
  );

  add("shield_list_projects", "List vibe scan projects", "List Vibe Scan projects with their last scan id and status. Needs the shield scope.", {}, read, () => lj.vibeProjects(), false);

  add(
    "shield_scan",
    "Run a vibe scan",
    "Queue a Vibe Scan of a project. With wait_seconds > 0 it waits for the result and returns counts and findings; otherwise it returns the queued scan id to check with shield_scan_status. Needs the shield scope.",
    {
      project_id: z.number().int().positive().describe("Vibe Scan project id from shield_list_projects"),
      wait_seconds: z.number().int().min(0).max(MAX_WAIT_S).default(0).describe("Seconds to wait for completion (0 = do not wait)"),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    async ({ project_id, wait_seconds }) => {
      const scan = await lj.vibeScan(project_id);
      if (!wait_seconds || typeof scan.id !== "number") return scan;
      return lj.waitScan(scan.id, wait_seconds * 1000);
    },
    true,
  );

  add(
    "shield_scan_status",
    "Vibe scan status",
    "Fetch a Vibe Scan by id: status, counts and findings. Read-only.",
    { scan_id: z.number().int().positive() },
    read,
    ({ scan_id }) => lj.vibeScanDetail(scan_id),
    false,
  );

  add(
    "shield_gate",
    "Shield gate",
    "Scan a project, wait, and report pass or fail: the gate fails if the scan failed or any finding is at or above fail_on (same rule as `lj shield gate`). Returns the blocking findings. Needs the shield scope.",
    {
      project_id: z.number().int().positive(),
      fail_on: z.enum(["low", "medium", "high", "critical"]).default("high"),
      wait_seconds: z.number().int().min(10).max(MAX_WAIT_S).default(300),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    async ({ project_id, fail_on, wait_seconds }) => {
      const queued = await lj.vibeScan(project_id);
      if (typeof queued.id !== "number") throw new ApiError(0, "bad_response", "The scan response had no id.");
      const scan = await lj.waitScan(queued.id, wait_seconds * 1000);
      const done = scan.status === "done";
      const findings = done ? findingsAtOrAbove(scan, fail_on) : [];
      return {
        passed: done && findings.length === 0,
        fail_on,
        scan: { id: scan.id, status: scan.status, counts: scan.counts, error: scan.error },
        findings,
        note: done ? undefined : "The scan did not finish successfully, so the gate is treated as failed.",
      };
    },
    true,
  );

  add(
    "shield_findings",
    "List findings",
    "List findings of a project's latest Vibe Scan, optionally only those at or above a severity. Read-only; run shield_scan first if the project has no scan.",
    { project_id: z.number().int().positive(), min_severity: severity.optional() },
    read,
    async ({ project_id, min_severity }) => {
      const projects = (await lj.vibeProjects()).projects;
      const proj = (Array.isArray(projects) ? projects : []).find((p: { id?: number }) => p.id === project_id) as
        | { last_scan?: { id?: number } }
        | undefined;
      const id = proj?.last_scan?.id;
      if (!id) throw new ApiError(0, "no_scan", `Project ${project_id} has no scan yet. Run shield_scan first.`);
      const scan = await lj.vibeScanDetail(id);
      let findings = Array.isArray(scan.findings) ? (scan.findings as { severity?: string }[]) : [];
      if (min_severity) findings = findings.filter((f) => severityRank(f.severity) >= severityRank(min_severity));
      return { scan: { id: scan.id, status: scan.status, counts: scan.counts }, findings };
    },
    false,
  );

  add(
    "fixops_create_job",
    "Create a FixOps job",
    "Queue an AI fix job for a connected source (for example gh:owner/repo) from an issue description. The job runs in a sandbox and ends as a patch or pull request for a human to accept; nothing is merged by this call. Needs the fix scope.",
    {
      source_id: z.string().min(1).describe("Connected source id, for example gh:acme/app"),
      issue: z.string().min(5).max(8000).describe("What is broken, with steps or the error text"),
      title: z.string().max(200).optional(),
      test_command: z.string().max(500).optional().describe("Command that should pass after the fix"),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    ({ source_id, issue, title, test_command }) =>
      lj.createFixJob({ source_id, issue, title: title ?? "", test_command: test_command ?? "", run_on: "sandbox" }),
    true,
  );

  add(
    "fixops_job_status",
    "Check a FixOps job",
    "Status, summary and events of a FixOps job by id. Read-only.",
    { job_id: z.number().int().positive() },
    read,
    ({ job_id }) => lj.fixJob(job_id),
    false,
  );

  add("email_list_domains", "List email domains", "List sending domains with their verification status. Needs the email scope. Read-only.", {}, read, () => lj.emailDomains(), false);

  add(
    "email_send",
    "Send an email",
    "Send one email from a verified domain. This really sends to the recipients: confirm the recipient and content with the user first. Idempotency_key prevents duplicates on retries. Needs the email scope and a paid Email Service plan.",
    {
      from: z.string().min(3).describe('Sender on a verified domain, e.g. "Acme <hello@acme.com>"'),
      to: z.array(z.string().email()).min(1).max(50),
      subject: z.string().min(1).max(300),
      html: z.string().max(500_000).optional(),
      text: z.string().max(500_000).optional(),
      reply_to: z.string().email().optional(),
      idempotency_key: z.string().min(8).max(100).optional(),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    ({ from, to, subject, html, text, reply_to, idempotency_key }) => {
      if (!html && !text) throw new ApiError(0, "invalid", "Provide html or text.");
      const body: Record<string, unknown> = { from, to, subject };
      if (html) body.html = html;
      if (text) body.text = text;
      if (reply_to) body.reply_to = reply_to;
      return lj.sendEmail(body, idempotency_key);
    },
    true,
  );

  return names;
}
