import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { randomUUID } from "node:crypto";
import { ApiError, LjClient, SEVERITIES, findingsAtOrAbove, severityRank } from "./client.js";
import { KINDS, LofInputError, TOKEN_RE, canonIp, toToken, tokenize } from "./lof.js";
import { scanSecrets } from "./secretscan.js";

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

const lofIdent = z
  .object({
    kind: z.enum(KINDS),
    value: z.string().min(1).max(300).optional().describe("Raw value; it is hashed on this machine into a lofh1_ token and never sent"),
    token: z.string().regex(TOKEN_RE).optional().describe("An existing lofh1_ token"),
  })
  .refine((i) => (i.value === undefined) !== (i.token === undefined), { message: "give exactly one of value or token" });
const lofIdents = z.array(lofIdent).max(20);
const lofKobo = z.number().int().safe().describe("Integer kobo (1 naira = 100 kobo), never a decimal");
const lofEvents = ["signup", "login", "kyc", "transfer", "card_payment", "withdrawal", "pos_cashout", "bill_payment", "password_reset", "device_change", "beneficiary_add", "pin_change", "admin_action"] as const;
const lofCategories = ["fraud_confirmed", "account_takeover", "mule", "synthetic_identity", "chargeback_abuse", "insider", "attack_ip", "phishing", "leaked_identity"] as const;

function lofIp(ip: string): string {
  const c = canonIp(ip);
  if (!c) throw new LofInputError("not a valid ip");
  return c;
}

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

  // ---- LOF (Layers of Fintech). Needs the lof scope. Raw identifiers are tokenised locally.
  add(
    "lof_assess",
    "LOF risk assessment",
    "Score one event (signup, login, transfer, withdrawal and so on) with LOF and get allow, step_up, review or deny with reasons. Raw BVN, NIN, phone, email and account values are hashed locally into lofh1_ tokens and never leave this machine. Amounts are integer kobo. The event_id makes retries idempotent. Needs the lof scope.",
    {
      event: z.enum(lofEvents),
      event_id: z.string().min(1).max(120).describe("Your unique id for this event; repeating it returns the same assessment"),
      user_ref: z.string().min(1).max(120).describe("Opaque customer id, not a BVN or phone number"),
      identifiers: lofIdents.optional(),
      ip: z.string().optional(),
      device: z
        .object({
          id: z.string().max(256).optional(),
          token: z.string().regex(TOKEN_RE).optional(),
          new: z.boolean().optional(),
          rooted: z.boolean().optional(),
          emulator: z.boolean().optional(),
          sim_changed_hours: z.number().nullable().optional(),
          app_attested: z.boolean().optional(),
        })
        .optional(),
      amount_kobo: lofKobo.optional(),
      currency: z.string().length(3).optional(),
      kyc_tier: z.number().int().min(0).max(3).optional(),
      channel: z.enum(["app", "web", "ussd", "pos", "agent", "api"]).optional(),
      beneficiary: z.object({ identifiers: lofIdents.optional(), new: z.boolean().optional(), added_minutes_ago: z.number().optional() }).optional(),
      account_age_days: z.number().int().min(0).optional(),
      nibss_watchlist: z.boolean().optional(),
      geo: z
        .object({ country: z.string().max(2).optional(), lat: z.number().optional(), lng: z.number().optional(), terminal_lat: z.number().nullable().optional(), terminal_lng: z.number().nullable().optional() })
        .optional(),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    ({ identifiers, beneficiary, device, ip, ...rest }) => {
      const body: Record<string, unknown> = { ...rest };
      if (identifiers) body.identifiers = identifiers.map(toToken);
      if (ip) body.ip = lofIp(ip);
      if (beneficiary) body.beneficiary = { ...beneficiary, ...(beneficiary.identifiers ? { identifiers: beneficiary.identifiers.map(toToken) } : {}) };
      if (device) {
        const { id, token, ...d } = device;
        body.device = { ...d, ...(token ? { token } : id ? { token: tokenize("device", id) } : {}) };
      }
      return lj.lofAssess(body, `assess:${rest.event_id}`);
    },
    false,
  );

  add(
    "lof_check",
    "LOF consortium check",
    "Look up identifiers and IPs in the LOF consortium of confirmed fraud reports. Returns masked hits with a category and a reporter count (who reported is never shown). Raw values are hashed locally. Needs the lof scope.",
    { identifiers: lofIdents.default([]), ips: z.array(z.string()).max(20).default([]) },
    read,
    ({ identifiers, ips }) => {
      if (!identifiers.length && !ips.length) throw new ApiError(0, "invalid", "Give at least one identifier or ip.");
      return lj.lofCheck({ identifiers: identifiers.map(toToken), ips: ips.map(lofIp) }, randomUUID());
    },
    false,
  );

  add(
    "lof_posture",
    "LOF posture",
    "Read the latest LOF posture run: score per framework (CBN, NIBSS, NDPA, PCI and others) and each rule as red, amber or green with remediation. The run is produced by `lj lof scan --send`. Needs the lof scope.",
    {},
    read,
    () => lj.lofPosture(),
    false,
  );

  add(
    "lof_report",
    "Report to the LOF consortium",
    "Report a confirmed bad actor (identifier or IP) to the LOF consortium. It enters a review queue and, once approved, other members see it as a hit. Only report what you have confirmed: this affects a real person. Raw values are hashed locally. Needs the lof scope.",
    {
      kind: z.enum(KINDS),
      value: z.string().min(1).max(300).optional(),
      token: z.string().regex(TOKEN_RE).optional(),
      category: z.enum(lofCategories),
      description: z.string().min(5).max(2000).describe("What happened, without personal data"),
      evidence_refs: z.array(z.string().max(200)).max(20).default([]),
      occurred_at: z.string().datetime().optional(),
      idempotency_key: z.string().min(8).max(100).optional(),
    },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    ({ kind, value, token, category, description, evidence_refs, occurred_at, idempotency_key }) => {
      const body: Record<string, unknown> = { kind, category, description, evidence_refs };
      if (occurred_at) body.occurred_at = occurred_at;
      if (kind === "ip") {
        if (value === undefined) throw new ApiError(0, "invalid", "An ip report needs value.");
        body.ip = lofIp(value);
      } else body.token = toToken({ kind, value, token }).token;
      return lj.lofReport(body, idempotency_key ?? randomUUID());
    },
    true,
  );

  // ---- LOF v2 (docs/lof/CONTRACT-v2.md). Needs the lof scope. Paths are under /api/v1/lof/.
  const loose = z.record(z.string(), z.unknown());
  const get = (path: string, query?: Record<string, string | number | undefined>) => lj.request("GET", `lof/${path}`, { query, retry: true });
  const post = (path: string, body: unknown) => lj.request("POST", `lof/${path}`, { body, retry: true });
  const write = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };

  add(
    "lof_screen",
    "Sanctions screening",
    "Screen a person or entity name against the US OFAC SDN and UN Security Council lists (and your own custom lists). Returns matches with a 0-100 score, the matched alias and programs. The name is sent to LOF (logged only as a keyed hash). Needs the lof scope.",
    {
      name: z.string().min(2).max(300),
      kind: z.enum(["person", "entity"]).default("person"),
      dob: z.string().regex(/^\d{4}(-\d{2}(-\d{2})?)?$/).optional().describe("Date of birth, YYYY or YYYY-MM-DD, improves match quality"),
      country: z.string().length(2).optional(),
      threshold: z.number().int().min(50).max(100).optional().describe("Minimum score to return, default 85"),
    },
    read,
    (a) => post("screen", a),
    false,
  );

  add(
    "lof_cases_list",
    "List LOF cases",
    "List fraud review cases that LOF opened for review or deny decisions, with status, assignee, SLA due time and resolution. Read-only.",
    {
      status: z.enum(["open", "assigned", "resolved"]).optional(),
      limit: z.number().int().min(1).max(200).default(50),
      offset: z.number().int().min(0).default(0),
    },
    read,
    ({ status, limit, offset }) => get("cases", { status, limit, offset }),
    false,
  );

  add(
    "lof_case_resolve",
    "Resolve a LOF case",
    "Resolve a case as confirmed_fraud, false_positive or escalated. confirmed_fraud and false_positive record the outcome that trains the engine; report_to_consortium also files a consortium report (staff reviewed). Only resolve after a human has reviewed the case. Needs the lof scope and an owner or admin key.",
    {
      case_id: z.number().int().positive(),
      resolution: z.enum(["confirmed_fraud", "false_positive", "escalated"]),
      note: z.string().min(3).max(2000).describe("Reviewer note, without personal data"),
      report_to_consortium: z.boolean().default(false),
      category: z.enum(lofCategories).optional().describe("Consortium category, needed with report_to_consortium"),
    },
    write,
    ({ case_id, ...body }) => {
      if (body.report_to_consortium && !body.category) throw new ApiError(0, "invalid", "report_to_consortium needs a category.");
      return lj.request("POST", `lof/cases/${case_id}/resolve`, { body });
    },
    true,
  );

  add(
    "lof_bot_classify",
    "Classify a request as human or bot",
    "Classify one request without a challenge: returns bot_score 0-100, a verdict (human, likely_human, suspicious, bot, ai_agent, verified_bot) and reasons, including rotation and credential-stuffing signals and the Prism consistency score. IPs are canonicalised locally. Needs the lof scope.",
    {
      ip: z.string(),
      user_agent: z.string().max(1000),
      headers: z.record(z.string(), z.string()).default({}).describe("Request headers in received order and casing"),
      signals: loose.optional().describe("Browser signals (a prism/1 object) when you have them"),
      path: z.string().max(500).optional(),
      account_ref: z.string().max(120).optional().describe("Opaque account id, not a phone number"),
      login_failed: z.boolean().optional(),
    },
    read,
    ({ ip, ...rest }) => post("bot/classify", { ip: lofIp(ip), ...rest }),
    false,
  );

  add(
    "lof_net_lookup",
    "IP intelligence lookup",
    "Look up up to 100 IPs: ASN, country, datacenter, Tor, suspected proxy, bogon, consortium hits, a 0-100 risk and the reasons. IPs are canonicalised locally. Needs the lof scope. Read-only.",
    { ips: z.array(z.string()).min(1).max(100) },
    read,
    ({ ips }) => post("net/lookup", { ips: ips.map(lofIp) }),
    false,
  );

  add(
    "lof_net_graph",
    "Network map around an account, IP or device",
    "Return the relationship graph (accounts, IPs, ASNs, devices, prefixes with masked labels and risk) seen in the last N hours around one anchor. Give one of account_ref, ip or device. Needs the lof scope. Read-only.",
    {
      account_ref: z.string().max(120).optional(),
      ip: z.string().optional(),
      device: z.string().regex(TOKEN_RE).optional().describe("A lofh1_ device token"),
      hours: z.number().int().min(1).max(168).default(24),
    },
    read,
    ({ account_ref, ip, device, hours }) => {
      if ([account_ref, ip, device].filter((x) => x !== undefined).length !== 1) throw new ApiError(0, "invalid", "Give exactly one of account_ref, ip or device.");
      return get("net/graph", { account_ref, ip: ip ? lofIp(ip) : undefined, device, hours });
    },
    false,
  );

  add(
    "lof_edge_overview",
    "Domain, certificate and HTTP posture overview",
    "Overview of monitored domains: certificate expiry, TLS, security headers, DNS integrity and look-alike certificate findings as red, amber or green. Needs the lof scope. Read-only.",
    {},
    read,
    () => get("edge/overview"),
    false,
  );

  add(
    "lof_ai_inspect",
    "LLM firewall: inspect text",
    "Check text going into (input) or coming out of (output) an AI feature for prompt injection, jailbreaks, hidden instructions, exfiltration links, and leaked PII or secrets. Returns allow, flag or block with findings. The text is sent to LOF. Needs the lof scope.",
    {
      direction: z.enum(["input", "output"]),
      text: z.string().min(1).max(50_000),
      context: z.object({ tools: z.array(z.string().max(100)).max(50).optional(), user_ref: z.string().max(120).optional() }).optional(),
    },
    read,
    (a) => post("ai/inspect", a),
    false,
  );

  add(
    "lof_ai_tool_guard",
    "LLM firewall: guard a tool call",
    "Ask whether an AI agent may run a tool call (amount caps, allowlisted tools, step-up needed). Returns allow or deny with reasons. Needs the lof scope.",
    {
      tool: z.string().min(1).max(100),
      args: loose.default({}),
      user_ref: z.string().min(1).max(120),
      policy: loose.optional(),
    },
    read,
    (a) => post("ai/tool-guard", a),
    false,
  );

  add(
    "lof_audit_verify",
    "Verify the audit log chain",
    "Ask LOF to recompute the tamper-evident audit hash chain: returns ok, the head sequence and hash, and the first bad sequence if the chain was altered. Needs the lof scope. Read-only.",
    {},
    read,
    () => get("audit/verify"),
    false,
  );

  add(
    "lof_rules_test",
    "Test a custom rule",
    "Preview what a custom rule would do to a sample assess request without saving it. Rule: {when: JSONLogic using var, ==, !=, >, >=, <, <=, and, or, !, in, between; then: {decision?: step_up|review|deny, signal?: {code, layer, weight}}}. Needs the lof scope. Read-only.",
    { rule: loose, request: loose },
    read,
    (a) => post("rules/test", a),
    false,
  );

  const banKinds = ["ip", "cidr", "country", "asn", "device", "account", "identifier", "user_agent", "ja3", "indicator"] as const;
  add(
    "lof_wall_bans",
    "List bans",
    "List active bans across every dimension (ip, cidr, country, asn, device, account, identifier, user_agent) with action, reason, source, expiry and hit counts. Needs the lof scope. Read-only.",
    { kind: z.enum(banKinds).optional(), limit: z.number().int().min(1).max(500).default(100) },
    read,
    ({ kind, limit }) => get("net/bans", { kind, limit }),
    false,
  );

  add(
    "lof_wall_ban",
    "Add a ban",
    "Ban an IP, CIDR, country, ASN, device token, account, identifier, user agent or indicator. This changes live traffic decisions for the whole app (or the given routes): confirm with the user first. A device or identifier value that is not already a lofh1_ token is hashed locally (give identifier_kind for identifiers). Allow-listed entries always win. Needs the lof scope and an owner or admin key.",
    {
      kind: z.enum(banKinds),
      value: z.string().min(1).max(300),
      identifier_kind: z.enum(KINDS).optional().describe("For kind=identifier with a raw value: bvn, nin, phone, email or account"),
      action: z.enum(["block", "challenge", "step_up", "review"]).default("block"),
      reason: z.string().min(3).max(500),
      expires_in_hours: z.number().int().min(1).max(8760).optional().describe("Omit for a permanent ban"),
      route_ids: z.array(z.number().int().positive()).max(50).optional().describe("Limit to these routes; omit for the whole app"),
    },
    write,
    ({ kind, value, identifier_kind, action, reason, expires_in_hours, route_ids }) => {
      let v = value;
      if (kind === "ip") v = lofIp(value);
      else if (kind === "device" && !TOKEN_RE.test(value)) v = tokenize("device", value);
      else if (kind === "identifier" && !TOKEN_RE.test(value)) {
        if (!identifier_kind) throw new ApiError(0, "invalid", "A raw identifier needs identifier_kind (or pass a lofh1_ token).");
        v = tokenize(identifier_kind, value);
      }
      const body: Record<string, unknown> = { kind, value: v, action, reason, source: "manual" };
      if (expires_in_hours) body.expires_at = new Date(Date.now() + expires_in_hours * 3_600_000).toISOString();
      if (route_ids) body.scope = { route_ids };
      return post("net/bans", body);
    },
    true,
  );

  // Local only: nothing leaves this machine and no secret value is ever returned.
  add(
    "lof_secret_scan",
    "Find leaked secrets in a local folder",
    "Scan a directory on this machine for leaked credentials (cloud keys, payment and API keys, tokens, private keys, database URLs, hard-coded passwords). Returns type, file, line and a masked preview only; secret values are never shown or sent anywhere. Skips node_modules, .git, build output, binaries and files over 1 MB.",
    {
      path: z.string().min(1).describe("Directory to scan, for example the project root"),
      max_findings: z.number().int().min(1).max(1000).default(200),
      include_tests: z.boolean().default(true).describe("Set false to skip test and fixture folders"),
    },
    { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async ({ path, max_findings, include_tests }) => scanSecrets(path, { maxFindings: max_findings, includeTests: include_tests }),
    false,
  );

  return names;
}
