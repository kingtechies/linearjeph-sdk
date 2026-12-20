/**
 * Local secret scanner for the lof_secret_scan tool. Walks a directory and reports where credentials appear.
 * It NEVER returns a secret value: each finding has a type, a relative file, a line number and a masked preview
 * (first 4 characters then asterisks, never more than 4 characters of the value). Nothing is sent over the network.
 * Patterns are ported from packages/sdk-node/lof-scan.cjs (SECRET_RES) with names, plus a few common providers and a
 * high-entropy generic assignment rule.
 */
import { lstatSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";

export const MAX_FILES = 20_000;
export const MAX_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set([
  "node_modules", ".git", "vendor", "venv", ".venv", "env", "dist", "build", "__pycache__", ".next", ".nuxt", ".svelte-kit", "target", "coverage", ".tox",
  ".cache", "site-packages", ".idea", ".vscode", ".gradle", "Pods", "bower_components", ".terraform", ".mypy_cache", ".pytest_cache", ".turbo", "out",
  ".dart_tool", ".pub-cache",
]);
const LOCKFILES = new Set(["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "Pipfile.lock", "uv.lock", "go.sum", "composer.lock", "Gemfile.lock"]);
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|bz2|xz|7z|rar|woff2?|ttf|otf|eot|mp[34]|mov|avi|wasm|so|dll|exe|bin|class|jar|pyc|o|a|dylib|sqlite3?|db|map)$/i;

export interface SecretRule {
  type: string;
  re: RegExp;
  severity: "high" | "medium";
}

export const SECRET_RULES: SecretRule[] = [
  { type: "aws_access_key_id", re: /\bAKIA[0-9A-Z]{16}\b/g, severity: "high" },
  { type: "stripe_live_secret_key", re: /\bsk_live_[0-9A-Za-z]{16,}/g, severity: "high" },
  { type: "stripe_live_restricted_key", re: /\brk_live_[0-9A-Za-z]{16,}/g, severity: "high" },
  { type: "github_token", re: /\bgh[pousr]_[A-Za-z0-9]{30,}/g, severity: "high" },
  { type: "github_fine_grained_token", re: /\bgithub_pat_[A-Za-z0-9_]{40,}/g, severity: "high" },
  { type: "private_key_block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, severity: "high" },
  { type: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, severity: "high" },
  { type: "slack_webhook", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, severity: "medium" },
  { type: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}/g, severity: "high" },
  { type: "linearjeph_api_key", re: /\bljk_[a-z0-9]{8}_[A-Za-z0-9_-]{20,}/g, severity: "high" },
  { type: "linearjeph_product_key", re: /\bljp_sk_[A-Za-z0-9_-]{20,}/g, severity: "high" },
  { type: "flutterwave_secret_key", re: /\bFLWSECK-[0-9a-f]{20,}/g, severity: "high" },
  { type: "anthropic_api_key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, severity: "high" },
  { type: "openai_api_key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g, severity: "high" },
  { type: "sendgrid_api_key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, severity: "high" },
  { type: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, severity: "medium" },
  { type: "database_url_with_password", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/'"]+:[^\s@/'"]{4,}@[^\s'"]+/g, severity: "high" },
];

const GENERIC =
  /\b([A-Za-z0-9_.-]*(?:secret|passwd|password|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*["']([^"'\s]{16,})["']/gi;
const PLACEHOLDER = /(example|placeholder|changeme|change_me|your[_-]|xxxx|\*{4}|<[^>]+>|\$\{|\{\{|process\.env|getenv|dummy|sample|test|fake|redacted)/i;

function entropy(s: string): number {
  const f = new Map<string, number>();
  for (const c of s) f.set(c, (f.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** First 4 characters then asterisks. Never reveals more than 4 characters. */
export function maskSecret(value: string): string {
  return value.slice(0, Math.min(4, Math.max(0, value.length - 8))) + "****";
}

export interface SecretFinding {
  type: string;
  severity: "high" | "medium";
  file: string;
  line: number;
  masked: string;
  in_test_path: boolean;
}
export interface SecretScanResult {
  root: string;
  files_scanned: number;
  truncated: boolean;
  total_findings: number;
  findings: SecretFinding[];
  by_type: Record<string, number>;
  note: string;
}

const isTestPath = (rel: string) => /(^|\/)(tests?|__tests__|spec|specs|e2e|mocks?|__mocks__|fixtures?)(\/|$)|\.(test|spec)\.[a-z]+$|_test\.(go|py)$/i.test(rel);

function walk(root: string): { files: string[]; truncated: boolean } {
  const files: string[] = [];
  let truncated = false;
  const rec = (dir: string) => {
    let ents;
    try {
      ents = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    ents.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const e of ents) {
      if (files.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      if (e.isSymbolicLink()) continue;
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) rec(full);
      } else if (e.isFile()) files.push(full);
    }
  };
  rec(root);
  return { files, truncated };
}

/** Scan a directory. Throws if the path is not an existing directory. */
export function scanSecrets(dir: string, opts: { maxFindings?: number; includeTests?: boolean } = {}): SecretScanResult {
  const root = resolve(dir);
  let real: string;
  try {
    real = realpathSync(root);
    if (!statSync(real).isDirectory()) throw new Error();
  } catch {
    throw new Error("path must be an existing directory");
  }
  const maxFindings = Math.min(opts.maxFindings ?? 200, 1000);
  const { files, truncated } = walk(real);
  const findings: SecretFinding[] = [];
  const byType: Record<string, number> = {};
  let total = 0;
  let scanned = 0;
  for (const file of files) {
    const name = basename(file);
    if (LOCKFILES.has(name) || BINARY_EXT.test(name) || /\.min\.(js|css)$/.test(name)) continue;
    let text: string;
    try {
      const st = lstatSync(file);
      if (!st.isFile() || st.size > MAX_BYTES) continue;
      const buf = readFileSync(file);
      if (buf.includes(0)) continue;
      text = buf.toString("utf8");
    } catch {
      continue;
    }
    scanned++;
    const rel = relative(real, file).split("\\").join("/");
    const testPath = isTestPath(rel);
    if (testPath && opts.includeTests === false) continue;
    const lines = text.split(/\r?\n/);
    const seen = new Set<string>();
    const add = (type: string, severity: "high" | "medium", line: number, value: string) => {
      const key = `${line}:${value}`;
      if (seen.has(key)) return;
      seen.add(key);
      total++;
      byType[type] = (byType[type] ?? 0) + 1;
      if (findings.length < maxFindings) findings.push({ type, severity, file: rel, line, masked: maskSecret(value), in_test_path: testPath });
    };
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i]!;
      if (ln.length > 2000) continue;
      for (const rule of SECRET_RULES) {
        rule.re.lastIndex = 0;
        for (const m of ln.matchAll(rule.re)) add(rule.type, rule.severity, i + 1, m[0]);
      }
      GENERIC.lastIndex = 0;
      for (const m of ln.matchAll(GENERIC)) {
        const v = m[2]!;
        if (PLACEHOLDER.test(v) || entropy(v) < 3.3) continue;
        add("hardcoded_credential", "medium", i + 1, v);
      }
    }
  }
  return {
    root: basename(real),
    files_scanned: scanned,
    truncated,
    total_findings: total,
    findings,
    by_type: byType,
    note:
      "Values are never shown. Rotate any real credential listed here, remove it from the code and from git history, and load it from environment variables or a secrets manager.",
  };
}
