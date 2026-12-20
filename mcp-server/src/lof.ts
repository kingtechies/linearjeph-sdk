/** LOF identifier tokens (docs/lof/CONTRACT.md section 2). Raw BVN, NIN, phone, email and account numbers are tokenised here so they never reach the network. */
import { createHash } from "node:crypto";
import { isIP, isIPv4, isIPv6 } from "node:net";

export const KINDS = ["bvn", "nin", "phone", "email", "account", "device", "ip"] as const;
export type Kind = (typeof KINDS)[number];
export const TOKEN_RE = /^lofh1_[0-9a-f]{64}$/;

export class LofInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LofInputError";
  }
}

export function canonIp(input: string): string | null {
  const s = input.trim();
  if (isIPv4(s)) {
    const parts = s.split(".");
    return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255) ? s : null;
  }
  if (s.includes("%") || !isIPv6(s) || isIP(s) !== 6) return null;
  let str = s.toLowerCase();
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(str);
  if (m) {
    const p = m[2]!.split(".").map(Number);
    if (p.some((n) => n > 255)) return null;
    str = m[1]! + (((p[0]! << 8) | p[1]!).toString(16)) + ":" + (((p[2]! << 8) | p[3]!).toString(16));
  }
  let groups: string[];
  const idx = str.indexOf("::");
  if (idx >= 0) {
    const head = str.slice(0, idx) ? str.slice(0, idx).split(":") : [];
    const tail = str.slice(idx + 2) ? str.slice(idx + 2).split(":") : [];
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = [...head, ...Array<string>(fill).fill("0"), ...tail];
  } else groups = str.split(":");
  if (groups.length !== 8) return null;
  groups = groups.map((g) => parseInt(g, 16).toString(16));
  let bestAt = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== "0") {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > bestLen) {
      bestAt = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestLen < 2) return groups.join(":");
  return groups.slice(0, bestAt).join(":") + "::" + groups.slice(bestAt + bestLen).join(":");
}

export function normalize(kind: Kind, value: string): string {
  const invalid = () => new LofInputError(`not a valid ${kind}`);
  switch (kind) {
    case "bvn":
    case "nin": {
      const d = value.replace(/\D/g, "");
      if (d.length !== 11) throw invalid();
      return d;
    }
    case "phone": {
      let d = value.replace(/\D/g, "");
      if (d.length === 11 && d[0] === "0") d = "234" + d.slice(1);
      else if (d.length === 10 && /^[789]/.test(d)) d = "234" + d;
      if (!/^234\d{10}$/.test(d)) throw invalid();
      return d;
    }
    case "email": {
      const s = value.trim().toLowerCase();
      if (/\s/.test(s) || s.split("@").length !== 2) throw invalid();
      const [rawLocal, rawDomain] = s.split("@") as [string, string];
      let local = rawLocal.split("+")[0]!;
      let domain = rawDomain;
      if (domain === "googlemail.com") domain = "gmail.com";
      if (domain === "gmail.com") local = local.replace(/\./g, "");
      if (!local || !domain.includes(".") || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) throw invalid();
      return `${local}@${domain}`;
    }
    case "account": {
      const m = /^(\d{3}|\d{6})[:/-](\d{10})$/.exec(value.trim());
      if (!m) throw invalid();
      return `${m[1]!.padStart(6, "0")}:${m[2]}`;
    }
    case "device": {
      const s = value.trim();
      if (s.length < 1 || s.length > 256) throw invalid();
      return s;
    }
    case "ip": {
      const ip = canonIp(value);
      if (!ip) throw invalid();
      return ip;
    }
  }
}

export function tokenize(kind: Kind, value: string): string {
  return "lofh1_" + createHash("sha256").update(`lof:v1:${kind}:${normalize(kind, value)}`).digest("hex");
}

export interface IdentifierInput {
  kind: Kind;
  value?: string;
  token?: string;
}

/** {kind, token} passes through after a format check; {kind, value} is tokenised locally. */
export function toToken(i: IdentifierInput): { kind: Kind; token: string } {
  if (i.token !== undefined) {
    if (!TOKEN_RE.test(i.token)) throw new LofInputError("token must be a lofh1_ token");
    return { kind: i.kind, token: i.token };
  }
  if (i.value === undefined) throw new LofInputError("identifier needs a token or a value");
  return { kind: i.kind, token: tokenize(i.kind, i.value) };
}
