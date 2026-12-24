#!/usr/bin/env node
"use strict";
/**
 * linearjeph prophecy scan [dir] [--send] [--json] [--out file]
 * linearjeph <product> ... is the same as `lj <product> ...` (see lj.cjs).
 * linearjeph prophecy import <events|customers> <file.csv|file.json>
 * linearjeph prophecy oracle <tool> [--input file.json|-] [--save] [--json]
 * linearjeph prophecy oracle tools [--json]
 * Keys: LINEARJEPH_INGEST_KEY (scan --send), LINEARJEPH_SECRET_KEY (import, oracle). Endpoint: LINEARJEPH_ENDPOINT.
 */
const fs = require("node:fs");
const path = require("node:path");
const prophecy = require("../prophecy.cjs");

const USAGE = `usage:
  linearjeph prophecy scan [dir] [--send] [--json] [--out file]
  linearjeph prophecy import <events|customers> <file.csv|file.json>
  linearjeph prophecy oracle <tool> [--input file.json|-] [--save] [--json]
                                                                     run an Oracle tool; plain words, --json for all of it
  linearjeph prophecy oracle tools [--json]                          list the Oracle tools (no key needed)
  linearjeph <fix|shield|ops|models|agents|comply|email|api|login|logout|whoami> ...   same as the lj command (lj --help)
env: LINEARJEPH_INGEST_KEY (scan --send), LINEARJEPH_SECRET_KEY (import, oracle), LINEARJEPH_ENDPOINT (default https://linearjeph.cc)`;

/** RFC 4180 CSV -> array of objects keyed by the header row. */
function parseCsv(text) {
  const rows = []; let row = [], cell = "", q = false;
  text = text.replace(/^﻿/, "");
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cell); cell = ""; if (row.some((x) => x !== "")) rows.push(row); row = []; }
    else cell += c;
  }
  row.push(cell); if (row.some((x) => x !== "")) rows.push(row);
  const head = (rows.shift() || []).map((h) => h.trim());
  return rows.map((r) => { const o = {}; head.forEach((h, i) => { if (h && r[i] !== undefined && r[i] !== "") o[h] = r[i]; }); return o; });
}
function loadRows(file, kind) {
  const text = fs.readFileSync(file, "utf8");
  if (/\.csv$/i.test(file)) return parseCsv(text);
  const j = JSON.parse(text);
  return Array.isArray(j) ? j : j[kind] || j.rows || [];
}

async function readInput(source) {
  let text;
  if (source === "-") { const chunks = []; for await (const c of process.stdin) chunks.push(Buffer.from(c)); text = Buffer.concat(chunks).toString("utf8"); }
  else text = fs.readFileSync(source, "utf8");
  // The parser's own message quotes the input, which may hold personal details: never pass it on.
  try { return JSON.parse(text.replace(/^\uFEFF/, "")); } catch (_) { throw new Error("the input is not valid JSON"); }
}

/** The plain-language block of a result; unknown fields are ignored. */
function plainText(r) {
  const p = r.plain || {};
  const parts = [["What this is", p.what || r.summary], ["What it means for you", p.means], ["What to do next", p.next], ["How far to trust it", p.trust || r.note]]
    .filter(([, v]) => v).map(([k, v]) => `${k}\n  ${v}`);
  const words = (Array.isArray(p.words) ? p.words : []).filter((w) => w && w.term).map((w) => `  ${w.term}: ${w.meaning}`);
  if (words.length) parts.push("Words used\n" + words.join("\n"));
  return parts.length ? [r.title, ...parts].filter(Boolean).join("\n\n") : JSON.stringify(r, null, 2);
}

/** prophecy oracle ... ; `rest` is everything after "oracle". */
async function oracleCommand(rest) {
  let source = null, save = false, json = false, tool = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--input") source = rest[++i] || "";
    else if (a.startsWith("--input=")) source = a.slice(8);
    else if (a === "--save") save = true;
    else if (a === "--json") json = true;
    else if (!a.startsWith("--") && tool === null) tool = a;
    else { console.error(USAGE); return 2; } // never echo the argument: it may be pasted input
  }
  if (!tool || source === "") { console.error(USAGE); return 2; }
  if (tool === "tools") {
    const c = await prophecy.oracleTools();
    console.log(json ? JSON.stringify(c, null, 2) : c.tools.map((t) => `${t.key.padEnd(26)} ${t.basis.padEnd(10)} ${t.title}`).join("\n"));
    return 0;
  }
  const input = source === null ? {} : await readInput(source);
  const r = await prophecy.oracle(tool, input, { save });
  console.log(json || !r ? JSON.stringify(r, null, 2) : plainText(r));
  if (!json && r && r.save_note) console.error(r.save_note);
  return 0;
}

const LJ_COMMANDS = new Set(["fix", "shield", "ops", "models", "agents", "comply", "email", "api", "login", "logout", "whoami"]);

async function main(argv) {
  if (argv.length && !argv[0].startsWith("-") && LJ_COMMANDS.has(argv[0])) return require("./lj.cjs").main(argv);
  if (argv[0] === "prophecy" && argv[1] === "oracle") { prophecy.init({ handlers: false }); return oracleCommand(argv.slice(2)); }
  const args = argv.filter((a) => !a.startsWith("--")), flag = (n) => argv.includes("--" + n);
  if (args[0] !== "prophecy" || !["scan", "import"].includes(args[1])) { console.error(USAGE); return 2; }
  prophecy.init({ debug: false, handlers: false });
  if (args[1] === "scan") {
    const dir = args[2] || ".";
    const t0 = Date.now();
    const m = prophecy.scan(dir);
    const oi = argv.indexOf("--out");
    if (oi >= 0 && argv[oi + 1]) fs.writeFileSync(argv[oi + 1], JSON.stringify(m, null, 2));
    if (flag("json")) console.log(JSON.stringify(m, null, 2));
    console.error(`scanned ${path.resolve(dir)} in ${Date.now() - t0} ms: ${m.loc} lines, ${m.routes.length} routes, ${m.dependencies.length} dependencies, ` +
      `${m.features.length} features, ${m.integrations.length} integrations, ${m.security.secrets_suspected} suspected secrets (counted, never sent)`);
    if (flag("send")) {
      const ok = await prophecy.sendManifest(m);
      console.error(ok ? "manifest sent" : "manifest NOT sent (check LINEARJEPH_INGEST_KEY and the endpoint)");
      return ok ? 0 : 1;
    }
    return 0;
  }
  const kind = args[2], file = args[3];
  if (!["events", "customers"].includes(kind) || !file) { console.error(USAGE); return 2; }
  const rows = loadRows(file, kind);
  const r = await prophecy.importHistory(kind, rows, { onProgress: (p) => console.error(`imported ${p.done}/${p.total} (accepted ${p.accepted}, rejected ${p.rejected})`) });
  console.error(`done: ${r.accepted} accepted, ${r.rejected} rejected`);
  for (const e of r.errors) console.error("  " + JSON.stringify(e));
  return r.rejected && !r.accepted ? 1 : 0;
}
if (require.main === module) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { console.error("error: " + (e && e.message)); process.exitCode = 1; });
}
module.exports = { parseCsv, main };
