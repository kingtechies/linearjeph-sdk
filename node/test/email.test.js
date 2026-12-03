const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { Client, ApiError, attachment } = require("../products.cjs");

const KEY = "ljk_" + "test1234_" + "x".repeat(32);
const BIN = path.join(__dirname, "..", "bin", "lj.cjs");
const A = "/api/v1/email/";

function fake(routes) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      const u = new URL(req.url, "http://x");
      calls.push({ method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), headers: req.headers, body: b ? JSON.parse(b) : undefined });
      let r = routes[`${req.method} ${u.pathname}`];
      if (typeof r === "function") r = r();
      if (r === undefined) r = [404, { error: { code: "not_found", message: "Not found." } }];
      const [code, body] = Array.isArray(r) && typeof r[0] === "number" ? r : [200, r];
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    });
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r({ srv, calls, url: `http://127.0.0.1:${srv.address().port}` })));
}
function runCli(args, env) {
  return new Promise((resolve) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "lj-email-"));
    const p = spawn(process.execPath, [BIN, ...args], { env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: home, LJ_API_KEY: KEY, ...env } });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => resolve({ code, out, err }));
    p.stdin.end();
  });
}
const tmp = (name, data) => { const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "lj-att-")), name); fs.writeFileSync(f, data); return f; };

test("email.send builds the body, encodes attachments and sends the Idempotency-Key header", async () => {
  const f = await fake({ [`POST ${A}send`]: { id: "m1", status: "queued" } });
  try {
    const c = new Client({ apiKey: KEY, baseUrl: f.url });
    const file = tmp("report.txt", "hello");
    const r = await c.email.send({ from: "Acme <hi@acme.com>", to: ["a@x.com", "b@x.com"], cc: "c@x.com", replyTo: "r@acme.com", subject: "Hi", html: "<p>x</p>", text: "x",
      headers: { "X-A": "1" }, tags: [{ name: "k", value: "v" }], idempotencyKey: "order-42",
      attachments: [file, { filename: "raw.bin", content: Buffer.from([0, 1]) }, { filename: "done.txt", content: "ZG9uZQ==" }] });
    assert.deepEqual(r, { id: "m1", status: "queued" });
    const call = f.calls[0];
    assert.equal(call.headers["idempotency-key"], "order-42");
    assert.equal(call.headers.authorization, "Bearer " + KEY);
    const b = call.body;
    assert.equal(b.from, "Acme <hi@acme.com>"); assert.deepEqual(b.to, ["a@x.com", "b@x.com"]); assert.equal(b.cc, "c@x.com"); assert.equal(b.reply_to, "r@acme.com");
    assert.equal(b.attachments[0].filename, "report.txt"); assert.equal(Buffer.from(b.attachments[0].content, "base64").toString(), "hello");
    assert.equal(b.attachments[0].content_type, "text/plain");
    assert.deepEqual([...Buffer.from(b.attachments[1].content, "base64")], [0, 1]); assert.equal(b.attachments[2].content, "ZG9uZQ==");
    assert.ok(!("bcc" in b));
    await c.email.send({ from: "a@acme.com", to: "b@x.com", subject: "s", text: "t" });
    assert.ok(!("idempotency-key" in f.calls[1].headers));
    assert.equal(attachment(Buffer.from("x"), "a.txt").content, "eA==");
    assert.throws(() => attachment(Buffer.from("x")), /filename/);
  } finally { f.srv.close(); }
});

test("email send errors, domains, messages and usage", async () => {
  const f = await fake({
    [`POST ${A}send`]: [422, { error: { code: "domain_not_verified", message: "Verify acme.com first." } }],
    [`GET ${A}domains`]: { results: [{ id: 1, name: "acme.com" }] },
    [`POST ${A}domains`]: { id: 2, name: "x.com", records: [] },
    [`GET ${A}domains/2`]: { id: 2 },
    [`POST ${A}domains/2/verify`]: { id: 2, status: "verified" },
    [`POST ${A}domains/2/auto-dns`]: { id: 2 },
    [`DELETE ${A}domains/2`]: { ok: true },
    [`GET ${A}messages`]: { results: [] },
    [`GET ${A}messages/m1`]: { id: "m1" },
    [`GET ${A}usage`]: { plan: "starter" },
  });
  try {
    const c = new Client({ apiKey: KEY, baseUrl: f.url });
    await assert.rejects(c.email.send({ from: "a@acme.com", to: "b@x.com", subject: "s", text: "t" }), (e) => e instanceof ApiError && e.status === 422 && e.code === "domain_not_verified");
    assert.equal((await c.email.domains.list()).results[0].name, "acme.com");
    assert.equal((await c.email.domains.create("x.com")).id, 2);
    await c.email.domains.get(2);
    assert.equal((await c.email.domains.verify(2)).status, "verified");
    await c.email.domains.autoDns(2); await c.email.domains.delete(2);
    await c.email.messages.list({ status: "bounced", limit: 5, offset: 10 }); await c.email.messages.get("m1");
    assert.equal((await c.email.usage()).plan, "starter");
    assert.deepEqual(f.calls[2].body, { name: "x.com" });
    assert.deepEqual(f.calls[7].query, { status: "bounced", limit: "5", offset: "10" });
  } finally { f.srv.close(); }
});

test("lj email send: exit codes and arguments", async () => {
  let send = [200, { id: "m1", status: "queued" }];
  const f = await fake({ [`POST ${A}send`]: () => send });
  const env = { LJ_BASE_URL: f.url };
  const base = ["email", "send", "--from", "a@acme.com", "--to", "b@x.com", "--subject", "s"];
  try {
    const page = tmp("p.html", "<b>hi</b>"), att = tmp("a.txt", "x");
    let r = await runCli(["email", "send", "--from", "a@acme.com", "--to", "b@x.com", "--to", "c@x.com,d@x.com", "--cc", "e@x.com", "--bcc", "f@x.com", "--subject", "Hi",
      "--html-file", page, "--reply-to", "r@acme.com", "--attach", att, "--idempotency-key", "k1", "--json"], env);
    assert.equal(r.code, 0, r.err); assert.equal(JSON.parse(r.out).id, "m1");
    const c = f.calls[0];
    assert.equal(c.headers["idempotency-key"], "k1");
    assert.deepEqual(c.body.to, ["b@x.com", "c@x.com", "d@x.com"]); assert.equal(c.body.html, "<b>hi</b>");
    assert.deepEqual(c.body.cc, ["e@x.com"]); assert.deepEqual(c.body.bcc, ["f@x.com"]); assert.equal(c.body.attachments[0].filename, "a.txt");
    send = [402, { error: { code: "limit_reached", message: "Monthly limit reached." } }];
    r = await runCli([...base, "--text", "t"], env); assert.equal(r.code, 1); assert.match(r.err, /limit_reached/);
    send = [502, { error: { code: "upstream_error", message: "Try again." } }];
    r = await runCli([...base, "--text", "t"], env); assert.equal(r.code, 2);
    send = [401, { error: { code: "unauthorized", message: "Bad key." } }];
    r = await runCli([...base, "--text", "t"], env); assert.equal(r.code, 2);
    r = await runCli(base, env); assert.equal(r.code, 2);
    r = await runCli([...base, "--html-file", path.join(os.tmpdir(), "nope-missing.html")], env); assert.equal(r.code, 2);
    r = await runCli([...base, "--text", "t", "--attach", path.join(os.tmpdir(), "nope-missing")], env); assert.equal(r.code, 2);
    r = await runCli(["email", "--help"], {}); assert.equal(r.code, 0); assert.match(r.out, /lj email/);
  } finally { f.srv.close(); }
});

test("lj email domains, messages and usage", async () => {
  const f = await fake({
    [`GET ${A}domains`]: { results: [{ id: 1, name: "acme.com", status: "verified" }] },
    [`POST ${A}domains`]: { id: 2, name: "x.com", status: "pending", records: [{ type: "TXT", name: "x", value: "v", status: "pending" }] },
    [`POST ${A}domains/2/verify`]: { id: 2, name: "x.com", status: "verified" },
    [`POST ${A}domains/2/auto-dns`]: { id: 2, name: "x.com", status: "pending" },
    [`DELETE ${A}domains/2`]: { ok: true },
    [`GET ${A}messages`]: { results: [{ id: "m1", status: "sent", subject: "Hi" }] },
    [`GET ${A}usage`]: { plan: "starter", emails: { used: 3, limit: 25000, period_end: "2026-12-31" }, domains: { used: 1, limit: 2 }, suspended: false, reason: "" },
  });
  const env = { LJ_BASE_URL: f.url };
  try {
    let r = await runCli(["email", "domains"], env); assert.equal(r.code, 0); assert.match(r.out, /acme\.com/);
    r = await runCli(["email", "domains", "add", "x.com"], env); assert.equal(r.code, 0); assert.match(r.out, /TXT/);
    assert.equal((await runCli(["email", "domains", "verify", "2"], env)).code, 0);
    assert.equal((await runCli(["email", "domains", "dns", "2"], env)).code, 0);
    r = await runCli(["email", "domains", "rm", "2"], env); assert.equal(r.code, 0); assert.match(r.out, /deleted/);
    assert.equal((await runCli(["email", "domains", "verify"], env)).code, 2);
    r = await runCli(["email", "messages", "--status", "sent", "--limit", "5"], env); assert.equal(r.code, 0); assert.match(r.out, /Hi/);
    assert.deepEqual(f.calls[f.calls.length - 1].query, { status: "sent", limit: "5" });
    r = await runCli(["email", "usage"], env); assert.equal(r.code, 0); assert.match(r.out, /25000/); assert.match(r.out, /starter/);
  } finally { f.srv.close(); }
});
