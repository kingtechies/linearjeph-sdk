const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { Client, ApiError, ApprovalPending, approvalPending } = require("../products.cjs");

const KEY = "ljk_" + "test1234_" + "x".repeat(32);
const BIN = path.join(__dirname, "..", "bin", "lj.cjs");
const A = "/api/v1/cards";
const CARD = { id: 7, label: "Team", number_masked: "LJ •••• •••• •••• 6610", last4: "6610", exp: "05/31", status: "active", balance: "42.00", currency: "USD", monthly_spent: "5.00", monthly_limit: null };

function fake(routes) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      const u = new URL(req.url, "http://x");
      calls.push({ method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), headers: req.headers, body: b ? JSON.parse(b) : undefined });
      let r = routes[`${req.method} ${u.pathname}`];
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
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "lj-cards-"));
    const p = spawn(process.execPath, [BIN, ...args], { env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: home, LJ_API_KEY: KEY, ...env } });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => resolve({ code, out, err }));
    p.stdin.end();
  });
}

test("cards.list accepts both shapes, get and transactions send query", async () => {
  const f = await fake({ [`GET ${A}`]: [200, [CARD]], [`GET ${A}/7`]: CARD, [`GET ${A}/7/transactions`]: { results: [{ id: 1, amount: "-3.00" }] } });
  try {
    const c = new Client({ apiKey: KEY, baseUrl: f.url });
    assert.deepEqual(await c.cards.list(), { results: [CARD] });
    assert.equal((await c.cards.get(7)).last4, "6610");
    assert.equal((await c.cards.transactions(7, 5, 10)).results[0].id, 1);
    assert.deepEqual(f.calls[2].query, { limit: "5", offset: "10" });
    assert.equal(f.calls[0].headers.authorization, "Bearer " + KEY);
    await assert.rejects(() => c.cards.get("../x"), ApiError);
  } finally { f.srv.close(); }
});

test("cards has no write operations", () => {
  const c = new Client({ apiKey: KEY });
  for (const k of ["create", "fund", "close", "reveal", "topup", "freeze", "claim", "members", "regenerateLjv"]) assert.equal(c.cards[k], undefined);
});

test("cards.pay adds pay_with and ljcard_id and types the 202", async () => {
  const f = await fake({ "POST /api/v1/market/order": [201, { id: 9, status: "paid" }], "POST /api/v1/market/approve": [202, { status: "approval_pending", approval: 31 }], "POST /api/v1/market/bare": [202, {}] });
  try {
    const c = new Client({ apiKey: KEY, baseUrl: f.url });
    assert.deepEqual(await c.cards.pay("market/order", { sku: "x" }, 7), { id: 9, status: "paid" });
    assert.deepEqual(f.calls[0].body, { sku: "x", pay_with: "ljcard", ljcard_id: 7 });
    const r = await c.cards.pay("market/approve", { sku: "x" }, 7);
    assert.ok(r instanceof ApprovalPending); assert.equal(r.approval, 31); assert.equal(r.status, "approval_pending");
    assert.ok((await c.cards.pay("market/bare", {})) instanceof ApprovalPending);
    assert.equal(approvalPending({ status: "paid" }), null);
  } finally { f.srv.close(); }
});

test("cards errors use the platform shape", async () => {
  const f = await fake({ [`GET ${A}`]: [403, { error: { code: "scope_denied", message: "Key lacks scope cards." } }] });
  try {
    const c = new Client({ apiKey: KEY, baseUrl: f.url });
    await assert.rejects(() => c.cards.list(), (e) => e.status === 403 && e.code === "scope_denied");
  } finally { f.srv.close(); }
});

test("lj card list|show|transactions", async () => {
  const f = await fake({ [`GET ${A}`]: { results: [CARD] }, [`GET ${A}/7`]: CARD, [`GET ${A}/7/transactions`]: { results: [{ id: 1, kind: "charge", amount: "-3.00" }] } });
  try {
    const base = ["--base-url", f.url];
    let r = await runCli(["card", "list", ...base]);
    assert.equal(r.code, 0); assert.match(r.out, /6610/); assert.match(r.out, /42\.00 USD/);
    r = await runCli(["card", "show", "7", ...base]);
    assert.equal(r.code, 0); assert.match(r.out, /balance\s+42\.00/);
    r = await runCli(["card", "transactions", "7", "--limit", "2", "--json", ...base]);
    assert.equal(r.code, 0); assert.equal(JSON.parse(r.out).results[0].kind, "charge");
    assert.equal(f.calls[f.calls.length - 1].query.limit, "2");
    r = await runCli(["card", "show", ...base]);
    assert.equal(r.code, 2);
    r = await runCli(["card", "show", "a/b", ...base]);
    assert.equal(r.code, 2); assert.match(r.err, /card id/);
  } finally { f.srv.close(); }
});
