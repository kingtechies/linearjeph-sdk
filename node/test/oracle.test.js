const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const prophecy = require("../prophecy.cjs");

const open = new Set();
test.after(() => { for (const srv of open) { srv.closeAllConnections(); srv.close(); } }); // a failed assert must not hang the run

const KEY = "ljp_sk_" + "o".repeat(32);
const RESULT = { tool: "decide.choice", title: "Choice", basis: "framework", note: "A method.", version: "1.9.0", summary: "Pick A.",
  sections: [], actions: [], sources: [], confidence: "low", limits: [], data: {},
  plain: { what: "A comparison.", means: "A scores higher.", next: "Try A.", trust: "A guide only.", words: [{ term: "score", meaning: "points out of 100", extra: 1 }], new_plain_field: "x" },
  saved: null, a_field_from_the_future: { x: 1 } };
const CATALOGUE = { version: "1.0.0", groups: [], tools: [{ key: "sky.forecast", title: "Forecast", basis: "tradition", params: [
  { name: "born", kind: "date" }, { name: "moment", kind: "datetime" }, { name: "people", kind: "list", fields: [{ name: "born", kind: "date" }] }] }] };

/** script entries: [status, message, headers]; "hang" never answers. */
async function setup(script = [], extra = {}) {
  const got = [], queue = [...script];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : null;
      got.push({ method: req.method, path: req.url, headers: req.headers, body });
      const step = queue.shift();
      if (step === "hang") return;
      if (step) { res.writeHead(step[0], step[2] || {}); return res.end(JSON.stringify({ error: { code: "c" + step[0], message: step[1] } })); }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(req.url.endsWith("/oracle/tools") ? CATALOGUE : { ...RESULT, tool: body && body.tool }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  open.add(srv);
  const url = `http://127.0.0.1:${srv.address().port}`;
  prophecy.init({ secretKey: KEY, endpoint: url, handlers: false, backoffMs: 5, retries: 2, ...extra });
  return { got, url, close: () => { srv.closeAllConnections(); srv.close(); } };
}

test("generic call sends tool, input and save; unknown future tools and fields pass through", async () => {
  const s = await setup();
  const r = await prophecy.oracle("future.tool_added_later", { anything: [1, { b: true }] });
  assert.equal(r.tool, "future.tool_added_later"); assert.deepEqual(r.a_field_from_the_future, { x: 1 }); assert.equal(r.plain.next, "Try A.");
  assert.equal(s.got[0].method, "POST"); assert.equal(s.got[0].path, "/api/v1/prophecy/sdk/oracle");
  assert.equal(s.got[0].headers.authorization, "Bearer " + KEY);
  assert.deepEqual(s.got[0].body, { tool: "future.tool_added_later", input: { anything: [1, { b: true }] } });
  await prophecy.oracle("decide.choice", undefined, { save: true });
  assert.deepEqual(s.got[1].body, { tool: "decide.choice", input: {}, save: true });
  s.close();
});

test("every helper maps to its tool key, and ask sends the question", async () => {
  const s = await setup();
  const want = [];
  for (const g of ["start", "quantum", "physics", "patterns", "learn", "craft", "faith", "machines", "sky", "almanac", "cards", "mind", "seo", "decide", "industry"]) {
    for (const [name, fn] of Object.entries(prophecy[g])) { await fn({ a: 1 }); want.push(g + "." + name.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase())); }
  }
  assert.equal(new Set(want).size, 134);
  assert.deepEqual(s.got.map((x) => x.body.tool), want);
  await prophecy.ask("why are people leaving?");
  assert.deepEqual(s.got.at(-1).body, { tool: "start.ask", input: { question: "why are people leaving?" } });
  await prophecy.ask(undefined, undefined, "runway");
  assert.deepEqual(s.got.at(-1).body, { tool: "start.ask", input: { topic: "runway" } });
  await prophecy.quantum.similarDays({});
  await prophecy.physics.flow({});
  assert.deepEqual(s.got.slice(-2).map((x) => x.body.tool), ["quantum.similar_days", "physics.flow"]);
  s.close();
});

test("the catalogue needs no key and sends none; running a tool does", async () => {
  const s = await setup();
  prophecy.init({ ingestKey: "lj_app_k", endpoint: s.url, handlers: false });
  assert.equal((await prophecy.oracleTools()).tools[0].key, "sky.forecast");
  assert.equal(s.got[0].method, "GET"); assert.equal(s.got[0].path, "/api/v1/prophecy/oracle/tools"); assert.equal(s.got[0].headers.authorization, undefined);
  await assert.rejects(prophecy.oracle("decide.choice", {}), /secretKey missing/);
  await prophecy.close();
  s.close();
});

test("400, 401, 402 and 413 surface the message, status and code without retrying, key or input", async () => {
  for (const status of [400, 401, 402, 413]) {
    const s = await setup([[status, "Options: needs at least 2 items."]]);
    await assert.rejects(prophecy.oracle("decide.choice", { secret_detail: "1990-05-04" }), (e) => {
      assert.equal(e.status, status); assert.equal(e.code, "c" + status); assert.match(e.message, /needs at least 2 items/);
      assert.ok(!e.message.includes("1990-05-04") && !e.message.includes(KEY));
      return true;
    });
    assert.equal(s.got.length, 1);
    s.close();
  }
});

test("429 is retried, then raised with its status", async () => {
  const limit = [429, "Too many requests.", { "retry-after": "0" }];
  let s = await setup([limit]);
  assert.equal((await prophecy.oracle("decide.choice")).summary, "Pick A."); assert.equal(s.got.length, 2);
  s.close();
  s = await setup([limit, limit, limit]);
  await assert.rejects(prophecy.oracle("decide.choice"), (e) => e.status === 429 && /Too many requests/.test(e.message));
  assert.equal(s.got.length, 3);
  s.close();
});

test("a timeout is retried, then raised without the input", async (t) => {
  const real = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, "timeout", () => real(100)); // siblings wait at least 30 s
  const s = await setup(["hang", "hang", "hang"]);
  await assert.rejects(prophecy.oracle("decide.choice", { private: "Lagos" }), (e) => e.name === "TimeoutError" && !e.message.includes("Lagos"));
  assert.equal(s.got.length, 3);
  s.close();
});

test("Date objects follow the catalogue; bad values are refused without printing them", async () => {
  const s = await setup();
  await prophecy.sky.forecast({ born: new Date("1990-05-04"), moment: new Date("2027-01-31T14:30:00+01:00"), people: [{ born: new Date(2000, 0, 2) }] });
  assert.deepEqual(s.got[1].body.input, { born: "1990-05-04", moment: "2027-01-31T13:30:00.000+00:00", people: [{ born: "2000-01-02" }] });
  await prophecy.oracle("sky.forecast", { born: new Date(1990, 4, 4, 15, 0) });
  assert.equal(s.got.length, 3, "catalogue read once"); assert.equal(s.got[2].body.input.born, "1990-05-04");
  await prophecy.oracle("future.tool", { when: new Date("2027-01-31T10:00:00Z") });
  assert.equal(s.got[3].body.input.when, "2027-01-31T10:00:00.000+00:00");
  await assert.rejects(prophecy.oracle("sky.forecast", { born: new Date("nope") }), /"born" is an invalid Date/);
  await assert.rejects(prophecy.oracle("a.b", { x: NaN }), /"x" is not a finite number/);
  await assert.rejects(prophecy.oracle("a.b", ["x"]), /must be an object/);
  assert.equal(s.got.length, 4);
  s.close();
});

test("browser use is refused and a malformed key is never printed", async () => {
  const s = await setup();
  globalThis.window = {};
  try { await assert.rejects(prophecy.ask("hi"), /never run in a browser/); } finally { delete globalThis.window; }
  prophecy.init({ secretKey: "ljp_sk_abc\ndef", endpoint: s.url, handlers: false });
  await assert.rejects(prophecy.oracle("decide.choice"), (e) => !e.message.includes("abc"));
  assert.equal(s.got.length, 0);
  s.close();
});

const run = (url, args, stdin = "") => new Promise((resolve) => {
  const env = { ...process.env, LINEARJEPH_SECRET_KEY: KEY, LINEARJEPH_ENDPOINT: url };
  const p = spawn(process.execPath, [path.join(__dirname, "..", "bin", "linearjeph.cjs"), "prophecy", "oracle", ...args], { env });
  let out = "", err = "";
  p.stdout.on("data", (d) => { out += d; }); p.stderr.on("data", (d) => { err += d; });
  p.on("close", (code) => resolve({ code, out, err }));
  p.stdin.end(stdin);
});

test("CLI: plain words by default, --json for all, file, stdin, list and errors", async () => {
  const s = await setup();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "oracle-"));
  const file = path.join(dir, "i.json");
  fs.writeFileSync(file, '{"options":["A","B"]}');
  let r = await run(s.url, ["decide.choice", "--input", file]);
  assert.equal(r.code, 0, r.err);
  assert.ok(r.out.includes("What this is\n  A comparison.") && r.out.includes("How far to trust it\n  A guide only.") && r.out.includes("score: points out of 100"));
  assert.ok(!r.out.includes("future") && !r.out.includes("new_plain_field") && !r.out.includes("{"));
  assert.deepEqual(s.got[0].body, { tool: "decide.choice", input: { options: ["A", "B"] } });
  r = await run(s.url, ["start.ask", "--input", "-", "--json"], '{"question":"what next?"}');
  assert.equal(r.code, 0, r.err); assert.deepEqual(JSON.parse(r.out).a_field_from_the_future, { x: 1 });
  assert.deepEqual(s.got[1].body.input, { question: "what next?" });
  r = await run(s.url, ["tools"]);
  assert.equal(r.code, 0, r.err); assert.match(r.out, /sky\.forecast\s+tradition\s+Forecast/);
  r = await run(s.url, ["sky.forecast", "--input=-"], '{"born": "1990-05-04",');
  assert.equal(r.code, 1); assert.match(r.err, /not valid JSON/); assert.ok(!r.err.includes("1990"));
  r = await run(s.url, ["a.b", '{"born":"1990-05-04"}']);
  assert.equal(r.code, 2); assert.ok(!r.err.includes("1990-05-04"));
  s.close();
  const bad = await setup([[400, "Unknown field: x."]]);
  r = await run(bad.url, ["decide.choice"]);
  assert.equal(r.code, 1); assert.match(r.err, /Unknown field: x\./); assert.ok(!r.err.includes(KEY));
  bad.close();
  fs.rmSync(dir, { recursive: true });
});

test("decision log: list, create and update", async () => {
  const s = await setup();
  await prophecy.decisions();
  await prophecy.decisions("due");
  await prophecy.createDecision({ title: "Raise the price", metric: "mrr", low: 1000, likely: 1200, high: 1500, review_on: new Date("2027-03-01") });
  await prophecy.updateDecision(7, { actual: 1300, status: "reviewed" });
  const base = "/api/v1/prophecy/sdk/decisions";
  assert.deepEqual(s.got.map((g) => g.method + " " + g.path), ["GET " + base, "GET " + base + "?status=due", "POST " + base, "PATCH " + base + "/7"]);
  assert.equal(s.got[2].body.review_on, "2027-03-01");
  assert.deepEqual(s.got[3].body, { actual: 1300, status: "reviewed" });
  assert.equal(s.got[3].headers.authorization, "Bearer " + KEY);
  for (const bad of [0, "7", "../x"]) await assert.rejects(prophecy.updateDecision(bad, {}), /decision id/);
  assert.equal(s.got.length, 4);
  s.close();
});

test("writes carry one Idempotency-Key per call, reused by retries, or the caller's own", async () => {
  const writes = [
    (o) => prophecy.decide.choice({}, { save: true, ...o }),
    (o) => prophecy.createDecision({ title: "x", metric: "mrr", low: 1, likely: 2, high: 3 }, o),
  ];
  for (const write of writes) {
    const s = await setup([[503, "Busy."]]);
    await write(); await write(); await write({ idempotencyKey: "my-key-1" });
    const keys = s.got.map((g) => g.headers["idempotency-key"]);
    assert.equal(keys[0], keys[1]); assert.ok(keys[0].length >= 32); assert.notEqual(keys[2], keys[0]); assert.equal(keys[3], "my-key-1");
    assert.ok(!JSON.stringify(s.got.map((g) => g.body)).includes("idempotency"));
    for (const bad of ["", "a b", "a\nb", "k".repeat(201), 5]) await assert.rejects(write({ idempotencyKey: bad }), /idempotencyKey/);
    assert.equal(s.got.length, 4);
    s.close();
  }
  const s = await setup();
  await prophecy.decide.choice({}); await prophecy.decisions();
  assert.ok(!s.got.some((g) => "idempotency-key" in g.headers));
  s.close();
});
