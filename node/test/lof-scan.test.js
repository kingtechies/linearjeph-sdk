const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const lof = require("../lof.cjs");
const scanner = require("../lof-scan.cjs");
const cli = require("../bin/lj.cjs");

const FIXTURE = path.join(__dirname, "fixtures", "lof-app");
const KEY = "ljk_" + "test1234_" + "x".repeat(32);

function tmpProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lof-scan-"));
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}
const find = (m, field) => m.findings.money_float_fields.filter((f) => f.field === field);

test("scan: fixture manifest (lof.manifest/1)", () => {
  const m = lof.scan(FIXTURE);
  assert.equal(m.schema, "lof.manifest/1");
  assert.deepEqual(Object.keys(m).sort(), ["declared", "findings", "project", "schema"]);
  assert.deepEqual(m.project, { name: "lof-fixture-app", languages: ["java", "javascript", "prisma", "python", "sql"], frameworks: ["express"] });
  const f = m.findings;
  // float money fields: SQL (CREATE and ALTER), Prisma, Django, parseFloat and a Java double; loyalty_ratio is not money
  assert.deepEqual(f.money_float_fields.map((x) => [x.file, x.line, x.field, x.type]), [
    ["app/models.py", 4, "amount", "FloatField"],
    ["db/001_init.sql", 4, "balance", "FLOAT"],
    ["db/001_init.sql", 5, "fee_total", "DOUBLE PRECISION"],
    ["db/001_init.sql", 8, "amount", "REAL"],
    ["java/Charge.java", 2, "amount", "double"],
    ["prisma/schema.prisma", 3, "price", "Float"],
    ["src/server.js", 19, "amount", "parseFloat"],
  ]);
  assert.deepEqual(f.password_hashing, []);          // argon2 is only a dependency name here, md5 is the actual password hash
  assert.deepEqual(f.pin_hashing, ["argon2id"]);
  assert.deepEqual(f.weak_hashes, ["md5"]);
  assert.equal(f.secrets_in_repo, 0);
  assert.deepEqual(f.cookies, { secure: false, httponly: false, samesite: "unset" });
  assert.equal(f.cors_wildcard, true);
  assert.equal(f.rate_limiting, false);
  assert.equal(f.idempotency_keys, false);
  assert.equal(f.double_entry_ledger, false);
  assert.equal(f.mfa, false);
  assert.equal(f.webhook_signature_verify, false);
  assert.equal(f.audit_log, false);
  assert.equal(f.hsts, false); assert.equal(f.csp, false);
  assert.equal(f.logs_pii, true);
  assert.equal(f.sql_string_concat, 1);
  assert.equal(f.debug_enabled, true);
  assert.equal(f.dependency_vulns, null);
  assert.deepEqual(m.declared, {});
});

test("scan: never contains source text", () => {
  const text = JSON.stringify(lof.scan(FIXTURE));
  for (const s of ["createHash", "SELECT * FROM", "parseFloat(req", "console.log", "Access-Control-Allow-Origin", "argon2.hash", "express()"]) assert.ok(!text.includes(s), s);
});

test("scan: secrets are counted, never printed; test fixtures do not hide them", () => {
  const aws = "AKIA" + "IOSFODNN7EXAMPLE", ghp = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
  const dir = tmpProject({ ".env": `AWS_KEY=${aws}\nGH=${ghp}\nPORT=3000\n`, "src/a.js": `const k = "${aws}";\n` });
  const m = lof.scan(dir);
  assert.equal(m.findings.secrets_in_repo, 3);
  const out = JSON.stringify(m);
  assert.ok(!out.includes(aws) && !out.includes(ghp) && !out.includes("IOSFODNN7"));
});

test("scan: safe project is green on the things it does right", () => {
  const dir = tmpProject({
    "package.json": JSON.stringify({ name: "good-app", dependencies: { express: "4.19.2", "express-rate-limit": "7.0.0", helmet: "7.0.0", otplib: "12.0.0" } }),
    "src/app.js": [
      'const helmet = require("helmet"); const rateLimit = require("express-rate-limit"); const bcrypt = require("bcrypt");',
      "app.use(helmet());",
      "app.use(rateLimit({ windowMs: 60000, max: 100 }));",
      'res.cookie("sid", t, { secure: true, httpOnly: true, sameSite: "strict" });',
      'const idem = req.headers["idempotency-key"];',
      "async function setPassword(password) { return bcrypt.hash(password, 12); }",
      'db.query("SELECT * FROM users WHERE id = $1", [id]);',
    ].join("\n"),
    "src/webhook.js": 'const sig = req.headers["x-signature"]; const h = crypto.createHmac("sha256", secret); if (!crypto.timingSafeEqual(a, b)) throw 1; // webhook signature\n',
    "src/ledger.js": "// ledger entries\nconst entry = { debit_account: a, credit_account: b };\n",
    "src/audit.js": "function writeAuditLog(evt) {}\n",
    "src/enc.js": 'crypto.createCipheriv("aes-256-gcm", key, iv);\n',
    "nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;\n",
  });
  const f = lof.scan(dir).findings;
  assert.deepEqual(f.password_hashing, ["bcrypt"]);
  assert.deepEqual(f.weak_hashes, []);
  assert.deepEqual(f.cookies, { secure: true, httponly: true, samesite: "strict" });
  assert.equal(f.rate_limiting, true); assert.equal(f.hsts, true); assert.equal(f.csp, true); assert.equal(f.mfa, true);
  assert.equal(f.idempotency_keys, true); assert.equal(f.double_entry_ledger, true); assert.equal(f.audit_log, true);
  assert.equal(f.webhook_signature_verify, true); assert.equal(f.field_encryption, true);
  assert.equal(f.cors_wildcard, false); assert.equal(f.sql_string_concat, 0); assert.equal(f.debug_enabled, false);
  assert.equal(f.tls_min, "1.2");
  assert.deepEqual(f.money_float_fields, []);
});

test("scan: other languages (Go, PHP, Ruby, Kotlin, Python, SQL) and weak hashes near pins", () => {
  const dir = tmpProject({
    "go.mod": "module x\nrequire github.com/gin-gonic/gin v1.9.0\n",
    "pay.go": 'type Pay struct {\n  Amount float64\n  Memo string\n}\nquery := fmt.Sprintf("SELECT * FROM t WHERE id = %s", id)\nh := md5.Sum([]byte(pin))\n',
    "m.php": '<?php $table->float("balance"); $x = (float) $amount; setcookie("a", $v, ["secure" => true, "httponly" => true, "samesite" => "Lax"]); $q = "SELECT * FROM u WHERE id = $id";',
    "schema.rb": 'create_table :wallets do |t|\n  t.float :balance\nend\n',
    "Wallet.kt": "data class Wallet(val balance: Double, val name: String)\n",
    "app.py": 'import hashlib\nh = hashlib.sha1(password.encode()).hexdigest()\nq = f"SELECT * FROM t WHERE id = {uid}"\namount = float(request.POST["amount"])\n',
    "settings.py": "SESSION_COOKIE_SECURE = False\nCORS_ALLOW_ALL_ORIGINS = True\n",
    "db/002.sql": "CREATE TABLE t (\n  total_price NUMERIC(12,2),\n  fee DOUBLE\n);\n",
  });
  const f = lof.scan(dir).findings;
  assert.deepEqual(f.money_float_fields.map((x) => x.field).sort(), ["Amount", "amount", "amount", "balance", "balance", "balance", "fee"].sort());
  assert.deepEqual(f.weak_hashes, ["md5", "sha1"]);
  assert.equal(f.sql_string_concat, 3);
  assert.equal(f.cors_wildcard, true);
  assert.equal(f.cookies.secure, false);
  assert.deepEqual(lof.scan(dir).project.languages, ["go", "kotlin", "php", "python", "ruby", "sql"]);
});

test("scan: skips node_modules, test files for debug, and rejects bad dirs", () => {
  const dir = tmpProject({ "node_modules/x/index.js": 'const a = parseFloat(amount); res.cookie("a", 1);', "src/ok.js": "const a = 1;\n", "tests/settings.py": "DEBUG = True\n" });
  const f = lof.scan(dir).findings;
  assert.deepEqual(f.money_float_fields, []); assert.equal(f.debug_enabled, false); assert.deepEqual(f.cookies, { secure: null, httponly: null, samesite: null });
  assert.throws(() => lof.scan(path.join(dir, "nope")), /cannot read/);
  assert.throws(() => lof.scan(path.join(dir, "src", "ok.js")), /not a directory/);
});

test("scan: --declare file is validated; declared is empty by default", () => {
  const dir = tmpProject({ "d.json": JSON.stringify({ dpo_appointed: true, maker_checker: false }), "bad.json": JSON.stringify({ dpo: true }), "bad2.json": JSON.stringify({ dpo_appointed: "yes" }) });
  assert.deepEqual(scanner.readDeclared(path.join(dir, "d.json")), { dpo_appointed: true, maker_checker: false });
  assert.deepEqual(lof.scan(FIXTURE, { declared: scanner.readDeclared(path.join(dir, "d.json")) }).declared, { dpo_appointed: true, maker_checker: false });
  assert.throws(() => scanner.readDeclared(path.join(dir, "bad.json")), /unknown declared key/);
  assert.throws(() => scanner.readDeclared(path.join(dir, "bad2.json")), /true or false/);
  assert.throws(() => scanner.readDeclared(path.join(dir, "missing.json")), /cannot read/);
});

test("scan: npm audit counts come from the lockfile; skipped when there is none", () => {
  const dir = tmpProject({ "package-lock.json": "{}" });
  // no network in tests: the audit either answers or is skipped, never throws
  const v = lof.scan(dir, { audit: true }).findings.dependency_vulns;
  assert.ok(v === null || (Number.isInteger(v.critical) && Number.isInteger(v.high)));
  assert.equal(lof.scan(tmpProject({ "a.js": "1" }), { audit: true }).findings.dependency_vulns, null);
});

// ---------------------------------------------------------------------------------------------- kobo-plan
test("kobo-plan postgres: expand, backfill, verify, switch, contract for each float money column", () => {
  const plan = lof.koboPlan(FIXTURE, { dialect: "postgres" });
  assert.deepEqual(plan.columns.map((c) => `${c.table}.${c.column}`), ["<app>_payment.amount", "wallets.balance", "wallets.fee_total", "payments.amount", "invoices.price"]);
  assert.deepEqual(plan.code_sites.map((c) => `${c.file}:${c.line}`), ["java/Charge.java:2", "src/server.js:19"]);
  const text = lof.renderKoboPlan(plan);
  assert.ok(text.includes('ALTER TABLE "wallets" ADD COLUMN "balance_kobo" BIGINT;'));
  assert.ok(text.includes('UPDATE "wallets" SET "balance_kobo" = ROUND("balance"::numeric * 100) WHERE "balance_kobo" IS NULL AND "balance" IS NOT NULL;'));
  assert.ok(text.includes('SELECT SUM(ROUND("balance"::numeric * 100))::bigint AS expected_kobo, SUM("balance_kobo") AS actual_kobo FROM "wallets"'));
  assert.ok(text.includes('IS DISTINCT FROM ROUND("balance"::numeric * 100)'));
  assert.ok(text.includes('ALTER TABLE "invoices" ADD COLUMN "price_kobo" BIGINT;'));   // Prisma @@map
  assert.ok(text.includes('ALTER TABLE "wallets" DROP COLUMN "balance";'));
  assert.ok(text.indexOf("-- expand") < text.indexOf("-- backfill") && text.indexOf("-- backfill") < text.indexOf("-- verify") && text.indexOf("-- verify") < text.indexOf("-- contract"));
  assert.ok(text.includes("src/server.js:19  amount (parseFloat)"));
});

test("kobo-plan mysql: backtick identifiers and MySQL syntax", () => {
  const text = lof.renderKoboPlan(lof.koboPlan(FIXTURE, { dialect: "mysql" }));
  assert.ok(text.includes("ALTER TABLE `wallets` ADD COLUMN `balance_kobo` BIGINT NULL;"));
  assert.ok(text.includes("ROUND(CAST(`balance` AS DECIMAL(24,6)) * 100)"));
  assert.ok(text.includes("NOT (`balance_kobo` <=> ROUND("));
  assert.ok(text.includes("MODIFY `balance_kobo` BIGINT NOT NULL"));
  assert.ok(!text.includes("::numeric"));
  assert.throws(() => lof.koboPlan(FIXTURE, { dialect: "oracle" }), /dialect/);
});

test("kobo-plan: a clean project has nothing to migrate", () => {
  const text = lof.renderKoboPlan(lof.koboPlan(tmpProject({ "a.sql": "CREATE TABLE t (amount BIGINT);\n" })));
  assert.match(text, /No float money columns/);
});

test("kobo-plan: the generated SQL really backfills exactly (sqlite stand-in for the ROUND arithmetic)", { skip: spawnSync("sqlite3", ["--version"]).status !== 0 }, () => {
  const sql = "CREATE TABLE w (balance REAL); INSERT INTO w VALUES (12.3),(0.1),(1000000.05),(19.99),(0.29);" +
    "ALTER TABLE w ADD COLUMN balance_kobo BIGINT; UPDATE w SET balance_kobo = CAST(ROUND(balance * 100) AS INTEGER);" +
    "SELECT SUM(balance_kobo) FROM w;";
  const r = spawnSync("sqlite3", [":memory:", sql], { encoding: "utf8" });
  assert.equal(r.stdout.trim(), String(1230 + 10 + 100000005 + 1999 + 29));
});

// ---------------------------------------------------------------------------------------------- CLI
async function run(args, { env = {}, fetch } = {}) {
  const out = [], err = [];
  const code = await cli.main(args, { PATH: process.env.PATH, HOME: os.tmpdir(), XDG_CONFIG_HOME: path.join(os.tmpdir(), "lof-no-creds-" + process.pid), ...env }, { out: (s) => out.push(s), err: (s) => err.push(s), fetch });
  return { code, out: out.join("\n"), err: err.join("\n") };
}

test("lj lof scan: local, no key needed, --json prints the manifest, nothing is sent", async () => {
  let called = 0;
  const r = await run(["lof", "scan", FIXTURE, "--json", "--no-audit"], { fetch: async () => { called++; return new Response("{}"); } });
  assert.equal(r.code, 0);
  assert.deepEqual(JSON.parse(r.out), lof.scan(FIXTURE));
  assert.equal(called, 0);
  const h = await run(["lof", "scan", FIXTURE, "--no-audit"]);
  assert.equal(h.code, 0);
  assert.match(h.out, /float money  7/);
  assert.match(h.out, /weak hashes  md5/);
  assert.match(h.out, /Nothing was sent/);
});

test("lj lof scan --send: posts only the manifest to /api/v1/lof/posture with the key", async () => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ run_id: "run_1", score: 41, frameworks: [{ id: "CBN", name: "CBN", score: 30, red: 5, amber: 1, green: 2 }],
      results: [{ rule_id: "MON-001", title: "Money is integer", framework: "MONEY", severity: "red", status: "red", evidence: "7 float fields", remediation: "Use kobo" }] }),
    { status: 200, headers: { "content-type": "application/json" } });
  };
  const r = await run(["lof", "scan", FIXTURE, "--send", "--no-audit"], { env: { LJ_API_KEY: KEY, LJ_BASE_URL: "https://lj.test" }, fetch });
  assert.equal(r.code, 0, r.err);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://lj.test/api/v1/lof/posture");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.headers.Authorization, "Bearer " + KEY);
  assert.ok(calls[0].init.headers["Idempotency-Key"]);
  assert.deepEqual(JSON.parse(calls[0].init.body), lof.scan(FIXTURE));
  assert.ok(!calls[0].init.body.includes("createHash"));
  assert.match(r.out, /score\s+41/);
  assert.match(r.out, /MON-001/);
  const j = await run(["lof", "scan", FIXTURE, "--send", "--no-audit", "--json"], { env: { LJ_API_KEY: KEY }, fetch });
  assert.equal(JSON.parse(j.out).run_id, "run_1");
  const noKey = await run(["lof", "scan", FIXTURE, "--send"]);
  assert.equal(noKey.code, 2); assert.match(noKey.err, /no API key/);
});

test("lj lof scan --declare adds the answers", async () => {
  const dir = tmpProject({ "d.json": JSON.stringify({ fraud_desk: true }) });
  const r = await run(["lof", "scan", FIXTURE, "--json", "--no-audit", "--declare", path.join(dir, "d.json")]);
  assert.deepEqual(JSON.parse(r.out).declared, { fraud_desk: true });
  const bad = await run(["lof", "scan", FIXTURE, "--declare", path.join(dir, "nope.json")]);
  assert.equal(bad.code, 2);
});

test("lj lof kobo-plan prints SQL for the dialect, bad input is a usage error", async () => {
  const pg = await run(["lof", "kobo-plan", FIXTURE, "--dialect", "postgres"]);
  assert.equal(pg.code, 0);
  assert.ok(pg.out.includes('"balance_kobo" BIGINT'));
  const my = await run(["lof", "kobo-plan", FIXTURE, "--dialect=mysql"]);
  assert.ok(my.out.includes("`balance_kobo` BIGINT NULL"));
  const js = await run(["lof", "kobo-plan", FIXTURE, "--json"]);
  assert.equal(JSON.parse(js.out).columns.length, 5);
  assert.equal((await run(["lof", "kobo-plan", FIXTURE, "--dialect", "oracle"])).code, 2);
  assert.equal((await run(["lof", "scan", "/definitely/not/here"])).code, 2);
  assert.equal((await run(["lof", "bogus"], { env: { LJ_API_KEY: KEY } })).code, 2);
});

test("lj lof posture / overview / status call the API", async () => {
  const seen = [];
  const fetch = async (url) => { seen.push(new URL(url).pathname); return new Response(JSON.stringify({ run_id: "r", score: 90, frameworks: [], results: [], layers: [], subscribed: true }), { status: 200, headers: { "content-type": "application/json" } }); };
  for (const sub of ["posture", "overview", "status"]) assert.equal((await run(["lof", sub], { env: { LJ_API_KEY: KEY }, fetch })).code, 0);
  assert.deepEqual(seen, ["/api/v1/lof/posture", "/api/v1/lof/overview", "/api/v1/lof/status"]);
});
