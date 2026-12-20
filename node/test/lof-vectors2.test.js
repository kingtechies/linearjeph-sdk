const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const nodeCrypto = require("node:crypto");
const lof = require("../lof.cjs");

const V = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "..", "docs", "lof", "vectors-v2.json"), "utf8"));
const FW = path.join(__dirname, "..", "..", "..", "docs", "lof", "vectors-v2-firewall.json");

test("vectors-v2: version and canonical JSON (incl. non-ASCII and astral key order)", () => {
  assert.equal(V.version, "lof-vectors/2");
  for (const c of V.canonical_json) assert.equal(lof.bundle.canonical(c.input), c.canonical);
  assert.ok(V.canonical_json.some((c) => /Adébáyọ̀/.test(c.canonical)), "has a non-ASCII vector");
  assert.throws(() => lof.bundle.canonical({ a: 1.5 }), /integers only/);
  assert.throws(() => lof.bundle.canonical({ a: NaN }));
});

function keyOf(k) {
  if (k.type === "hmac") return k.value;
  if (k.type === "hmac_map") return k.keys;
  return nodeCrypto.createPublicKey(k.pem);
}
test("vectors-v2: every JWT case", () => {
  assert.ok(V.jwt.cases.length >= 20);
  for (const c of V.jwt.cases) {
    const o = { algorithms: c.options.algorithms, issuer: c.options.issuer, audience: c.options.audience, now: c.options.now, leeway: c.options.leeway, maxAge: c.options.max_age };
    if (c.expect.ok) {
      const r = lof.jwt.verify(c.token, keyOf(c.key), o);
      assert.deepEqual(r.payload, c.expect.payload, c.name);
    } else {
      assert.throws(() => lof.jwt.verify(c.token, keyOf(c.key), o), (e) => e.code === c.expect.code, c.name);
    }
  }
});

test("vectors-v2: session, csrf, request signing", async () => {
  for (const c of V.session.cases) {
    if (c.now !== undefined) assert.equal(lof.session.sign(c.value, V.session.secret, c.ttl, { now: c.now }), c.token);
    if (c.expect.ok) assert.deepEqual(lof.session.verify(c.token, V.session.secret, { now: c.verify_at }), { value: c.expect.value, iat: c.expect.iat, exp: c.expect.exp });
    else assert.throws(() => lof.session.verify(c.token, V.session.secret, { now: c.verify_at }), /session/);
  }
  for (const c of V.csrf.cases) {
    assert.equal(lof.csrf.issue(c.session_id, V.csrf.secret, { nonce: c.nonce }), c.token);
    assert.equal(lof.csrf.verify(c.token, c.verify_session_id, V.csrf.secret), c.valid);
  }
  for (const c of V.request_signing.cases) {
    assert.equal(await lof.signRequest.verify({ method: c.method, path: c.path, body: c.body, header: c.header, secret: V.request_signing.secret, now: c.verify_at }), c.valid, c.note || c.path);
  }
  const c0 = V.request_signing.cases[0];
  assert.equal(lof.signRequest.sign({ method: c0.method, path: c0.path, body: c0.body, secret: V.request_signing.secret, now: c0.t }), c0.header);
});

test("vectors-v2: policy bundle signature and canonical form", () => {
  const b = V.bundle;
  assert.equal(lof.bundle.canonical({ ...b.bundle, signature: undefined }), b.canonical);
  assert.equal(lof.bundle.sign(b.bundle, b.key), b.bundle.signature);
  assert.equal(lof.bundle.verify(b.bundle, b.key), true);
  assert.equal(lof.bundle.verify({ ...b.bundle, version: 43 }, b.key), false);
  assert.equal(lof.bundle.verify({ ...b.bundle, signature: "0".repeat(64) }, b.key), false);
  assert.throws(() => lof.bundle.sign(b.bundle, "lofbk_short"), /bundle key/);
});

test("vectors-v2: audit chain (genesis, tamper, gap)", () => {
  const A = V.audit_chain;
  const r = lof.auditChain.verify(A.events);
  assert.deepEqual(r, { ok: true, head_seq: 3, head_hash: A.head_hash, first_bad_seq: null, count: 3 });
  assert.equal(lof.auditChain.verify(A.tampered_events).first_bad_seq, A.tampered_first_bad_seq);
  assert.equal(lof.auditChain.verify(A.gap_events).ok, false);
  assert.equal(lof.auditChain.verify(A.gap_events).first_bad_seq, A.gap_first_bad_seq);
  assert.equal(lof.auditChain.verify(A.events, { anchor: A.head_hash }).ok, true);
  assert.equal(lof.auditChain.verify(A.events, { anchor: "f".repeat(64) }).ok, false);
  assert.equal(lof.auditChain.verify(A.events.slice(1), { prevHash: A.events[0].hash }).ok, true);
  assert.equal(lof.auditChain.verify(A.events.slice(1)).ok, false, "a partial chain needs prevHash");
  assert.equal(lof.auditChain.verify([]).ok, true);
  // reordering is caught
  assert.equal(lof.auditChain.verify([A.events[1], A.events[0], A.events[2]]).ok, false);
});

test("vectors-v2: route glob semantics", () => {
  for (const g of V.glob) assert.equal(lof.bundle.globMatch(g.pattern, g.path), g.match, `${g.pattern} vs ${g.path}`);
});

const F = fs.existsSync(FW) ? JSON.parse(fs.readFileSync(FW, "utf8")) : null;
const fwTest = (name, fn) => test(name, { skip: !F && "docs/lof/vectors-v2-firewall.json not found (package-local copy only exists when published)" }, fn);

fwTest("firewall vectors: bundle signatures", () => {
  assert.equal(F.signature_cases.length, 4);
  for (const c of F.signature_cases) {
    assert.equal(lof.bundle.canonical({ ...c.bundle, signature: undefined }), c.canonical, c.name);
    assert.equal(lof.bundle.verify(c.bundle, c.key), c.valid, c.name);
  }
  for (const [name, b] of Object.entries(F.bundles)) assert.equal(lof.bundle.verify(b, F.bundle_key), true, "bundle " + name);
});

fwTest("firewall vectors: glob cases", () => {
  assert.equal(F.glob_cases.length, 22);
  for (const g of F.glob_cases) assert.equal(lof.bundle.globMatch(g.pattern, g.path), g.match, `${g.pattern} vs ${g.path}`);
});

fwTest("firewall vectors: every request evaluates to the expected decision", () => {
  assert.equal(F.cases.length, 102);
  for (const c of F.cases) assert.deepEqual(lof.bundle.evaluateRequest(F.bundles[c.bundle], c.request), c.expect, c.name);
});

test("independent python check passes", { skip: !require("node:child_process").spawnSync("python3", ["--version"]).stdout && "no python3" }, () => {
  const r = require("node:child_process").spawnSync("python3", ["-I", path.join(__dirname, "..", "..", "..", "docs", "lof", "vectors-v2-check.py")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
