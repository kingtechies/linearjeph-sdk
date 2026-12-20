"use strict";
/**
 * Tamper-evident audit chain (docs/lof/CONTRACT-v2.md section D), computed locally so you never have to trust the server's own verdict.
 * hash = hex(SHA256(prev_hash + "\n" + canonical_json({seq, at, actor, action, target, data}))), genesis prev_hash = 64 zeros.
 */
const { bad, sha256hex, canonicalJson, safeEqual } = require("./util.cjs");

const GENESIS = "0".repeat(64);
const HASH_RE = /^[0-9a-f]{64}$/;

/** The hash of one event given the previous hash. `event` needs seq, at, actor, action, target, data. */
function chainHash(prevHash, event) {
  const { seq, at, actor, action, target, data } = event;
  return sha256hex(prevHash + "\n" + canonicalJson({ seq, at, actor, action, target, data: data === undefined ? {} : data }));
}

/**
 * Recompute a chain locally. `events` are rows from `audit.list` / `audit.export` in seq order.
 * opts.prevHash: the trusted hash of the event before the first one (default genesis, only valid when the first seq is 1).
 * opts.anchor: a head hash you stored out-of-band (the daily owner email); the verified head must equal it.
 * Returns { ok, head_seq, head_hash, first_bad_seq, count, reason }.
 */
function verifyChain(events, opts = {}) {
  if (!Array.isArray(events)) throw bad("invalid", "events must be an array");
  let prev = opts.prevHash === undefined ? GENESIS : opts.prevHash;
  if (opts.prevHash !== undefined && !HASH_RE.test(prev)) throw bad("invalid", "prevHash must be 64 hex characters");
  let head = events.length ? null : { seq: null, hash: opts.prevHash === undefined ? GENESIS : prev };
  let expectSeq = null;
  for (const e of events) {
    const fail = (reason) => ({ ok: false, head_seq: head && head.seq, head_hash: head && head.hash, first_bad_seq: e && Number.isInteger(e.seq) ? e.seq : null, count: events.indexOf(e), reason });
    if (!e || !Number.isInteger(e.seq) || typeof e.hash !== "string" || !HASH_RE.test(e.hash)) return fail("malformed event");
    if (expectSeq === null) { if (opts.prevHash === undefined && e.seq !== 1) return fail("chain does not start at seq 1; pass prevHash"); }
    else if (e.seq !== expectSeq) return fail("sequence gap or reorder");
    if (e.prev_hash !== undefined && e.prev_hash !== prev) return fail("prev_hash does not link to the previous event");
    let h;
    try { h = chainHash(prev, e); } catch (_) { return fail("event data cannot be canonicalised"); }
    if (!safeEqual(h, e.hash)) return fail("hash mismatch (event was altered)");
    prev = e.hash; head = { seq: e.seq, hash: e.hash }; expectSeq = e.seq + 1;
  }
  if (opts.anchor !== undefined && (!head || !safeEqual(head.hash, opts.anchor))) return { ok: false, head_seq: head && head.seq, head_hash: head && head.hash, first_bad_seq: null, count: events.length, reason: "head does not match the anchor" };
  return { ok: true, head_seq: head.seq, head_hash: head.hash, first_bad_seq: null, count: events.length };
}

/** Build the next event locally (for tests or an offline mirror): returns the row the server would store. */
function nextEvent(prev, fields) {
  const seq = prev ? prev.seq + 1 : 1, prevHash = prev ? prev.hash : GENESIS;
  const e = { seq, at: fields.at, actor: fields.actor, action: fields.action, target: fields.target, data: fields.data === undefined ? {} : fields.data };
  return { ...e, prev_hash: prevHash, hash: chainHash(prevHash, e) };
}

module.exports = { chainHash, verifyChain, nextEvent, GENESIS };
