//! Local verification of the tamper-evident audit chain (contract section D).
//!
//! `hash = hex(SHA256(prev_hash + "\n" + canonical_json({seq, at, actor, action, target, data})))`,
//! genesis `prev_hash` = 64 zeros.

use crate::canon::canonical;
use crate::error::{LofError, Result};
use crate::lof::hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// 64 zero characters: the `prev_hash` of the first event.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Outcome of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub ok: bool,
    pub head_seq: Option<i64>,
    pub head_hash: Option<String>,
    pub first_bad_seq: Option<i64>,
}

/// Hash of one event given the previous hash. `event` needs `seq`; the other fields default to null.
pub fn event_hash(prev_hash: &str, event: &Value) -> Result<String> {
    let seq = event
        .get("seq")
        .and_then(Value::as_i64)
        .ok_or_else(|| LofError::invalid("event.seq must be an integer"))?;
    let body = json!({
        "seq": seq,
        "at": event.get("at").cloned().unwrap_or(Value::Null),
        "actor": event.get("actor").cloned().unwrap_or(Value::Null),
        "action": event.get("action").cloned().unwrap_or(Value::Null),
        "target": event.get("target").cloned().unwrap_or(Value::Null),
        "data": event.get("data").cloned().unwrap_or(Value::Null),
    });
    let c = canonical(&body, true)?;
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(b"\n");
    h.update(c.as_bytes());
    Ok(hex(&h.finalize()))
}

/// Verify a contiguous run of events. When the first event has `seq == 1` its `prev_hash` must be
/// [`GENESIS`]; otherwise the first event's own `prev_hash` is trusted as the anchor (pass a verified
/// anchor with [`verify_chain_from`] when you hold one).
#[must_use]
pub fn verify_chain(events: &[Value]) -> ChainReport {
    let first_seq = events
        .first()
        .and_then(|e| e.get("seq"))
        .and_then(Value::as_i64);
    let anchor = if first_seq == Some(1) {
        GENESIS.to_string()
    } else {
        events
            .first()
            .and_then(|e| e.get("prev_hash"))
            .and_then(Value::as_str)
            .unwrap_or(GENESIS)
            .to_string()
    };
    verify_chain_from(events, &anchor)
}

/// Verify against an explicit anchor `prev_hash` for the first event.
#[must_use]
pub fn verify_chain_from(events: &[Value], anchor_prev_hash: &str) -> ChainReport {
    let mut prev = anchor_prev_hash.to_string();
    let mut last_seq: Option<i64> = None;
    let mut head_hash: Option<String> = None;
    for e in events {
        let seq = e.get("seq").and_then(Value::as_i64);
        let fail = |bad: Option<i64>, last: Option<i64>, head: &Option<String>| ChainReport {
            ok: false,
            head_seq: last,
            head_hash: head.clone(),
            first_bad_seq: bad.or_else(|| last.map(|s| s + 1)),
        };
        let Some(s) = seq else {
            return fail(None, last_seq, &head_hash);
        };
        if last_seq.is_some_and(|l| s != l + 1) {
            return fail(Some(s), last_seq, &head_hash);
        }
        let claimed_prev = e.get("prev_hash").and_then(Value::as_str);
        let claimed_hash = e.get("hash").and_then(Value::as_str);
        let (Some(cp), Some(ch)) = (claimed_prev, claimed_hash) else {
            return fail(Some(s), last_seq, &head_hash);
        };
        if !crate::ct_eq(cp.as_bytes(), prev.as_bytes()) {
            return fail(Some(s), last_seq, &head_hash);
        }
        match event_hash(&prev, e) {
            Ok(h) if crate::ct_eq(h.as_bytes(), ch.as_bytes()) => {
                prev = h;
                head_hash = Some(prev.clone());
                last_seq = Some(s);
            }
            _ => return fail(Some(s), last_seq, &head_hash),
        }
    }
    ChainReport {
        ok: true,
        head_seq: last_seq,
        head_hash,
        first_bad_seq: None,
    }
}
