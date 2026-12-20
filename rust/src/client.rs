//! Blocking, server-side client for the LOF API (contract section 3).
//!
//! Use a `ljk_` key with scope `lof`. Never put the key in a browser, mobile app or other client.
//! Every write carries an `Idempotency-Key` (generated once per call and reused on retries, or
//! supplied by you). GETs and writes are retried on 429, 5xx and network errors with backoff.

use crate::error::{LofError, Result};
use crate::lof::hex;
use aes_gcm::aead::{rand_core::RngCore, OsRng};
use serde_json::{json, Map, Value};
use std::time::Duration;

/// The stable top-level fields of an assessment response. Use [`Client::assess`] for the full JSON.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Assessment {
    pub assessment_id: String,
    /// `allow`, `step_up`, `review` or `deny`.
    pub decision: String,
    pub score: u32,
    #[serde(default)]
    pub reasons: Vec<Value>,
    #[serde(default)]
    pub algorithm: String,
}

struct Raw {
    status: u16,
    etag: Option<String>,
    text: String,
}

pub const DEFAULT_BASE_URL: &str = "https://linearjeph.cc";

pub struct Client {
    api_key: String,
    base_url: String,
    agent: ureq::Agent,
    max_retries: u32,
    base_delay: Duration,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is never printed.
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One path segment: percent-encoded, never empty.
fn seg(id: &str) -> Result<String> {
    if id.is_empty() {
        return Err(LofError::invalid("id required"));
    }
    Ok(enc(id))
}

fn is_local_http(url: &str) -> bool {
    ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|p| {
            url.strip_prefix(p).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(':') || rest.starts_with('/')
            })
        })
}

impl Client {
    pub fn new(api_key: &str, base_url: Option<&str>) -> Result<Self> {
        if api_key.trim().is_empty() {
            return Err(LofError::invalid("api key required (LJ_API_KEY)"));
        }
        let mut base = base_url
            .filter(|b| !b.trim().is_empty())
            .unwrap_or(DEFAULT_BASE_URL)
            .trim()
            .to_string();
        while base.ends_with('/') {
            base.pop();
        }
        if !base.starts_with("https://") && !is_local_http(&base) {
            return Err(LofError::invalid(
                "base url must be https (http is allowed for localhost only)",
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(15))
            .redirects(0)
            .build();
        Ok(Self {
            api_key: api_key.trim().to_string(),
            base_url: base,
            agent,
            max_retries: 3,
            base_delay: Duration::from_millis(250),
        })
    }

    /// Reads `LJ_API_KEY` and optional `LJ_BASE_URL`.
    pub fn from_env() -> Result<Self> {
        let key = std::env::var("LJ_API_KEY").unwrap_or_default();
        let base = std::env::var("LJ_BASE_URL").ok();
        Self::new(&key, base.as_deref())
    }

    #[must_use]
    pub fn max_retries(mut self, n: u32) -> Self {
        self.max_retries = n;
        self
    }

    #[must_use]
    pub fn base_delay(mut self, d: Duration) -> Self {
        self.base_delay = d;
        self
    }

    // ---- section 3 endpoints ----

    pub fn status(&self) -> Result<Value> {
        self.send("GET", "status", None, None)
    }

    pub fn overview(&self) -> Result<Value> {
        self.send("GET", "overview", None, None)
    }

    /// The Idempotency-Key defaults to the request's `event_id` when present.
    pub fn assess(&self, request: &Value, idempotency_key: Option<&str>) -> Result<Value> {
        let key = idempotency_key
            .or_else(|| request.get("event_id").and_then(Value::as_str))
            .map(str::to_string);
        self.write("POST", "assess", request, key)
    }

    /// Like [`Client::assess`] but parses the response into [`Assessment`].
    pub fn assess_typed(
        &self,
        request: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Assessment> {
        let v = self.assess(request, idempotency_key)?;
        serde_json::from_value(v)
            .map_err(|e| LofError::Transport(format!("unexpected assess response: {e}")))
    }

    /// `outcome` is one of `fraud`, `legit`, `chargeback`, `mule`.
    pub fn outcome(
        &self,
        assessment_id: &str,
        outcome: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        if assessment_id.is_empty() {
            return Err(LofError::invalid("assessment id required"));
        }
        self.write(
            "POST",
            &format!("assessments/{}/outcome", enc(assessment_id)),
            &json!({ "outcome": outcome }),
            idempotency_key.map(str::to_string),
        )
    }

    /// Any filter may be `None` / `0` to skip it.
    pub fn assessments(
        &self,
        decision: Option<&str>,
        event: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<Value> {
        let mut q: Vec<String> = Vec::new();
        if let Some(d) = decision {
            q.push(format!("decision={}", enc(d)));
        }
        if let Some(e) = event {
            q.push(format!("event={}", enc(e)));
        }
        if limit > 0 {
            q.push(format!("limit={limit}"));
        }
        if offset > 0 {
            q.push(format!("offset={offset}"));
        }
        let path = if q.is_empty() {
            "assessments".to_string()
        } else {
            format!("assessments?{}", q.join("&"))
        };
        self.send("GET", &path, None, None)
    }

    /// `identifiers`: `[{kind, token}]`. `ips`: raw IP strings. Never send raw BVN, phone or email.
    pub fn check(&self, identifiers: &Value, ips: &[&str]) -> Result<Value> {
        let body = json!({ "identifiers": identifiers, "ips": ips });
        self.write("POST", "consortium/check", &body, None)
    }

    /// Body: `kind`, `token` or `ip`, `category`, `description`, `evidence_refs`, `occurred_at`.
    pub fn report(&self, report: &Value, idempotency_key: Option<&str>) -> Result<Value> {
        self.write(
            "POST",
            "consortium/reports",
            report,
            idempotency_key.map(str::to_string),
        )
    }

    pub fn reports(&self) -> Result<Value> {
        self.send("GET", "consortium/reports", None, None)
    }

    pub fn policy_get(&self) -> Result<Value> {
        self.send("GET", "policy", None, None)
    }

    pub fn policy_put(&self, policy: &Value) -> Result<Value> {
        self.write("PUT", "policy", policy, None)
    }

    /// Sends a `lof.manifest/1` document (never source code).
    pub fn posture(&self, manifest: &Value) -> Result<Value> {
        self.write("POST", "posture", manifest, None)
    }

    pub fn posture_latest(&self) -> Result<Value> {
        self.send("GET", "posture", None, None)
    }

    /// Body: `as_of`, `accounts: [{ref, kind, balance_kobo}]`, `bank_balance_kobo`, `tolerance_kobo`.
    pub fn ledger_snapshot(
        &self,
        snapshot: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        self.write(
            "POST",
            "ledger/snapshots",
            snapshot,
            idempotency_key.map(str::to_string),
        )
    }

    /// Body: `from_ref`, `to_ref`, `amount_kobo`, `at`, `reference` (the reference is the default idempotency key).
    pub fn sweep(&self, sweep: &Value, idempotency_key: Option<&str>) -> Result<Value> {
        let key = idempotency_key
            .or_else(|| sweep.get("reference").and_then(Value::as_str))
            .map(str::to_string);
        self.write("POST", "ledger/sweeps", sweep, key)
    }

    pub fn ledger(&self) -> Result<Value> {
        self.send("GET", "ledger", None, None)
    }

    /// Public endpoint (5/hour/IP): a person contests a consortium listing.
    pub fn contest(&self, kind: &str, value: &str, email: &str, statement: &str) -> Result<Value> {
        let body = json!({ "kind": kind, "value": value, "email": email, "statement": statement });
        self.write("POST", "contest", &body, None)
    }

    // ---- v2 (contract section F) ----

    /// `GET cases?status=&limit=&offset=` (any filter may be `None` / `0`).
    pub fn cases_list(&self, status: Option<&str>, limit: u32, offset: u32) -> Result<Value> {
        let mut q: Vec<String> = Vec::new();
        if let Some(s) = status {
            q.push(format!("status={}", enc(s)));
        }
        if limit > 0 {
            q.push(format!("limit={limit}"));
        }
        if offset > 0 {
            q.push(format!("offset={offset}"));
        }
        let path = if q.is_empty() {
            "cases".to_string()
        } else {
            format!("cases?{}", q.join("&"))
        };
        self.send("GET", &path, None, None)
    }

    pub fn cases_get(&self, id: &str) -> Result<Value> {
        self.send("GET", &format!("cases/{}", seg(id)?), None, None)
    }

    pub fn cases_assign(&self, id: &str, assignee_email: &str) -> Result<Value> {
        let body = json!({ "assignee_email": assignee_email });
        self.write("POST", &format!("cases/{}/assign", seg(id)?), &body, None)
    }

    pub fn cases_note(&self, id: &str, text: &str) -> Result<Value> {
        let body = json!({ "text": text });
        self.write("POST", &format!("cases/{}/notes", seg(id)?), &body, None)
    }

    /// Body: `resolution` (`confirmed_fraud|false_positive|escalated`), `note`, optional
    /// `report_to_consortium` and `category`.
    pub fn cases_resolve(&self, id: &str, body: &Value) -> Result<Value> {
        self.write("POST", &format!("cases/{}/resolve", seg(id)?), body, None)
    }

    /// Suspicious transaction report DRAFT from `{case_ids, narrative}`. LOF never files reports.
    pub fn reports_str(&self, body: &Value) -> Result<Value> {
        self.write("POST", "reports/str", body, None)
    }

    /// Currency transaction report DRAFT from `{from, to}`.
    pub fn reports_ctr(&self, body: &Value) -> Result<Value> {
        self.write("POST", "reports/ctr", body, None)
    }

    pub fn reports_list(&self) -> Result<Value> {
        self.send("GET", "reports", None, None)
    }

    /// `format`: `json`, `csv` or `xml`. Returns the raw document text.
    pub fn reports_download(&self, id: &str, format: &str) -> Result<String> {
        if !matches!(format, "json" | "csv" | "xml") {
            return Err(LofError::invalid("format must be json, csv or xml"));
        }
        self.send_text(&format!("reports/{}/download?format={format}", seg(id)?))
    }

    pub fn webhooks_list(&self) -> Result<Value> {
        self.send("GET", "webhooks", None, None)
    }

    /// The `whsec_` secret is in the response and shown once.
    pub fn webhooks_create(&self, url: &str, events: &[&str]) -> Result<Value> {
        let body = json!({ "url": url, "events": events });
        self.write("POST", "webhooks", &body, None)
    }

    pub fn webhooks_delete(&self, id: &str) -> Result<Value> {
        self.delete(&format!("webhooks/{}", seg(id)?))
    }

    pub fn webhooks_test(&self, id: &str) -> Result<Value> {
        self.write(
            "POST",
            &format!("webhooks/{}/test", seg(id)?),
            &json!({}),
            None,
        )
    }

    pub fn webhooks_deliveries(&self, id: &str) -> Result<Value> {
        self.send(
            "GET",
            &format!("webhooks/{}/deliveries", seg(id)?),
            None,
            None,
        )
    }

    /// Sanctions screening. `kind`: `person` or `entity`.
    pub fn screen(
        &self,
        name: &str,
        kind: &str,
        dob: Option<&str>,
        country: Option<&str>,
        threshold: Option<u32>,
    ) -> Result<Value> {
        let mut body = json!({ "name": name, "kind": kind });
        if let Some(d) = dob {
            body["dob"] = json!(d);
        }
        if let Some(c) = country {
            body["country"] = json!(c);
        }
        if let Some(t) = threshold {
            body["threshold"] = json!(t);
        }
        self.write("POST", "screen", &body, None)
    }

    pub fn screen_lists_list(&self) -> Result<Value> {
        self.send("GET", "screen/lists", None, None)
    }

    /// `entries`: `[{name, dob?, note?}]`.
    pub fn screen_lists_create(&self, name: &str, entries: &Value) -> Result<Value> {
        let body = json!({ "name": name, "entries": entries });
        self.write("POST", "screen/lists", &body, None)
    }

    pub fn screen_lists_delete(&self, id: &str) -> Result<Value> {
        self.delete(&format!("screen/lists/{}", seg(id)?))
    }

    pub fn screen_status(&self) -> Result<Value> {
        self.send("GET", "screen/status", None, None)
    }

    /// `kind`: bvn, nin, phone, email, address, dob, account, id_document or free_text. Never card numbers.
    pub fn vault_tokenize(&self, kind: &str, value: &str) -> Result<Value> {
        let body = json!({ "kind": kind, "value": value });
        self.write("POST", "vault/tokenize", &body, None)
    }

    /// Needs an API key with scope `lof_vault`. `reason` is audited.
    pub fn vault_detokenize(&self, token: &str, reason: &str) -> Result<Value> {
        if reason.trim().is_empty() {
            return Err(LofError::invalid("a reason is required to detokenize"));
        }
        let body = json!({ "token": token, "reason": reason });
        self.write("POST", "vault/detokenize", &body, None)
    }

    /// Crypto-erase one token.
    pub fn vault_delete(&self, token: &str) -> Result<Value> {
        self.delete(&format!("vault/{}", seg(token)?))
    }

    pub fn vault_stats(&self) -> Result<Value> {
        self.send("GET", "vault/stats", None, None)
    }

    /// Append to the tamper-evident audit log. `at` is an optional RFC 3339 time.
    pub fn audit_append(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        data: &Value,
        at: Option<&str>,
    ) -> Result<Value> {
        let mut body = json!({ "actor": actor, "action": action, "target": target, "data": data });
        if let Some(a) = at {
            body["at"] = json!(a);
        }
        self.write("POST", "audit/events", &body, None)
    }

    pub fn audit_list(&self, from_seq: Option<i64>, limit: u32) -> Result<Value> {
        let mut q: Vec<String> = Vec::new();
        if let Some(f) = from_seq {
            q.push(format!("from_seq={f}"));
        }
        if limit > 0 {
            q.push(format!("limit={limit}"));
        }
        let path = if q.is_empty() {
            "audit/events".to_string()
        } else {
            format!("audit/events?{}", q.join("&"))
        };
        self.send("GET", &path, None, None)
    }

    /// Server-side chain check: `{ok, head_seq, head_hash, first_bad_seq}`.
    pub fn audit_verify(&self) -> Result<Value> {
        self.send("GET", "audit/verify", None, None)
    }

    /// JSON lines text. Feed the parsed events to [`crate::audit::verify_chain`] to check them locally.
    pub fn audit_export(&self, from_seq: Option<i64>) -> Result<String> {
        match from_seq {
            Some(f) => self.send_text(&format!("audit/export?from_seq={f}")),
            None => self.send_text("audit/export"),
        }
    }

    pub fn rules_list(&self) -> Result<Value> {
        self.send("GET", "rules", None, None)
    }

    pub fn rules_create(&self, rule: &Value) -> Result<Value> {
        self.write("POST", "rules", rule, None)
    }

    pub fn rules_update(&self, id: &str, rule: &Value) -> Result<Value> {
        self.write("PUT", &format!("rules/{}", seg(id)?), rule, None)
    }

    pub fn rules_delete(&self, id: &str) -> Result<Value> {
        self.delete(&format!("rules/{}", seg(id)?))
    }

    /// Decision preview for `rule` against a sample assess `request`.
    pub fn rules_test(&self, rule: &Value, request: &Value) -> Result<Value> {
        let body = json!({ "rule": rule, "request": request });
        self.write("POST", "rules/test", &body, None)
    }

    /// `GET net/policy-bundle`. Sends `If-None-Match` when `etag` is given; `Ok(None)` means 304 (unchanged).
    /// Otherwise returns the bundle and its new ETag. Verify it with [`crate::bundle::verify_bundle`] (the
    /// [`crate::guard::Guard`] does this for you).
    pub fn net_policy_bundle(&self, etag: Option<&str>) -> Result<Option<(Value, Option<String>)>> {
        let extra: Vec<(&str, &str)> = etag.map(|e| ("If-None-Match", e)).into_iter().collect();
        let raw = self.exec("GET", "net/policy-bundle", None, None, &extra)?;
        if raw.status == 304 {
            return Ok(None);
        }
        Ok(Some((parse_body(&raw.text)?, raw.etag)))
    }

    /// `POST net/events` with a batch of `{ip, path, status, ua, at}`. Batches are capped at 500 events.
    pub fn net_events(&self, events: &[Value]) -> Result<Value> {
        if events.len() > 500 {
            return Err(LofError::invalid("at most 500 events per batch"));
        }
        self.write("POST", "net/events", &json!({ "events": events }), None)
    }

    fn delete(&self, path: &str) -> Result<Value> {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        let key = hex(&b);
        self.send("DELETE", path, None, Some(&key))
    }

    // ---- transport ----

    fn write(&self, method: &str, path: &str, body: &Value, idem: Option<String>) -> Result<Value> {
        let key = match idem {
            Some(k) if !k.is_empty() => k,
            _ => {
                let mut b = [0u8; 16];
                OsRng.fill_bytes(&mut b);
                hex(&b)
            }
        };
        self.send(method, path, Some(body), Some(&key))
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        idem: Option<&str>,
    ) -> Result<Value> {
        let raw = self.exec(method, path, body, idem, &[])?;
        parse_body(&raw.text)
    }

    /// Like `send` but returns the body as text (CSV, XML, JSON lines downloads).
    fn send_text(&self, path: &str) -> Result<String> {
        Ok(self.exec("GET", path, None, None, &[])?.text)
    }

    fn exec(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        idem: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<Raw> {
        let url = format!("{}/api/v1/lof/{}", self.base_url, path);
        let payload = body.map(Value::to_string);
        let mut attempt = 0u32;
        loop {
            let mut req = self
                .agent
                .request(method, &url)
                .set("Authorization", &format!("Bearer {}", self.api_key))
                .set("Accept", "application/json")
                .set("User-Agent", "linearjeph-lof-rust/1.1.0");
            if let Some(k) = idem {
                req = req.set("Idempotency-Key", k);
            }
            for (n, v) in extra {
                req = req.set(n, v);
            }
            let result = match &payload {
                Some(p) => req.set("Content-Type", "application/json").send_string(p),
                None => req.call(),
            };
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    let etag = resp.header("ETag").map(str::to_string);
                    let text = resp
                        .into_string()
                        .map_err(|e| LofError::Transport(e.to_string()))?;
                    return Ok(Raw { status, etag, text });
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let retry_after = resp.header("Retry-After").map(str::to_string);
                    let text = resp.into_string().unwrap_or_default();
                    if (code == 429 || code >= 500) && attempt < self.max_retries {
                        std::thread::sleep(self.delay(attempt, retry_after.as_deref()));
                        attempt += 1;
                        continue;
                    }
                    return Err(to_error(code, &text));
                }
                Err(ureq::Error::Transport(t)) => {
                    if attempt < self.max_retries {
                        std::thread::sleep(self.delay(attempt, None));
                        attempt += 1;
                        continue;
                    }
                    return Err(LofError::Transport(t.kind().to_string()));
                }
            }
        }
    }

    fn delay(&self, attempt: u32, retry_after: Option<&str>) -> Duration {
        if let Some(s) = retry_after.and_then(|v| v.trim().parse::<u64>().ok()) {
            return Duration::from_secs(s.min(30));
        }
        let base = self
            .base_delay
            .saturating_mul(1u32 << attempt.min(6))
            .min(Duration::from_secs(8));
        let half = base / 2;
        let jitter_ms =
            u64::from(OsRng.next_u32()) % (u64::try_from(half.as_millis()).unwrap_or(0) + 1);
        half + Duration::from_millis(jitter_ms)
    }
}

fn parse_body(text: &str) -> Result<Value> {
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(LofError::Transport(
            "response was not a JSON object".to_string(),
        )),
    }
}

fn to_error(status: u16, body: &str) -> LofError {
    let mut code = format!("http_{status}");
    let mut message = format!("request failed with status {status}");
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(c) = v.pointer("/error/code").and_then(Value::as_str) {
            code = c.to_string();
        }
        if let Some(m) = v.pointer("/error/message").and_then(Value::as_str) {
            message = m.to_string();
        }
    }
    LofError::Api {
        status,
        code,
        message,
    }
}
