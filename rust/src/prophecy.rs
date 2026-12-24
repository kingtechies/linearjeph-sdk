//! Blocking, server-side client for Prophecy: report, refresh, live and the oracle tools.
//!
//! It uses a project secret key (`ljp_sk_...`). Never put the key in a browser, mobile app or other client; this
//! module does not compile for Android, iOS or wasm. Errors are [`LofError`] and never contain the key or your input.
//! Requests are retried on 429, 5xx and network errors with backoff, honouring `Retry-After`.

#[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
compile_error!("linearjeph_lof::prophecy is for servers only: a secret key must never ship in an app. Disable the `client` feature.");

#[path = "prophecy_tools.rs"]
pub mod tool;

use crate::error::{LofError, Result};
use aes_gcm::aead::{rand_core::RngCore, OsRng};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub const DEFAULT_BASE_URL: &str = "https://linearjeph.cc";
const TOOLS_PATH: &str = "oracle/tools";

/// A term used in a result and what it means.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Word {
    pub term: String,
    pub meaning: String,
}

/// A result in everyday words. `trust` says how far to rely on it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Plain {
    pub what: String,
    pub means: String,
    pub next: String,
    pub trust: String,
    pub words: Vec<Word>,
}

/// What every oracle tool returns. Unknown fields are ignored here and kept in `raw`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OracleResult {
    pub tool: String,
    pub title: String,
    /// `evidence`, `framework` or `tradition`.
    pub basis: String,
    pub note: String,
    pub version: String,
    /// `None` when the server sends none.
    pub plain: Option<Plain>,
    pub summary: String,
    pub sections: Vec<Value>,
    pub actions: Vec<Value>,
    pub sources: Vec<Value>,
    pub confidence: String,
    pub limits: Vec<Value>,
    pub data: Value,
    /// The whole answer, including fields added after this release.
    #[serde(skip)]
    pub raw: Value,
}

pub struct Client {
    secret_key: String,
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

impl Client {
    pub fn new(secret_key: &str, base_url: Option<&str>) -> Result<Self> {
        if secret_key.trim().is_empty() {
            return Err(LofError::invalid(
                "secret key required (LINEARJEPH_SECRET_KEY)",
            ));
        }
        let base = base_url
            .filter(|b| !b.trim().is_empty())
            .unwrap_or(DEFAULT_BASE_URL)
            .trim()
            .trim_end_matches('/')
            .to_string();
        let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
            .iter()
            .any(|p| {
                base.strip_prefix(p)
                    .is_some_and(|r| r.is_empty() || r.starts_with(':') || r.starts_with('/'))
            });
        if !base.starts_with("https://") && !local {
            return Err(LofError::invalid(
                "base url must be https (http is allowed for localhost only)",
            ));
        }
        Ok(Self {
            secret_key: secret_key.trim().to_string(),
            base_url: base,
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(15))
                .redirects(0)
                .build(),
            max_retries: 3,
            base_delay: Duration::from_millis(250),
        })
    }

    /// Reads `LINEARJEPH_SECRET_KEY` and optional `LINEARJEPH_ENDPOINT`.
    pub fn from_env() -> Result<Self> {
        let key = std::env::var("LINEARJEPH_SECRET_KEY").unwrap_or_default();
        Self::new(&key, std::env::var("LINEARJEPH_ENDPOINT").ok().as_deref())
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

    /// Latest report; a section name (for example "revenue") narrows it.
    pub fn report(&self, section: Option<&str>) -> Result<Value> {
        let mut path = "sdk/report".to_string();
        if let Some(s) = section.filter(|s| !s.is_empty()) {
            path.push_str("?section=");
            path.push_str(&encode(s));
        }
        self.send("GET", &path, None)
    }

    /// Queues a new report build.
    pub fn refresh(&self) -> Result<Value> {
        self.send("POST", "sdk/refresh", Some(&json!({})))
    }

    /// Realtime counters.
    pub fn live(&self) -> Result<Value> {
        self.send("GET", "sdk/live", None)
    }

    /// The public tool catalogue: version, groups and tools. No key is sent.
    pub fn oracle_tools(&self) -> Result<Value> {
        self.send("GET", TOOLS_PATH, None)
    }

    /// Runs any oracle tool (see [`tool`]), including ones added after this release. `input` is a JSON object, or
    /// `Value::Null` for none; dates are strings like `2027-01-31` or `2027-01-31T14:30:00+01:00`. `save` keeps the
    /// result in the project's history.
    pub fn oracle(&self, tool: &str, input: &Value, save: bool) -> Result<OracleResult> {
        let key = if save { Some(idempotency(None)?) } else { None };
        self.run(tool, input, key)
    }

    /// Like [`Client::oracle`] with `save`, using your own Idempotency-Key so that your own repeats are safe too.
    pub fn oracle_saved(
        &self,
        tool: &str,
        input: &Value,
        idempotency_key: &str,
    ) -> Result<OracleResult> {
        self.run(tool, input, Some(idempotency(Some(idempotency_key))?))
    }

    fn run(&self, tool: &str, input: &Value, key: Option<String>) -> Result<OracleResult> {
        let empty = json!({});
        let input = if input.is_null() { &empty } else { input };
        let mut body = json!({ "tool": tool, "input": input });
        if key.is_some() {
            body["save"] = Value::Bool(true);
        }
        let raw = self.send_keyed("POST", "sdk/oracle", Some(&body), key.as_deref())?;
        let mut out = OracleResult::deserialize(&raw)
            .map_err(|_| LofError::Transport("unexpected oracle response".to_string()))?;
        out.raw = raw;
        Ok(out)
    }

    /// A question in everyday words. The answer suggests the tools to use, or asks what you mean.
    /// `traditions` limits suggestions to those traditions; pass `&[]` for business tools only. Do not log or store it.
    pub fn ask(&self, question: &str, traditions: &[&str]) -> Result<OracleResult> {
        let mut input = json!({ "question": question });
        if !traditions.is_empty() {
            input["traditions"] = json!(traditions);
        }
        self.oracle(tool::START_ASK, &input, false)
    }

    /// `start.ask` with a topic picked from `start.topics`, in place of a question.
    pub fn ask_topic(&self, topic: &str) -> Result<OracleResult> {
        self.oracle(tool::START_ASK, &json!({ "topic": topic }), false)
    }

    /// The decision log: `{"decisions": [...], "max": 500}`. status: open, due, reviewed or dropped.
    pub fn decisions(&self, status: Option<&str>) -> Result<Value> {
        let mut path = "sdk/decisions".to_string();
        if let Some(s) = status.filter(|s| !s.is_empty()) {
            path.push_str("?status=");
            path.push_str(&encode(s));
        }
        self.send("GET", &path, None)
    }

    /// Saves a forecast to check later: `{"decision", "result"}`. Fields: title, metric, low, likely, high and
    /// optionally baseline, review_on (`2027-01-31`), probability (0-1), kill_value, note. The Idempotency-Key (yours,
    /// or a random one) is reused on retries.
    pub fn create_decision(
        &self,
        decision: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let key = idempotency(idempotency_key)?;
        self.send_keyed("POST", "sdk/decisions", Some(decision), Some(&key))
    }

    /// Changes actual, status (open, dropped, reviewed), review_on or note: `{"decision"}`.
    pub fn update_decision(&self, id: u64, changes: &Value) -> Result<Value> {
        if id == 0 {
            return Err(LofError::invalid(
                "decision id must be a positive whole number",
            ));
        }
        self.send("PATCH", &format!("sdk/decisions/{id}"), Some(changes))
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        self.send_keyed(method, path, body, None)
    }

    fn send_keyed(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        key: Option<&str>,
    ) -> Result<Value> {
        let url = format!("{}/api/v1/prophecy/{}", self.base_url, path);
        let payload = body.map(Value::to_string);
        let mut attempt = 0u32;
        loop {
            let mut req = self
                .agent
                .request(method, &url)
                .set("Accept", "application/json")
                .set(
                    "User-Agent",
                    concat!("linearjeph-prophecy-rust/", env!("CARGO_PKG_VERSION")),
                );
            if path != TOOLS_PATH {
                req = req.set("Authorization", &format!("Bearer {}", self.secret_key));
            }
            if let Some(k) = key {
                req = req.set("Idempotency-Key", k);
            }
            let result = match &payload {
                Some(p) => req.set("Content-Type", "application/json").send_string(p),
                None => req.call(),
            };
            let retry_after = match result {
                Ok(resp) => {
                    let text = resp
                        .into_string()
                        .map_err(|e| LofError::Transport(e.kind().to_string()))?;
                    return match serde_json::from_str::<Value>(&text) {
                        Ok(v @ Value::Object(_)) => Ok(v),
                        _ => Err(LofError::Transport(
                            "response was not a JSON object".to_string(),
                        )),
                    };
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let after = resp
                        .header("Retry-After")
                        .and_then(|v| v.trim().parse().ok());
                    if !((code == 429 || code >= 500) && attempt < self.max_retries) {
                        return Err(to_error(code, &resp.into_string().unwrap_or_default()));
                    }
                    after
                }
                Err(ureq::Error::Transport(t)) => {
                    if attempt >= self.max_retries {
                        return Err(LofError::Transport(t.kind().to_string()));
                    }
                    None
                }
            };
            std::thread::sleep(self.delay(attempt, retry_after));
            attempt += 1;
        }
    }

    fn delay(&self, attempt: u32, retry_after: Option<u64>) -> Duration {
        if let Some(s) = retry_after {
            return Duration::from_secs(s.min(30));
        }
        let half = self
            .base_delay
            .saturating_mul(1u32 << attempt.min(6))
            .min(Duration::from_secs(8))
            / 2;
        let jitter =
            u64::from(OsRng.next_u32()) % (u64::try_from(half.as_millis()).unwrap_or(0) + 1);
        half + Duration::from_millis(jitter)
    }
}

fn encode(s: &str) -> String {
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

fn idempotency(own: Option<&str>) -> Result<String> {
    let Some(k) = own else {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        return Ok(b.iter().map(|x| format!("{x:02x}")).collect());
    };
    if k.is_empty() || k.len() > 200 || !k.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(LofError::invalid(
            "idempotency key must be 1 to 200 printable characters without spaces",
        ));
    }
    Ok(k.to_string())
}

/// Only the server's own message is shown: a raw error body could repeat the input.
fn to_error(status: u16, body: &str) -> LofError {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let text = |p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_string);
    LofError::Api {
        status,
        code: text("/error/code").unwrap_or_else(|| format!("http_{status}")),
        message: text("/error/message")
            .unwrap_or_else(|| format!("request failed with status {status}")),
    }
}
