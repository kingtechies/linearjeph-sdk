//! Framework-neutral guard: evaluates the signed policy bundle locally for each request with the reference
//! evaluator in [`crate::firewall`] (contract sections O, P and R; `docs/lof/vectors-v2-firewall.json`).
//!
//! Decisions: `Allow`, `Challenge` (401 + `LOF-Challenge: required`), `Block` (403), `RateLimited` (429 +
//! `Retry-After`). Every decision carries `LOF-Request-Id`, and `rule` / `reason` hold the evaluator's stable
//! codes (for example `route:7.country_deny` / `country_deny`).
//!
//! With no bundle loaded the guard fails open by default (`GuardConfig::fail_open`, reason `no_bundle`);
//! failing closed answers 503 with reason `bundle_unavailable`.

use crate::bundle::{Bundle, Route};
use crate::error::Result;
use crate::firewall::{self, EvalRequest, Verdict};
use crate::lof::hex;
use crate::waf;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

/// What the guard decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Challenge,
    Block,
    RateLimited,
    Tarpit,
}

/// Bot class supplied by the caller (for example from LOF bot classification); `Human` when unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BotClass {
    #[default]
    Human,
    VerifiedBot,
    Bot,
}

/// Coarse class from a User-Agent string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UaClass {
    Human,
    Bot,
    AiAgent,
}

const AI_TOKENS: &[&str] = &[
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "claude-user",
    "claude-web",
    "anthropic-ai",
    "perplexitybot",
    "perplexity-user",
    "google-extended",
    "ccbot",
    "bytespider",
    "cohere-ai",
    "meta-externalagent",
];
const BOT_TOKENS: &[&str] = &[
    "bot",
    "crawler",
    "spider",
    "curl/",
    "wget/",
    "python-requests",
    "go-http-client",
    "headless",
    "phantomjs",
    "selenium",
    "puppeteer",
    "playwright",
    "scrapy",
    "httpclient",
];

/// Classify a User-Agent. A UA is trivially spoofable: treat this as one signal, not proof.
#[must_use]
pub fn classify_user_agent(ua: &str) -> UaClass {
    let l = ua.to_ascii_lowercase();
    if AI_TOKENS.iter().any(|t| l.contains(t)) {
        UaClass::AiAgent
    } else if BOT_TOKENS.iter().any(|t| l.contains(t)) {
        UaClass::Bot
    } else {
        UaClass::Human
    }
}

/// The request facts the guard needs. Fill what you know; unknown fields stay at their defaults.
#[derive(Debug, Clone, Default)]
pub struct GuardRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub ip: Option<IpAddr>,
    /// ISO 3166 alpha-2, from your edge or geo database.
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub is_tor: bool,
    pub is_datacenter: bool,
    /// Authenticated account id for per-account rate limits.
    pub account: Option<String>,
    pub user_agent: Option<String>,
    pub body_len: u64,
    /// String values pulled from the JSON body (see [`crate::waf::json_strings`]).
    pub strings: Vec<String>,
    pub bot: BotClass,
    /// Explicit bot verdict (`human|likely_human|suspicious|bot|ai_agent|verified_bot`); wins over `bot`.
    pub bot_verdict: Option<String>,
    /// `Some(true)` marks the request as an AI agent when no verdict is given. `None` = rely on the
    /// bundle's `ai_agent_uas` list.
    pub ai_agent: Option<bool>,
    /// `lofh1_` device token, matched by `device` bans and allow entries.
    pub device_token: Option<String>,
    /// TLS fingerprints, matched by `ja3` / `ja4` bans.
    pub ja3: Option<String>,
    pub ja4: Option<String>,
    /// Request counts in the route's window including this one. `None` = the guard counts in memory.
    pub rate_ip_count: Option<u64>,
    pub rate_account_count: Option<u64>,
    /// A valid challenge pass was presented.
    pub challenge_passed: bool,
    /// Raw `lofc_` pass from the `LOF-Challenge-Token` header (the tower layer fills it). Used only when
    /// `challenge_passed` is false and a verifier is set with [`Guard::set_pass_verifier`]; never trusted unverified.
    pub pass_token: Option<String>,
    /// Unix seconds; `0` = now.
    pub now: i64,
}

/// A decision plus everything an adapter needs to answer.
#[derive(Debug, Clone)]
pub struct Decision {
    pub action: Action,
    pub status: u16,
    pub reason: String,
    /// Where the decision came from (`ban:12`, `route:7.rate`, `lockdown.money`, ...); `None` when no rule.
    pub rule: Option<String>,
    pub request_id: String,
    pub retry_after: Option<u64>,
    pub delay_ms: Option<u64>,
    /// Response headers to set (always includes `LOF-Request-Id`).
    pub headers: Vec<(String, String)>,
    /// Index of the matched route in the bundle.
    pub route: Option<usize>,
    /// Event to run through `assess` for this request (when the route asks for it and no assessor is set).
    pub assess_event: Option<String>,
    /// WAF rule ids that matched (also in report mode).
    pub waf_hits: Vec<&'static str>,
}

impl Decision {
    #[must_use]
    pub fn allowed(&self) -> bool {
        self.action == Action::Allow
    }
}

/// Guard configuration.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// `lofbk_...` bundle key; bundles are refused when the signature does not verify.
    pub bundle_key: String,
    /// Allow when no bundle is loaded (default true, with `notes`); otherwise block.
    pub fail_open: bool,
    pub waf_threshold: u32,
    pub tarpit_ms: u64,
    /// Bounded queue of events awaiting upload.
    pub event_queue_cap: usize,
}

impl GuardConfig {
    #[must_use]
    pub fn new(bundle_key: &str) -> Self {
        Self {
            bundle_key: bundle_key.to_string(),
            fail_open: true,
            waf_threshold: waf::DEFAULT_THRESHOLD,
            tarpit_ms: 2000,
            event_queue_cap: 1000,
        }
    }
}

/// Optional hook that runs LOF `assess` for routes with `assess_event`. Return the decision string
/// (`allow`, `step_up`, `review`, `deny`) or `None` on timeout or error (fail-open).
/// Hook that verifies a `lofc_` pass (for example through `bot/verify`). Return `true` only for a valid pass.
pub type PassVerifier = Box<dyn Fn(&str) -> bool + Send + Sync>;

pub type Assessor = Box<dyn Fn(&str, &GuardRequest) -> Option<String> + Send + Sync>;

#[derive(Default)]
struct Meta {
    etag: Option<String>,
    fetched_at: i64,
}

/// The guard. Cheap to share behind an `Arc`.
pub struct Guard {
    cfg: GuardConfig,
    bundle: RwLock<Option<Arc<Bundle>>>,
    meta: Mutex<Meta>,
    rate: Mutex<HashMap<(usize, String), (i64, u64)>>,
    events: Mutex<VecDeque<Value>>,
    assessor: RwLock<Option<Assessor>>,
    pass_verifier: RwLock<Option<PassVerifier>>,
}

/// Bundle cache lifetime in seconds.
pub const BUNDLE_TTL_S: i64 = 60;

fn req_id() -> String {
    format!("req_{}", hex(&crate::random_bytes(8)))
}

impl Guard {
    #[must_use]
    pub fn new(cfg: GuardConfig) -> Self {
        Self {
            cfg,
            bundle: RwLock::new(None),
            meta: Mutex::new(Meta::default()),
            rate: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::new()),
            assessor: RwLock::new(None),
            pass_verifier: RwLock::new(None),
        }
    }

    /// Verify and install a bundle fetched from `GET net/policy-bundle`.
    pub fn set_bundle(&self, value: &Value) -> Result<()> {
        let b = Bundle::from_signed(value, &self.cfg.bundle_key)?;
        if let Ok(mut g) = self.bundle.write() {
            *g = Some(Arc::new(b));
        }
        Ok(())
    }

    #[must_use]
    pub fn has_bundle(&self) -> bool {
        self.bundle.read().is_ok_and(|g| g.is_some())
    }

    /// Install the verifier for passes read from `LOF-Challenge-Token`. Without one the header is ignored.
    pub fn set_pass_verifier(&self, v: PassVerifier) {
        if let Ok(mut g) = self.pass_verifier.write() {
            *g = Some(v);
        }
    }

    fn resolve_pass(&self, req: &GuardRequest) -> bool {
        if req.challenge_passed {
            return true;
        }
        let Some(t) = req.pass_token.as_deref().map(str::trim) else {
            return false;
        };
        if !t.starts_with("lofc_") || t.len() >= 2048 {
            return false;
        }
        self.pass_verifier
            .read()
            .ok()
            .is_some_and(|g| g.as_ref().is_some_and(|f| f(t)))
    }

    pub fn set_assessor(&self, a: Assessor) {
        if let Ok(mut g) = self.assessor.write() {
            *g = Some(a);
        }
    }

    /// Fetch (ETag, 60 s cache) and install the bundle. On any error the previous bundle stays active
    /// (fail-open) and the error is returned for logging. Returns `true` when a new bundle was installed.
    #[cfg(feature = "client")]
    pub fn refresh(&self, client: &crate::client::Client, now: i64) -> Result<bool> {
        let etag = {
            let Ok(m) = self.meta.lock() else {
                return Ok(false);
            };
            if self.has_bundle() && now - m.fetched_at < BUNDLE_TTL_S {
                return Ok(false);
            }
            m.etag.clone()
        };
        let got = client.net_policy_bundle(etag.as_deref())?;
        let mut installed = false;
        if let Some((bundle, new_etag)) = got {
            self.set_bundle(&bundle)?;
            if let Ok(mut m) = self.meta.lock() {
                m.etag = new_etag;
            }
            installed = true;
        }
        if let Ok(mut m) = self.meta.lock() {
            m.fetched_at = now;
        }
        Ok(installed)
    }

    /// Queue an event for the next upload (oldest events are dropped when the queue is full).
    pub fn record(&self, req: &GuardRequest, status: u16) {
        let at = if req.now == 0 {
            crate::now_unix()
        } else {
            req.now
        };
        let ev = json!({
            "ip": req.ip.map(|i| i.to_string()),
            "path": req.path,
            "status": status,
            "ua": req.user_agent.as_deref().map(|u| u.chars().take(200).collect::<String>()),
            "at": at,
        });
        if let Ok(mut q) = self.events.lock() {
            if q.len() >= self.cfg.event_queue_cap.max(1) {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    /// Take up to `max` queued events for `POST net/events`.
    pub fn drain_events(&self, max: usize) -> Vec<Value> {
        let Ok(mut q) = self.events.lock() else {
            return Vec::new();
        };
        let n = max.min(q.len());
        q.drain(..n).collect()
    }

    #[must_use]
    pub fn queued_events(&self) -> usize {
        self.events.lock().map_or(0, |q| q.len())
    }

    /// Upload queued events in one batch; events are put back (up to the cap) if the upload fails.
    #[cfg(feature = "client")]
    pub fn flush_events(&self, client: &crate::client::Client, max: usize) -> Result<usize> {
        let batch = self.drain_events(max);
        if batch.is_empty() {
            return Ok(0);
        }
        match client.net_events(&batch) {
            Ok(_) => Ok(batch.len()),
            Err(e) => {
                if let Ok(mut q) = self.events.lock() {
                    for ev in batch.into_iter().rev() {
                        if q.len() < self.cfg.event_queue_cap {
                            q.push_front(ev);
                        }
                    }
                }
                Err(e)
            }
        }
    }

    fn decision(&self, action: Action, reason: &str, id: &str, route: Option<usize>) -> Decision {
        let (status, mut headers) = match action {
            Action::Allow => (200, vec![]),
            Action::Challenge => (
                401,
                vec![("LOF-Challenge".to_string(), "required".to_string())],
            ),
            Action::Block | Action::Tarpit => (403, vec![]),
            Action::RateLimited => (429, vec![]),
        };
        headers.insert(0, ("LOF-Request-Id".to_string(), id.to_string()));
        Decision {
            action,
            status,
            reason: reason.to_string(),
            rule: None,
            request_id: id.to_string(),
            retry_after: None,
            delay_ms: (action == Action::Tarpit).then_some(self.cfg.tarpit_ms),
            headers,
            route,
            assess_event: None,
            waf_hits: Vec::new(),
        }
    }

    /// Decide one request.
    #[must_use]
    pub fn decide(&self, req: &GuardRequest) -> Decision {
        let resolved;
        let req = if !req.challenge_passed && self.resolve_pass(req) {
            resolved = GuardRequest {
                challenge_passed: true,
                ..req.clone()
            };
            &resolved
        } else {
            req
        };
        let id = req_id();
        let bundle = self.bundle.read().ok().and_then(|g| g.clone());
        let Some(bundle) = bundle else {
            return if self.cfg.fail_open {
                self.decision(Action::Allow, "no_bundle", &id, None)
            } else {
                let mut d = self.decision(Action::Block, "bundle_unavailable", &id, None);
                d.status = 503;
                d
            };
        };
        let now = if req.now == 0 {
            crate::now_unix()
        } else {
            req.now
        };
        let mut d = self.evaluate(&bundle, req, now, &id);
        if d.action != Action::Allow {
            d.headers.retain(|(n, _)| n != "Retry-After");
            if let Some(r) = d.retry_after {
                d.headers.push(("Retry-After".to_string(), r.to_string()));
            }
        }
        d
    }

    fn eval_request(req: &GuardRequest, now: i64) -> EvalRequest {
        let verdict = req.bot_verdict.clone().or_else(|| match req.bot {
            BotClass::VerifiedBot => Some("verified_bot".to_string()),
            BotClass::Bot => Some("bot".to_string()),
            BotClass::Human if req.ai_agent == Some(true) => Some("ai_agent".to_string()),
            BotClass::Human => None,
        });
        EvalRequest {
            method: req.method.to_ascii_uppercase(),
            path: if req.path.is_empty() {
                "/".into()
            } else {
                req.path.clone()
            },
            ip: req.ip.map(|i| match i {
                IpAddr::V6(v) => v.to_ipv4_mapped().map_or(i, IpAddr::V4),
                v4 => v4,
            }),
            country: req.country.as_deref().unwrap_or("").to_ascii_uppercase(),
            asn: req.asn.map(i64::from),
            ua: req.user_agent.clone().unwrap_or_default(),
            account_ref: req.account.clone().unwrap_or_default(),
            device_token: req.device_token.clone().unwrap_or_default(),
            ja3: req.ja3.as_deref().unwrap_or("").to_lowercase(),
            ja4: req.ja4.as_deref().unwrap_or("").to_lowercase(),
            body_kb: Some(i64::try_from(req.body_len.div_ceil(1024)).unwrap_or(i64::MAX)),
            at: now,
            bot_verdict: verdict,
            rate_ip_count: 0,
            rate_account_count: 0,
            waf_hit: None,
            challenge_passed: req.challenge_passed,
            is_tor: req.is_tor,
            is_datacenter: req.is_datacenter,
        }
    }

    fn evaluate(&self, b: &Bundle, req: &GuardRequest, now: i64, id: &str) -> Decision {
        let mut er = Self::eval_request(req, now);
        let mut retry = None;
        let mut waf_hits: Vec<&'static str> = Vec::new();
        if let Some((idx, route)) = b.match_route(&er.method, &er.path) {
            let rules = &route.rules;
            if let Some(rate) = &rules.rate {
                let (ip_n, acc_n, r) = self.rate_counts(idx, rate, req, now);
                er.rate_ip_count = ip_n;
                er.rate_account_count = acc_n;
                retry = Some(r);
            }
            if matches!(rules.waf.as_deref(), Some("report" | "block")) {
                let mut inputs: Vec<&str> = vec![req.path.as_str()];
                if let Some(q) = &req.query {
                    inputs.push(q);
                }
                inputs.extend(req.strings.iter().map(String::as_str));
                let v = waf::inspect(&inputs);
                waf_hits = v.hits.clone();
                if v.score >= self.cfg.waf_threshold {
                    er.waf_hit = v.hits.first().map(|h| (*h).to_string());
                }
            }
        }
        if let Some(n) = req.rate_ip_count {
            er.rate_ip_count = i64::try_from(n).unwrap_or(i64::MAX);
        }
        if let Some(n) = req.rate_account_count {
            er.rate_account_count = i64::try_from(n).unwrap_or(i64::MAX);
        }

        let ev = firewall::evaluate(b, &er);
        let action = match ev.decision {
            Verdict::Allow => Action::Allow,
            Verdict::Challenge => Action::Challenge,
            Verdict::Block => Action::Block,
            Verdict::RateLimited => Action::RateLimited,
        };
        let mut d = self.decision(action, &ev.reason, id, ev.route);
        d.rule = ev.rule.clone();
        d.waf_hits = waf_hits;
        if action == Action::RateLimited {
            d.retry_after = retry;
        }
        if action == Action::Allow {
            if let Some(event) = ev.reason.strip_prefix("assess:") {
                let verdict = self
                    .assessor
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|f| f(event, req)));
                match verdict.as_deref() {
                    Some("deny") => {
                        let mut x = self.decision(Action::Block, "assess_deny", id, ev.route);
                        x.rule = ev.rule;
                        x.waf_hits = d.waf_hits;
                        return x;
                    }
                    Some("review" | "step_up") if !req.challenge_passed => {
                        let mut x =
                            self.decision(Action::Challenge, "assess_step_up", id, ev.route);
                        x.rule = ev.rule;
                        x.waf_hits = d.waf_hits;
                        return x;
                    }
                    Some(_) => {}
                    None => d.assess_event = Some(event.to_string()),
                }
            }
        }
        d
    }

    /// Fixed-window counters per route and client, counting this request. Returns
    /// `(ip_count, account_count, retry_after_s)`.
    fn rate_counts(
        &self,
        idx: usize,
        rate: &crate::bundle::RateRule,
        req: &GuardRequest,
        now: i64,
    ) -> (i64, i64, u64) {
        let window = rate.window_s.filter(|w| *w > 0).unwrap_or(60);
        let bucket = now.div_euclid(window);
        let retry = u64::try_from(window - now.rem_euclid(window)).unwrap_or(1);
        let mut checks: Vec<(String, bool)> = Vec::new();
        if rate.per_ip.is_some_and(|n| n != 0) {
            if let Some(ip) = req.ip {
                checks.push((format!("ip:{ip}"), true));
            }
        }
        if rate.per_account.is_some_and(|n| n != 0) {
            if let Some(acc) = req.account.as_deref().filter(|a| !a.is_empty()) {
                checks.push((format!("acc:{acc}"), false));
            }
        }
        let Ok(mut map) = self.rate.lock() else {
            return (0, 0, retry);
        };
        if map.len() > 50_000 {
            map.retain(|_, (b, _)| *b >= bucket);
        }
        let (mut ip_n, mut acc_n) = (0, 0);
        for (key, is_ip) in checks {
            let e = map.entry((idx, key)).or_insert((bucket, 0));
            if e.0 != bucket {
                *e = (bucket, 0);
            }
            e.1 += 1;
            let n = i64::try_from(e.1).unwrap_or(i64::MAX);
            if is_ip {
                ip_n = n;
            } else {
                acc_n = n;
            }
        }
        (ip_n, acc_n, retry)
    }
}

/// Convenience for adapters: the matched route, if any.
#[must_use]
pub fn route_of<'a>(bundle: &'a Bundle, d: &Decision) -> Option<&'a Route> {
    d.route.and_then(|i| bundle.routes.get(i))
}
