//! Policy bundle (contract sections O and R): signature check, parsing, glob and CIDR matching.
//!
//! `signature = hex(HMAC-SHA256(bundle_key_bytes, canonical(bundle without "signature")))`. Canonical JSON
//! has sorted keys, no spaces, raw UTF-8 and integers only. The key is the UTF-8 bytes of the whole
//! `lofbk_...` string.

use crate::canon::canonical;
use crate::crypto::hmac_sha256;
use crate::error::{LofError, Result};
use crate::lof::{hex, unhex};
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;

/// Canonical JSON of a bundle without its `signature` member.
pub fn canonical_bundle(bundle: &Value) -> Result<String> {
    let mut v = bundle.clone();
    match v.as_object_mut() {
        Some(m) => {
            m.remove("signature");
        }
        None => return Err(LofError::invalid("bundle must be a JSON object")),
    }
    canonical(&v, false)
}

fn key_ok(key: &str) -> bool {
    key.strip_prefix("lofbk_").is_some_and(|r| {
        r.len() == 43
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Hex signature for a bundle (what the server computes).
pub fn sign_bundle(bundle: &Value, key: &str) -> Result<String> {
    if !key_ok(key) {
        return Err(LofError::invalid(
            "bundle key must be lofbk_ + 43 base64url chars",
        ));
    }
    Ok(hex(&hmac_sha256(
        key.as_bytes(),
        canonical_bundle(bundle)?.as_bytes(),
    )))
}

/// Constant-time signature check. `false` for any malformed input.
#[must_use]
pub fn verify_bundle(bundle: &Value, key: &str) -> bool {
    let Some(sig) = bundle.get("signature").and_then(Value::as_str) else {
        return false;
    };
    let Some(got) = unhex(sig) else { return false };
    match sign_bundle(bundle, key).ok().and_then(|s| unhex(&s)) {
        Some(want) => crate::ct_eq(&got, &want),
        None => false,
    }
}

fn val_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Text form of a bundle value, like the server's `str(value)`.
pub(crate) fn val_str(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        other => other.to_string(),
    }
}

/// How a value shows up inside a rule id such as `ban:12` (`None` for null, like the server).
pub(crate) fn id_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        other => val_str(other),
    }
}

fn strs<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    let v: Option<Vec<Value>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default().iter().map(val_str).collect())
}

fn ints<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<i64>, D::Error> {
    let v: Option<Vec<Value>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default().iter().filter_map(val_i64).collect())
}

fn opt_int<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<i64>, D::Error> {
    let v: Option<Value> = Option::deserialize(d)?;
    Ok(v.as_ref().and_then(val_i64))
}

fn truthy<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    let v: Option<Value> = Option::deserialize(d)?;
    Ok(match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    })
}

fn opt_str<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let v: Option<Value> = Option::deserialize(d)?;
    Ok(match v {
        None | Some(Value::Null) => None,
        Some(other) => Some(val_str(&other)),
    })
}

/// Request-rate rule. Counts are supplied per request (`rate_ip_count`, `rate_account_count`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RateRule {
    #[serde(default, deserialize_with = "opt_int")]
    pub per_ip: Option<i64>,
    #[serde(default, deserialize_with = "opt_int")]
    pub per_account: Option<i64>,
    #[serde(default, deserialize_with = "opt_int")]
    pub window_s: Option<i64>,
}

/// Allowed hours: `allow` is a list of `["08:00","20:00"]` windows in time zone `tz`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Hours {
    #[serde(default, deserialize_with = "opt_str")]
    pub tz: Option<String>,
    #[serde(default, deserialize_with = "window_list")]
    pub allow: Vec<Vec<String>>,
}

fn window_list<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<Vec<String>>, D::Error> {
    let v: Option<Vec<Vec<Value>>> = Option::deserialize(d)?;
    Ok(v.unwrap_or_default()
        .iter()
        .map(|w| w.iter().map(val_str).collect())
        .collect())
}

/// Rules of one route (contract section O; the server evaluates them in the order of the fields below).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Rules {
    #[serde(default, deserialize_with = "strs")]
    pub ip_deny: Vec<String>,
    #[serde(default, deserialize_with = "strs")]
    pub ip_allow: Vec<String>,
    #[serde(default, deserialize_with = "strs")]
    pub country_deny: Vec<String>,
    #[serde(default, deserialize_with = "strs")]
    pub country_allow: Vec<String>,
    #[serde(default, deserialize_with = "ints")]
    pub asn_deny: Vec<i64>,
    #[serde(default, deserialize_with = "truthy")]
    pub block_tor: bool,
    #[serde(default, deserialize_with = "truthy")]
    pub block_datacenter: bool,
    /// `allow`, `challenge` or `block`.
    #[serde(default, deserialize_with = "opt_str")]
    pub ai_agents: Option<String>,
    /// `allow`, `allow_verified`, `challenge` or `block`.
    #[serde(default, deserialize_with = "opt_str")]
    pub bots: Option<String>,
    #[serde(default)]
    pub rate: Option<RateRule>,
    #[serde(default)]
    pub hours: Option<Hours>,
    #[serde(default, deserialize_with = "opt_int")]
    pub max_body_kb: Option<i64>,
    /// `off`, `report` or `block`.
    #[serde(default, deserialize_with = "opt_str")]
    pub waf: Option<String>,
    #[serde(default, deserialize_with = "truthy")]
    pub require_challenge: bool,
    #[serde(default, deserialize_with = "opt_str")]
    pub assess_event: Option<String>,
}

/// One route entry.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Route {
    #[serde(default)]
    pub id: Value,
    #[serde(default)]
    pub pattern: String,
    #[serde(default, deserialize_with = "strs")]
    pub methods: Vec<String>,
    #[serde(default, deserialize_with = "opt_str")]
    pub label: Option<String>,
    /// `enforce` (default) or `report`: a report route never enforces.
    #[serde(default, deserialize_with = "opt_str")]
    pub mode: Option<String>,
    /// Subject to the money kill switch.
    #[serde(default, deserialize_with = "truthy")]
    pub money: bool,
    #[serde(default)]
    pub rules: Rules,
}

impl Route {
    /// Method (empty list = any, case-insensitive) and path match.
    #[must_use]
    pub fn matches(&self, method: &str, path: &str) -> bool {
        (self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            && glob_match(&self.pattern, path)
    }
}

/// A ban entry. `scope` is `"app"` (whole app) or `{"routes": [ids]}`; a bare id list is accepted too.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Ban {
    #[serde(default)]
    pub id: Value,
    #[serde(default, deserialize_with = "opt_str")]
    pub kind: Option<String>,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub scope: Value,
    /// `block`, `challenge`, `step_up` or `review`.
    #[serde(default, deserialize_with = "opt_str")]
    pub action: Option<String>,
    #[serde(default, deserialize_with = "opt_int")]
    pub expires_at: Option<i64>,
}

/// Allow-list entry (wins over bans and the maintenance lockdown).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AllowEntry {
    #[serde(default, deserialize_with = "opt_str")]
    pub kind: Option<String>,
    #[serde(default)]
    pub value: Value,
    #[serde(default, deserialize_with = "opt_int")]
    pub expires_at: Option<i64>,
}

/// Maintenance lockdown.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Maintenance {
    #[serde(default, deserialize_with = "truthy")]
    pub active: bool,
    #[serde(default, deserialize_with = "strs")]
    pub allow_ips: Vec<String>,
    #[serde(default, deserialize_with = "strs")]
    pub allow_paths: Vec<String>,
}

/// `{"active": bool}` money kill switch.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MoneyLock {
    #[serde(default, deserialize_with = "truthy")]
    pub active: bool,
}

/// Top-level `lockdown`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Lockdown {
    #[serde(default)]
    pub maintenance: Maintenance,
    #[serde(default)]
    pub money: MoneyLock,
}

/// One virtual-patch rule.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VpatchRule {
    #[serde(default)]
    pub id: Value,
    #[serde(default)]
    pub path: String,
    #[serde(default, deserialize_with = "strs")]
    pub methods: Vec<String>,
}

/// Top-level `vpatch`: `mode` is `off`, `report` or `block`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Vpatch {
    #[serde(default, deserialize_with = "opt_str")]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Vec<VpatchRule>,
}

/// Threat-intel part of a bundle.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Intel {
    #[serde(default, deserialize_with = "strs")]
    pub tor_cidrs: Vec<String>,
    /// A list of CIDRs, or one string separated by commas, spaces or newlines.
    #[serde(default)]
    pub datacenter_cidrs_compact: Value,
    /// Items like `{"type":"ip"|"cidr","value":"1.2.3.4","expires_at":<unix>|null}`; a match blocks.
    #[serde(default)]
    pub indicators: Vec<Value>,
}

/// A verified, parsed bundle (the shape built by the server, `lofwall/services.py::build_bundle`).
#[derive(Debug, Clone)]
pub struct Bundle {
    pub version: Value,
    pub issued_at: Value,
    pub ttl_s: Option<i64>,
    pub fail_open: Option<bool>,
    pub routes: Vec<Route>,
    pub bans: Vec<Ban>,
    pub allow: Vec<AllowEntry>,
    pub lockdown: Lockdown,
    pub vpatch: Vpatch,
    pub ai_agent_uas: Vec<String>,
    pub intel: Intel,
    tor: Vec<Cidr>,
    datacenter: Vec<Cidr>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    version: Value,
    #[serde(default)]
    issued_at: Value,
    #[serde(default, deserialize_with = "opt_int")]
    ttl_s: Option<i64>,
    #[serde(default)]
    fail_open: Option<bool>,
    #[serde(default)]
    routes: Vec<Route>,
    #[serde(default)]
    bans: Vec<Ban>,
    #[serde(default)]
    allow: Vec<AllowEntry>,
    #[serde(default)]
    lockdown: Lockdown,
    #[serde(default)]
    vpatch: Vpatch,
    #[serde(default, deserialize_with = "strs")]
    ai_agent_uas: Vec<String>,
    #[serde(default)]
    intel: Intel,
}

fn cidr_list(v: &Value) -> Vec<Cidr> {
    let items: Vec<String> = match v {
        Value::String(s) => s
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    items.iter().filter_map(|s| Cidr::parse(s)).collect()
}

impl Bundle {
    /// Verify the signature with `key`, then parse. Unsigned or tampered bundles are refused.
    pub fn from_signed(value: &Value, key: &str) -> Result<Bundle> {
        if !verify_bundle(value, key) {
            return Err(LofError::invalid("bundle signature check failed"));
        }
        Self::parse(value)
    }

    /// Parse without checking the signature (the caller already verified it, or is dry-running).
    pub fn parse(value: &Value) -> Result<Bundle> {
        let raw: Raw = serde_json::from_value(value.clone())
            .map_err(|e| LofError::invalid(format!("bundle shape: {e}")))?;
        let tor = raw
            .intel
            .tor_cidrs
            .iter()
            .filter_map(|s| Cidr::parse(s))
            .collect();
        let datacenter = cidr_list(&raw.intel.datacenter_cidrs_compact);
        Ok(Bundle {
            version: raw.version,
            issued_at: raw.issued_at,
            ttl_s: raw.ttl_s,
            fail_open: raw.fail_open,
            routes: raw.routes,
            bans: raw.bans,
            allow: raw.allow,
            lockdown: raw.lockdown,
            vpatch: raw.vpatch,
            ai_agent_uas: raw.ai_agent_uas,
            intel: raw.intel,
            tor,
            datacenter,
        })
    }

    /// First route (bundle order) matching method and path.
    #[must_use]
    pub fn match_route(&self, method: &str, path: &str) -> Option<(usize, &Route)> {
        self.routes
            .iter()
            .enumerate()
            .find(|(_, r)| r.matches(method, path))
    }

    #[must_use]
    pub fn is_tor(&self, ip: &IpAddr) -> bool {
        self.tor.iter().any(|c| c.contains(ip))
    }

    #[must_use]
    pub fn is_datacenter(&self, ip: &IpAddr) -> bool {
        self.datacenter.iter().any(|c| c.contains(ip))
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = (b[i + 1] as char).to_digit(16);
            let l = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Path segments: query and fragment cut off, percent-decoded, `\` read as `/`, lower-cased, empty and `.`
/// segments dropped, and (request paths only) `..` resolved.
fn split_path(path: &str, resolve: bool) -> Vec<String> {
    let cut = path.split(['?', '#']).next().unwrap_or("");
    let text = percent_decode(cut).replace('\\', "/").to_lowercase();
    let mut out: Vec<String> = Vec::new();
    for seg in text.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." && resolve {
            out.pop();
            continue;
        }
        out.push(seg.to_string());
    }
    out
}

/// Route glob (contract section O): `*` is exactly one path segment (it may also stand for part of a segment,
/// as in `*.png`, never across a `/`), `**` as the last segment is the rest of the path including nothing, so
/// `/api/**` matches `/api`. Empty and `.` segments are ignored, `..` and percent-encoding are resolved in the
/// request path, matching is case-insensitive.
#[must_use]
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat = split_path(pattern, false);
    let segs = split_path(path, true);
    for (i, p) in pat.iter().enumerate() {
        if p == "**" {
            return i == pat.len() - 1;
        }
        let Some(s) = segs.get(i) else { return false };
        if !seg_match(p, s) {
            return false;
        }
    }
    pat.len() == segs.len()
}

fn seg_match(p: &str, s: &str) -> bool {
    if p == "*" {
        return true;
    }
    if !p.contains('*') {
        return p == s;
    }
    wild_match(p, s)
}

/// Case-insensitive match where `*` is any run of characters; no `*` means exact (user-agent bans).
#[must_use]
pub fn wild_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.to_lowercase(), text.to_lowercase());
    if !p.contains('*') {
        return p == t;
    }
    let parts: Vec<&str> = p.split('*').collect();
    let Some(mut rest) = t.strip_prefix(parts[0]) else {
        return false;
    };
    let last = parts[parts.len() - 1];
    for part in &parts[1..parts.len() - 1] {
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    rest.ends_with(last)
}

/// A CIDR block or a single address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    v6: bool,
    net: u128,
    bits: u8,
}

impl Cidr {
    #[must_use]
    pub fn parse(s: &str) -> Option<Cidr> {
        let s = s.trim();
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().ok()?;
        let (v6, raw, max) = match ip {
            IpAddr::V4(v) => (false, u128::from(u32::from(v)), 32u8),
            IpAddr::V6(v) => (true, u128::from(v), 128u8),
        };
        let bits = bits.unwrap_or(max);
        if bits > max {
            return None;
        }
        let mask = Self::mask(v6, bits);
        Some(Cidr {
            v6,
            net: raw & mask,
            bits,
        })
    }

    fn mask(v6: bool, bits: u8) -> u128 {
        let width: u32 = if v6 { 128 } else { 32 };
        if bits == 0 {
            return 0;
        }
        let ones = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        (ones << (width - u32::from(bits))) & ones
    }

    #[must_use]
    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
            v4 => *v4,
        };
        let (v6, raw) = match ip {
            IpAddr::V4(v) => (false, u128::from(u32::from(v))),
            IpAddr::V6(v) => (true, u128::from(v)),
        };
        v6 == self.v6 && (raw & Self::mask(v6, self.bits)) == self.net
    }
}

/// `true` when `ip` is inside any of the CIDR strings (invalid entries are ignored).
#[must_use]
pub fn ip_in_any(ip: &IpAddr, cidrs: &[String]) -> bool {
    cidrs
        .iter()
        .filter_map(|c| Cidr::parse(c))
        .any(|c| c.contains(ip))
}
