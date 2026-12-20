//! Reference-compatible firewall evaluator (contract sections O, P and R).
//!
//! A line-for-line port of `apps/api-core/lofwall/evaluate.py`; every SDK guard is tested against
//! `docs/lof/vectors-v2-firewall.json`. [`evaluate`] is pure: the caller supplies request facts (including
//! the per-route rate counts and the WAF hit) and gets `{decision, rule, reason}` back.
//!
//! Order (first decisive step wins): route match; bans (unless allow-listed) then intel indicators;
//! maintenance lockdown; virtual patches; money kill switch; route rules `ip_deny, ip_allow, country_deny,
//! country_allow, asn_deny, block_tor, block_datacenter, ai_agents, bots, rate, hours, max_body_kb, waf,
//! require_challenge, assess_event`. A route with `mode: "report"` never enforces: the first violation comes
//! back as `allow` with reason `report:<code>`.

use crate::bundle::{
    glob_match, id_str, val_str, wild_match, AllowEntry, Bundle, Cidr, Hours, Route,
};
use serde_json::Value;
use std::net::IpAddr;

/// `allow`, `challenge`, `block` or `rate_limited`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Challenge,
    Block,
    RateLimited,
}

impl Verdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Challenge => "challenge",
            Verdict::Block => "block",
            Verdict::RateLimited => "rate_limited",
        }
    }
}

/// Result of [`evaluate`]. `rule` says where the decision came from (`ban:12`, `route:7.country_deny`,
/// `lockdown.money`, `vpatch:CVE-...`, `indicator`, `route:7`, or `None`); `reason` is a stable machine code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub decision: Verdict,
    pub rule: Option<String>,
    pub reason: String,
    /// Index of the matched route in the bundle (not part of the cross-language result).
    pub route: Option<usize>,
}

/// Request facts. Missing fields are empty or zero.
#[derive(Debug, Clone, Default)]
pub struct EvalRequest {
    pub method: String,
    /// Decoded path, no query.
    pub path: String,
    pub ip: Option<IpAddr>,
    pub country: String,
    pub asn: Option<i64>,
    pub ua: String,
    pub account_ref: String,
    pub device_token: String,
    pub ja3: String,
    pub ja4: String,
    pub body_kb: Option<i64>,
    /// Unix seconds.
    pub at: i64,
    /// `human|likely_human|suspicious|bot|ai_agent|verified_bot`.
    pub bot_verdict: Option<String>,
    /// Requests in the route's window including this one.
    pub rate_ip_count: i64,
    pub rate_account_count: i64,
    pub waf_hit: Option<String>,
    pub challenge_passed: bool,
    /// SDK extension (not in the shared vectors): the caller already knows the IP is a Tor exit.
    pub is_tor: bool,
    /// SDK extension: the caller already knows the IP is a datacenter address.
    pub is_datacenter: bool,
}

fn parse_ip(text: &str) -> Option<IpAddr> {
    let ip: IpAddr = text.trim().parse().ok()?;
    Some(match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    })
}

fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Bool(_) | Value::Null => None,
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

impl EvalRequest {
    /// Build from the JSON shape used by the shared vectors.
    #[must_use]
    pub fn from_json(v: &Value) -> Self {
        let s = |k: &str| v.get(k).map(val_str).unwrap_or_default();
        let i = |k: &str| v.get(k).and_then(int_of);
        let method = s("method").to_ascii_uppercase();
        let path = s("path");
        EvalRequest {
            method: if method.is_empty() {
                "GET".into()
            } else {
                method
            },
            path: if path.is_empty() { "/".into() } else { path },
            ip: v.get("ip").and_then(Value::as_str).and_then(parse_ip),
            country: s("country").to_ascii_uppercase(),
            asn: i("asn"),
            ua: s("ua"),
            account_ref: s("account_ref"),
            device_token: s("device_token"),
            ja3: s("ja3").to_lowercase(),
            ja4: s("ja4").to_lowercase(),
            body_kb: i("body_kb"),
            at: i("at").unwrap_or(0),
            bot_verdict: v
                .get("bot_verdict")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .map(str::to_string),
            rate_ip_count: i("rate_ip_count").unwrap_or(0),
            rate_account_count: i("rate_account_count").unwrap_or(0),
            waf_hit: v
                .get("waf_hit")
                .filter(|x| !x.is_null())
                .map(val_str)
                .filter(|x| !x.is_empty()),
            challenge_passed: v
                .get("challenge_passed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            is_tor: false,
            is_datacenter: false,
        }
    }
}

fn d(decision: Verdict, rule: Option<String>, reason: &str, route: Option<usize>) -> Evaluation {
    Evaluation {
        decision,
        rule,
        reason: reason.to_string(),
        route,
    }
}

fn ip_in(ip: Option<IpAddr>, entries: &[String]) -> bool {
    let Some(ip) = ip else { return false };
    entries
        .iter()
        .filter_map(|e| Cidr::parse(e))
        .any(|c| c.contains(&ip))
}

fn expired(expires_at: Option<i64>, at: i64) -> bool {
    expires_at.is_some_and(|e| at >= e)
}

fn entry_matches(kind: &str, value: &Value, r: &EvalRequest) -> bool {
    let value = val_str(value);
    match kind {
        "ip" => matches!((parse_ip(&value), r.ip), (Some(a), Some(b)) if a == b),
        "cidr" => ip_in(r.ip, &[value]),
        "country" => !r.country.is_empty() && value.to_ascii_uppercase() == r.country,
        "asn" => {
            let up = value.to_ascii_uppercase();
            let v = up.strip_prefix("AS").unwrap_or(&up);
            r.asn.is_some_and(|a| {
                !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && v.parse() == Ok(a)
            })
        }
        "device" => !r.device_token.is_empty() && value == r.device_token,
        "account" => !r.account_ref.is_empty() && value == r.account_ref,
        "user_agent" => !r.ua.is_empty() && wild_match(&value, &r.ua),
        "ja3" => !r.ja3.is_empty() && value.to_lowercase() == r.ja3,
        "ja4" => !r.ja4.is_empty() && value.to_lowercase() == r.ja4,
        _ => false,
    }
}

fn allow_listed(allow: &[AllowEntry], r: &EvalRequest) -> bool {
    allow.iter().any(|a| {
        entry_matches(a.kind.as_deref().unwrap_or(""), &a.value, r) && !expired(a.expires_at, r.at)
    })
}

/// Bundle ban scope: `"app"` (empty list = whole app), `{"routes": [ids]}` or a bare id list.
fn ban_scope(scope: &Value) -> Vec<Value> {
    match scope {
        Value::Object(o) => match o.get("routes") {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        },
        Value::Array(a) => a.clone(),
        _ => Vec::new(),
    }
}

// ----------------------------------------------------------------------------------------------- time zones

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn year_of(unix: i64) -> i64 {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    if mp >= 10 {
        y + 1
    } else {
        y
    }
}

/// Day number of the n-th (1-based) Sunday of a month; `n == 0` means the last Sunday.
fn sunday(y: i64, m: i64, n: i64) -> i64 {
    let weekday = |day: i64| (days_from_civil(y, m, day) + 4).rem_euclid(7); // 0 = Sunday
    if n == 0 {
        let last = match m {
            3 | 10 => 31,
            _ => 30,
        };
        days_from_civil(y, m, last) - weekday(last)
    } else {
        let first = days_from_civil(y, m, 1);
        first + (7 - weekday(1)) % 7 + (n - 1) * 7
    }
}

#[derive(Clone, Copy)]
enum Dst {
    None,
    Us,
    Eu,
}

/// UTC offset in seconds at `unix` for a zone name. Built-in table (fixed zones, US and EU daylight rules);
/// `None` for zones not in it (the caller falls back to UTC, as the server does for unknown zones).
fn zone_rule(tz: &str) -> Option<(i64, Dst)> {
    let h = |x: i64| x * 3600;
    Some(match tz {
        "" | "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Africa/Accra" | "Africa/Abidjan"
        | "Africa/Dakar" | "Atlantic/Reykjavik" => (0, Dst::None),
        "Africa/Lagos" | "Africa/Kinshasa" | "Africa/Douala" | "Africa/Algiers"
        | "Africa/Tunis" => (h(1), Dst::None),
        "Africa/Johannesburg"
        | "Africa/Maputo"
        | "Africa/Harare"
        | "Africa/Lusaka"
        | "Africa/Cairo" => (h(2), Dst::None),
        "Africa/Nairobi" | "Africa/Addis_Ababa" | "Africa/Dar_es_Salaam" | "Africa/Kampala" => {
            (h(3), Dst::None)
        }
        "Asia/Tokyo" | "Asia/Seoul" => (h(9), Dst::None),
        "Asia/Shanghai" | "Asia/Hong_Kong" | "Asia/Singapore" | "Asia/Manila"
        | "Australia/Perth" => (h(8), Dst::None),
        "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" => (h(7), Dst::None),
        "Asia/Dhaka" => (h(6), Dst::None),
        "Asia/Karachi" => (h(5), Dst::None),
        "Asia/Kolkata" | "Asia/Calcutta" => (h(5) + 1800, Dst::None),
        "Asia/Dubai" => (h(4), Dst::None),
        "Asia/Riyadh" | "Asia/Baghdad" | "Europe/Istanbul" | "Europe/Moscow" => (h(3), Dst::None),
        "Australia/Brisbane" => (h(10), Dst::None),
        "America/New_York" | "America/Toronto" | "America/Detroit" => (-h(5), Dst::Us),
        "America/Chicago" | "America/Mexico_City_DST" => (-h(6), Dst::Us),
        "America/Denver" => (-h(7), Dst::Us),
        "America/Los_Angeles" | "America/Vancouver" => (-h(8), Dst::Us),
        "America/Phoenix" | "America/Mexico_City" => (-h(7), Dst::None),
        "America/Sao_Paulo" | "America/Argentina/Buenos_Aires" => (-h(3), Dst::None),
        "Europe/London" | "Europe/Dublin" | "Europe/Lisbon" => (0, Dst::Eu),
        "Europe/Paris" | "Europe/Berlin" | "Europe/Madrid" | "Europe/Rome" | "Europe/Amsterdam"
        | "Europe/Brussels" | "Europe/Zurich" | "Europe/Vienna" | "Europe/Stockholm"
        | "Europe/Warsaw" | "Europe/Prague" => (h(1), Dst::Eu),
        "Europe/Athens" | "Europe/Helsinki" | "Europe/Kiev" | "Europe/Kyiv"
        | "Europe/Bucharest" => (h(2), Dst::Eu),
        _ => {
            let sign = match tz.chars().next()? {
                '+' => 1,
                '-' => -1,
                _ => return None,
            };
            let (hh, mm) = tz[1..].split_once(':')?;
            let (hh, mm): (i64, i64) = (hh.parse().ok()?, mm.parse().ok()?);
            if hh > 14 || mm > 59 {
                return None;
            }
            (sign * (hh * 3600 + mm * 60), Dst::None)
        }
    })
}

fn utc_offset(tz: &str, unix: i64) -> i64 {
    let Some((std, dst)) = zone_rule(tz) else {
        return 0;
    };
    let y = year_of(unix);
    let in_dst = match dst {
        Dst::None => false,
        // second Sunday of March 02:00 standard time to first Sunday of November 02:00 daylight time
        Dst::Us => {
            let start = sunday(y, 3, 2) * 86_400 + 2 * 3600 - std;
            let end = sunday(y, 11, 1) * 86_400 + 2 * 3600 - (std + 3600);
            unix >= start && unix < end
        }
        // last Sunday of March to last Sunday of October, both 01:00 UTC
        Dst::Eu => {
            let start = sunday(y, 3, 0) * 86_400 + 3600;
            let end = sunday(y, 10, 0) * 86_400 + 3600;
            unix >= start && unix < end
        }
    };
    std + if in_dst { 3600 } else { 0 }
}

fn hm(text: &str) -> Option<i64> {
    let (h, m) = text.split_once(':')?;
    Some(h.trim().parse::<i64>().ok()? * 60 + m.trim().parse::<i64>().ok()?)
}

fn in_hours(hours: &Hours, at: i64) -> bool {
    if hours.allow.is_empty() {
        return true;
    }
    let off = utc_offset(hours.tz.as_deref().unwrap_or("UTC"), at);
    let mins = (at + off).rem_euclid(86_400) / 60;
    hours.allow.iter().any(|w| {
        let (Some(s), Some(e)) = (w.first().and_then(|x| hm(x)), w.get(1).and_then(|x| hm(x)))
        else {
            return false;
        };
        s == e || (s < e && s <= mins && mins < e) || (s > e && (mins >= s || mins < e))
    })
}

// ----------------------------------------------------------------------------------------------- the evaluator

fn bot_decision(policy: Option<&str>, verdict: Option<&str>) -> Option<(Verdict, &'static str)> {
    let policy = policy.unwrap_or("");
    let verdict = verdict?;
    if policy.is_empty()
        || policy == "allow"
        || !matches!(verdict, "bot" | "suspicious" | "verified_bot")
    {
        return None;
    }
    match (policy, verdict) {
        ("allow_verified", "bot") => Some((Verdict::Block, "bot_block")),
        ("allow_verified", "suspicious") => Some((Verdict::Challenge, "bot_challenge")),
        ("challenge", "bot" | "suspicious") => Some((Verdict::Challenge, "bot_challenge")),
        ("block", _) => Some((Verdict::Block, "bot_block")),
        _ => None,
    }
}

fn finish(notes: &[(String, String)], route: Option<(usize, &Route)>) -> Evaluation {
    let idx = route.map(|(i, _)| i);
    if let Some((rule, reason)) = notes.first() {
        return d(Verdict::Allow, Some(rule.clone()), reason, idx);
    }
    match route {
        None => d(Verdict::Allow, None, "no_route", None),
        Some((i, r)) => match r.rules.assess_event.as_deref() {
            Some(ev) if !ev.is_empty() => d(
                Verdict::Allow,
                Some(format!("route:{}", id_str(&r.id))),
                &format!("assess:{ev}"),
                Some(i),
            ),
            _ => d(
                Verdict::Allow,
                Some(format!("route:{}", id_str(&r.id))),
                "ok",
                Some(i),
            ),
        },
    }
}

/// Evaluate one request against a bundle. See the module docs for the order.
#[must_use]
pub fn evaluate(bundle: &Bundle, r: &EvalRequest) -> Evaluation {
    let at = r.at;
    let route = bundle.match_route(&r.method, &r.path);
    let allowed = allow_listed(&bundle.allow, r);
    let mut notes: Vec<(String, String)> = Vec::new();
    let ridx = route.map(|(i, _)| i);

    // 2. bans, then threat-intel indicators
    if !allowed {
        for b in &bundle.bans {
            if expired(b.expires_at, at) {
                continue;
            }
            let scope = ban_scope(&b.scope);
            if !scope.is_empty() && route.map_or(true, |(_, rt)| !scope.contains(&rt.id)) {
                continue;
            }
            if !entry_matches(b.kind.as_deref().unwrap_or(""), &b.value, r) {
                continue;
            }
            let rule = format!("ban:{}", id_str(&b.id));
            match b.action.as_deref().unwrap_or("block") {
                "block" => return d(Verdict::Block, Some(rule), "ban_block", ridx),
                "challenge" => return d(Verdict::Challenge, Some(rule), "ban_challenge", ridx),
                "step_up" => return d(Verdict::Challenge, Some(rule), "ban_step_up", ridx),
                "review" => notes.push((rule, "ban_review".to_string())),
                _ => {}
            }
        }
        for ind in &bundle.intel.indicators {
            let ty = ind.get("type").and_then(Value::as_str).unwrap_or("");
            let exp = ind.get("expires_at").and_then(int_of);
            if matches!(ty, "ip" | "cidr")
                && !expired(exp, at)
                && entry_matches(ty, ind.get("value").unwrap_or(&Value::Null), r)
            {
                return d(Verdict::Block, Some("indicator".into()), "indicator", ridx);
            }
        }
    }

    // 3. maintenance lockdown
    let maint = &bundle.lockdown.maintenance;
    if maint.active
        && !allowed
        && !ip_in(r.ip, &maint.allow_ips)
        && !maint.allow_paths.iter().any(|p| glob_match(p, &r.path))
    {
        return d(
            Verdict::Block,
            Some("lockdown.maintenance".into()),
            "maintenance",
            ridx,
        );
    }

    // 4. virtual patches
    let vmode = bundle.vpatch.mode.as_deref().unwrap_or("");
    if vmode == "report" || vmode == "block" {
        for v in &bundle.vpatch.rules {
            if !v.methods.is_empty()
                && !v.methods.iter().any(|m| m.to_ascii_uppercase() == r.method)
            {
                continue;
            }
            if glob_match(&v.path, &r.path) {
                let rule = format!("vpatch:{}", id_str(&v.id));
                if vmode == "block" {
                    return d(Verdict::Block, Some(rule), "vpatch", ridx);
                }
                notes.push((rule, "report:vpatch".to_string()));
                break;
            }
        }
    }

    let Some((idx, rt)) = route else {
        return finish(&notes, None);
    };
    let rid = id_str(&rt.id);

    // 5. money kill switch
    if rt.money && bundle.lockdown.money.active {
        return d(
            Verdict::Block,
            Some("lockdown.money".into()),
            "money_locked",
            Some(idx),
        );
    }

    // 6. route rules
    let rules = &rt.rules;
    let report_mode = rt.mode.as_deref() == Some("report");
    let fail = |notes: &mut Vec<(String, String)>,
                key: &str,
                code: &str,
                decision: Verdict|
     -> Option<Evaluation> {
        if report_mode {
            notes.push((format!("route:{rid}.{key}"), format!("report:{code}")));
            None
        } else {
            Some(d(
                decision,
                Some(format!("route:{rid}.{key}")),
                code,
                Some(idx),
            ))
        }
    };

    let mut res: Option<Evaluation> = None;
    let ip = r.ip;
    if !rules.ip_deny.is_empty() && ip_in(ip, &rules.ip_deny) {
        res = fail(&mut notes, "ip_deny", "ip_deny", Verdict::Block);
    }
    if res.is_none() && !rules.ip_allow.is_empty() && !ip_in(ip, &rules.ip_allow) {
        res = fail(&mut notes, "ip_allow", "ip_not_allowed", Verdict::Block);
    }
    if res.is_none()
        && !r.country.is_empty()
        && rules
            .country_deny
            .iter()
            .any(|c| c.to_ascii_uppercase() == r.country)
    {
        res = fail(&mut notes, "country_deny", "country_deny", Verdict::Block);
    }
    if res.is_none()
        && !rules.country_allow.is_empty()
        && !rules
            .country_allow
            .iter()
            .any(|c| c.to_ascii_uppercase() == r.country)
    {
        res = fail(
            &mut notes,
            "country_allow",
            "country_not_allowed",
            Verdict::Block,
        );
    }
    if res.is_none() && r.asn.is_some_and(|a| rules.asn_deny.contains(&a)) {
        res = fail(&mut notes, "asn_deny", "asn_deny", Verdict::Block);
    }
    if res.is_none() && rules.block_tor && (r.is_tor || ip.is_some_and(|i| bundle.is_tor(&i))) {
        res = fail(&mut notes, "block_tor", "tor", Verdict::Block);
    }
    if res.is_none()
        && rules.block_datacenter
        && (r.is_datacenter || ip.is_some_and(|i| bundle.is_datacenter(&i)))
    {
        res = fail(&mut notes, "block_datacenter", "datacenter", Verdict::Block);
    }

    let mut verdict = r.bot_verdict.clone();
    if verdict.is_none() && !r.ua.is_empty() {
        let ua = r.ua.to_lowercase();
        if bundle
            .ai_agent_uas
            .iter()
            .any(|s| ua.contains(&s.to_lowercase()))
        {
            verdict = Some("ai_agent".to_string());
        }
    }
    if res.is_none() && verdict.as_deref() == Some("ai_agent") {
        match rules.ai_agents.as_deref() {
            Some("block") => res = fail(&mut notes, "ai_agents", "ai_agent_block", Verdict::Block),
            Some("challenge") => {
                res = fail(
                    &mut notes,
                    "ai_agents",
                    "ai_agent_challenge",
                    Verdict::Challenge,
                )
            }
            _ => {}
        }
    }
    if res.is_none() {
        if let Some((dec, code)) = bot_decision(rules.bots.as_deref(), verdict.as_deref()) {
            res = fail(&mut notes, "bots", code, dec);
        }
    }

    if let Some(rate) = &rules.rate {
        if res.is_none() && rate.per_ip.is_some_and(|n| n != 0 && r.rate_ip_count > n) {
            res = fail(&mut notes, "rate", "rate_ip", Verdict::RateLimited);
        }
        if res.is_none()
            && !r.account_ref.is_empty()
            && rate
                .per_account
                .is_some_and(|n| n != 0 && r.rate_account_count > n)
        {
            res = fail(&mut notes, "rate", "rate_account", Verdict::RateLimited);
        }
    }
    if res.is_none() {
        if let Some(h) = &rules.hours {
            if !in_hours(h, at) {
                res = fail(&mut notes, "hours", "outside_hours", Verdict::Block);
            }
        }
    }
    if res.is_none() {
        if let (Some(max), Some(kb)) = (rules.max_body_kb, r.body_kb) {
            if kb > max {
                res = fail(&mut notes, "max_body_kb", "body_too_large", Verdict::Block);
            }
        }
    }
    if res.is_none() && r.waf_hit.is_some() {
        match rules.waf.as_deref() {
            Some("block") => res = fail(&mut notes, "waf", "waf_block", Verdict::Block),
            Some("report") => notes.push((format!("route:{rid}.waf"), "report:waf".to_string())),
            _ => {}
        }
    }
    if res.is_none() && rules.require_challenge && !r.challenge_passed {
        res = fail(
            &mut notes,
            "require_challenge",
            "challenge_required",
            Verdict::Challenge,
        );
    }
    if let Some(e) = res {
        return e;
    }
    finish(&notes, Some((idx, rt)))
}
