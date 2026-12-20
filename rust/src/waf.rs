//! Lightweight, score-based WAF heuristics for query strings, paths and JSON string values.
//!
//! These are tripwires for obvious attacks, not a replacement for parameterised queries and output
//! encoding. Report-only by default: the guard blocks only when the route (or config) says `block`.

/// Result of inspecting a set of strings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    pub score: u32,
    /// Rule ids that matched, de-duplicated, for example `sqli.union_select`.
    pub hits: Vec<&'static str>,
}

/// Default score at which block mode refuses a request.
pub const DEFAULT_THRESHOLD: u32 = 5;
/// Largest JSON body the helpers will walk.
pub const MAX_INSPECT_BYTES: usize = 1 << 20;

const RULES: &[(&str, u32, &str)] = &[
    // SQL injection
    ("sqli.union_select", 5, "union select"),
    ("sqli.union_all", 5, "union all select"),
    ("sqli.tautology", 5, "' or '1'='1"),
    ("sqli.tautology", 5, " or 1=1"),
    ("sqli.tautology", 5, "' or 1=1"),
    ("sqli.quote_or", 3, "' or "),
    ("sqli.comment_tail", 2, "'--"),
    ("sqli.stacked", 4, "; drop "),
    ("sqli.stacked", 4, "; delete from"),
    ("sqli.stacked", 4, "; insert into"),
    ("sqli.time", 4, "sleep("),
    ("sqli.time", 4, "pg_sleep("),
    ("sqli.time", 4, "benchmark("),
    ("sqli.time", 4, "waitfor delay"),
    ("sqli.schema", 4, "information_schema"),
    // XSS
    ("xss.script_tag", 5, "<script"),
    ("xss.js_url", 4, "javascript:"),
    ("xss.handler", 4, "onerror="),
    ("xss.handler", 4, "onload="),
    ("xss.handler", 3, "onmouseover="),
    ("xss.iframe", 3, "<iframe"),
    ("xss.svg", 3, "<svg"),
    // path traversal
    ("traversal.dotdot", 5, "../"),
    ("traversal.dotdot", 5, "..\\"),
    ("traversal.passwd", 5, "/etc/passwd"),
    ("traversal.win", 4, "c:\\windows"),
    ("traversal.null", 4, "\0"),
    // command injection
    ("cmdi.shell", 5, "/bin/sh"),
    ("cmdi.shell", 5, "/bin/bash"),
    ("cmdi.subst", 4, "$("),
    ("cmdi.backtick", 3, "`"),
    ("cmdi.chain", 4, "; cat "),
    ("cmdi.chain", 4, "| sh"),
    ("cmdi.chain", 4, "&& wget "),
    ("cmdi.chain", 4, "; curl "),
    ("cmdi.chain", 4, "| nc "),
];

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Inspect strings (path, query values, JSON string values). Each input is lowercased and percent-decoded
/// twice, so `%252e%252e%252f` is seen as `../`. Whitespace runs are collapsed.
#[must_use]
pub fn inspect<S: AsRef<str>>(inputs: &[S]) -> Verdict {
    let mut verdict = Verdict::default();
    for raw in inputs {
        let mut s = raw.as_ref().chars().take(8192).collect::<String>();
        for _ in 0..2 {
            s = percent_decode(&s);
        }
        let s = s.to_lowercase();
        let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
        for (id, weight, needle) in RULES {
            if s.contains(needle) {
                verdict.score = verdict.score.saturating_add(*weight);
                if !verdict.hits.contains(id) {
                    verdict.hits.push(id);
                }
            }
        }
    }
    verdict
}

/// Collect every string value (and object key) from a JSON body. Bodies over [`MAX_INSPECT_BYTES`] and
/// invalid JSON return `None` (inspect the raw body as one string instead).
#[cfg(feature = "json")]
#[must_use]
pub fn json_strings(body: &str) -> Option<Vec<String>> {
    if body.len() > MAX_INSPECT_BYTES {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut out = Vec::new();
    collect(&v, &mut out, 0);
    Some(out)
}

#[cfg(feature = "json")]
fn collect(v: &serde_json::Value, out: &mut Vec<String>, depth: usize) {
    if depth > 64 || out.len() > 10_000 {
        return;
    }
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect(x, out, depth + 1)),
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                collect(x, out, depth + 1);
            }
        }
        _ => {}
    }
}
