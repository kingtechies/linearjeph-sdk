//! Canonical JSON: keys sorted recursively, separators `,` and `:` without spaces, UTF-8, no escaping of
//! non-ASCII. Shared by the policy bundle signature (contract section R) and the audit chain (section D).

use crate::error::{LofError, Result};
use serde_json::Value;

/// Canonical form. With `allow_floats == false` any non-integer number is an error (bundle rule).
pub fn canonical(v: &Value, allow_floats: bool) -> Result<String> {
    let mut out = String::new();
    write(&mut out, v, allow_floats, 0)?;
    Ok(out)
}

fn write(out: &mut String, v: &Value, allow_floats: bool, depth: usize) -> Result<()> {
    if depth > 128 {
        return Err(LofError::invalid("json too deep"));
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if !(allow_floats || n.is_i64() || n.is_u64()) {
                return Err(LofError::invalid(
                    "floats are not allowed in canonical json",
                ));
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => out.push_str(&quote(s)),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(out, x, allow_floats, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&quote(k));
                out.push(':');
                write(out, &m[k.as_str()], allow_floats, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn quote(s: &str) -> String {
    // serde_json escapes only what JSON requires (quote, backslash, control characters) and leaves
    // non-ASCII as raw UTF-8, which is the contract format.
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}
