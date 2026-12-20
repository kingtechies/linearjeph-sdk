#![cfg(feature = "client")]

use linearjeph_lof::{lof, Client, LofError};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }
}

/// Tiny one-request-per-connection HTTP server. `route(method, path, nth_call)` returns (status, extra headers, body).
type Route = Box<dyn Fn(&str, &str, usize) -> (u16, Vec<(String, String)>, String) + Send + Sync>;

fn serve(route: Route) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut it = line.split_whitespace();
            let (method, path) = (
                it.next().unwrap_or("").to_string(),
                it.next().unwrap_or("").to_string(),
            );
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end().to_string();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let n = {
                let mut g = seen2.lock().unwrap();
                g.push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    headers,
                    body: String::from_utf8(body).unwrap(),
                });
                g.len()
            };
            let (status, extra, resp) = route(&method, &path, n);
            let mut out = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                resp.len()
            );
            for (k, v) in extra {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            out.push_str(&resp);
            let mut s = stream;
            let _ = s.write_all(out.as_bytes());
            let _ = s.flush();
        }
    });
    (base, seen)
}

fn key() -> String {
    format!("ljk_{}{}", "test1234_", "x".repeat(32))
}

fn client(base: &str) -> Client {
    Client::new(&key(), Some(base))
        .unwrap()
        .base_delay(Duration::from_millis(1))
}

#[test]
fn request_shape_and_headers() {
    let (base, seen) = serve(Box::new(|_, _, _| (200, vec![], r#"{"ok":true}"#.into())));
    let c = client(&base);
    let req = json!({"event":"transfer","event_id":"evt-1","amount_kobo":250000});
    let r = c.assess(&req, None).unwrap();
    assert_eq!(r["ok"], true);
    let s = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!((s.method.as_str(), s.path.as_str()), ("POST", "/api/v1/lof/assess"));
    assert_eq!(s.header("authorization"), Some(format!("Bearer {}", key()).as_str()));
    assert_eq!(s.header("idempotency-key"), Some("evt-1"));
    assert_eq!(s.header("content-type"), Some("application/json"));
    let body: serde_json::Value = serde_json::from_str(&s.body).unwrap();
    assert_eq!(body["amount_kobo"], 250000);

    c.status().unwrap();
    let s = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(s.method, "GET");
    assert!(s.header("idempotency-key").is_none());

    c.outcome("asm_a/b c", "fraud", None).unwrap();
    let s = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(s.path, "/api/v1/lof/assessments/asm_a%2Fb%20c/outcome");
    assert!(s.header("idempotency-key").unwrap().len() >= 32);

    c.assessments(Some("deny"), Some("login"), 10, 20).unwrap();
    assert_eq!(
        seen.lock().unwrap().last().unwrap().path,
        "/api/v1/lof/assessments?decision=deny&event=login&limit=10&offset=20"
    );
    c.assessments(None, None, 0, 0).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().path, "/api/v1/lof/assessments");

    let token = lof::tokenize("bvn", "22212345678").unwrap();
    c.check(&json!([{"kind":"bvn","token":token}]), &["102.89.33.7"]).unwrap();
    let s = seen.lock().unwrap().last().unwrap().clone();
    assert!(s.body.contains("\"ips\":[\"102.89.33.7\"]"));
    assert!(!s.body.contains("22212345678"));

    c.report(&json!({"kind":"bvn"}), None).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().path, "/api/v1/lof/consortium/reports");
    c.reports().unwrap();
    c.policy_get().unwrap();
    c.policy_put(&json!({"deny":850})).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().method, "PUT");
    c.posture(&json!({"schema":"lof.manifest/1"})).unwrap();
    c.posture_latest().unwrap();
    c.ledger().unwrap();
    c.ledger_snapshot(&json!({}), None).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().path, "/api/v1/lof/ledger/snapshots");
    c.contest("bvn", "22212345678", "a@b.ng", "not me").unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().path, "/api/v1/lof/contest");
    c.overview().unwrap();
}

#[test]
fn assess_typed_parses() {
    let (base, _) = serve(Box::new(|_, _, _| {
        (
            200,
            vec![],
            r#"{"assessment_id":"asm_1","decision":"review","score":640,"reasons":[],"algorithm":"lof-lattice/1"}"#.into(),
        )
    }));
    let a = client(&base).assess_typed(&json!({"event":"login"}), None).unwrap();
    assert_eq!((a.assessment_id.as_str(), a.decision.as_str(), a.score), ("asm_1", "review", 640));
}

#[test]
fn retries_reuse_the_idempotency_key() {
    let (base, seen) = serve(Box::new(|_, _, n| {
        if n < 4 {
            (429, vec![("Retry-After".into(), "0".into())], "{}".into())
        } else {
            (201, vec![], r#"{"id":"s1"}"#.into())
        }
    }));
    let r = client(&base).sweep(&json!({"reference":"swp-9"}), None).unwrap();
    assert_eq!(r["id"], "s1");
    let g = seen.lock().unwrap();
    assert_eq!(g.len(), 4);
    assert!(g.iter().all(|s| s.header("idempotency-key") == Some("swp-9")));
}

#[test]
fn error_mapping_and_no_retry_on_4xx() {
    let (base, seen) = serve(Box::new(|_, p, _| {
        if p.ends_with("/overview") {
            (402, vec![], r#"{"error":{"code":"plan_required","message":"LOF plan required"}}"#.into())
        } else if p.ends_with("/policy") {
            (400, vec![], r#"{"error":{"code":"bad","message":"nope"}}"#.into())
        } else {
            (500, vec![], "<html>".into())
        }
    }));
    let c = client(&base).max_retries(2);
    assert_eq!(
        c.overview(),
        Err(LofError::Api { status: 402, code: "plan_required".into(), message: "LOF plan required".into() })
    );
    let before = seen.lock().unwrap().len();
    assert!(matches!(c.policy_get(), Err(LofError::Api { status: 400, .. })));
    assert_eq!(seen.lock().unwrap().len() - before, 1);
    let before = seen.lock().unwrap().len();
    match c.posture_latest() {
        Err(LofError::Api { status: 500, code, .. }) => assert_eq!(code, "http_500"),
        other => panic!("{other:?}"),
    }
    assert_eq!(seen.lock().unwrap().len() - before, 3);
}

#[test]
fn constructor_rules() {
    assert!(Client::new("ljk_x", Some("http://example.com")).is_err());
    assert!(Client::new("ljk_x", Some("http://127.0.0.1.evil.com")).is_err());
    assert!(Client::new("ljk_x", Some("http://localhost.evil.com")).is_err());
    assert!(Client::new("  ", None).is_err());
    assert!(Client::new("ljk_x", None).is_ok());
    assert!(Client::new("ljk_x", Some("http://localhost:8000/")).is_ok());
    let dbg = format!("{:?}", Client::new("ljk_secretvalue", None).unwrap());
    assert!(!dbg.contains("secretvalue"));
}

#[test]
fn transport_error_after_retries() {
    let c = Client::new("ljk_x", Some("http://127.0.0.1:1"))
        .unwrap()
        .max_retries(1)
        .base_delay(Duration::from_millis(1));
    assert!(matches!(c.status(), Err(LofError::Transport(_))));
}
