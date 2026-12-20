#![cfg(feature = "client")]
//! Client v2 methods against a tiny local HTTP server: method, path, body, idempotency, text downloads,
//! ETag handling and the guard's bundle refresh / event flush.

use linearjeph_lof::bundle::sign_bundle;
use linearjeph_lof::guard::{Guard, GuardConfig, GuardRequest};
use linearjeph_lof::{Client, LofError};
use serde_json::{json, Value};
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

fn client(base: &str) -> Client {
    Client::new(
        &format!("ljk_{}{}", "test1234_", "x".repeat(32)),
        Some(base),
    )
    .unwrap()
    .base_delay(Duration::from_millis(1))
}

fn ok_server() -> (String, Arc<Mutex<Vec<Seen>>>) {
    serve(Box::new(|_, _, _| (200, vec![], r#"{"ok":true}"#.into())))
}

fn last(seen: &Arc<Mutex<Vec<Seen>>>) -> Seen {
    seen.lock().unwrap().last().cloned().unwrap()
}

#[test]
fn cases_methods_hit_the_contract_paths() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.cases_list(Some("open"), 10, 5).unwrap();
    assert_eq!(
        last(&seen).path,
        "/api/v1/lof/cases?status=open&limit=10&offset=5"
    );
    c.cases_list(None, 0, 0).unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/cases");
    c.cases_get("case 1/x").unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/cases/case%201%2Fx");
    c.cases_assign("c1", "ops@example.ng").unwrap();
    let s = last(&seen);
    assert_eq!(
        (s.method.as_str(), s.path.as_str()),
        ("POST", "/api/v1/lof/cases/c1/assign")
    );
    assert_eq!(
        serde_json::from_str::<Value>(&s.body).unwrap(),
        json!({"assignee_email": "ops@example.ng"})
    );
    assert!(s.header("Idempotency-Key").is_some());
    c.cases_note("c1", "called customer").unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/cases/c1/notes");
    c.cases_resolve("c1", &json!({"resolution": "false_positive", "note": "ok"}))
        .unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/cases/c1/resolve");
}

#[test]
fn reports_methods_and_text_download() {
    let (base, seen) = serve(Box::new(|_, path, _| {
        if path.contains("/download") {
            (200, vec![], "a,b\n1,2\n".into())
        } else {
            (201, vec![], r#"{"id":"r1"}"#.into())
        }
    }));
    let c = client(&base);
    c.reports_str(&json!({"case_ids": ["c1"], "narrative": "n"}))
        .unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/reports/str");
    c.reports_ctr(&json!({"from": "2026-12-01", "to": "2026-12-31"}))
        .unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/reports/ctr");
    c.reports_list().unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/reports");
    assert_eq!(c.reports_download("r1", "csv").unwrap(), "a,b\n1,2\n");
    assert_eq!(
        last(&seen).path,
        "/api/v1/lof/reports/r1/download?format=csv"
    );
    assert!(matches!(
        c.reports_download("r1", "pdf"),
        Err(LofError::Invalid(_))
    ));
    assert!(matches!(
        c.reports_download("", "csv"),
        Err(LofError::Invalid(_))
    ));
}

#[test]
fn webhooks_methods_including_delete() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.webhooks_list().unwrap();
    c.webhooks_create(
        "https://hooks.example.ng/lof",
        &["case.opened", "recon.break"],
    )
    .unwrap();
    let s = last(&seen);
    assert_eq!(s.path, "/api/v1/lof/webhooks");
    assert_eq!(
        serde_json::from_str::<Value>(&s.body).unwrap(),
        json!({"url": "https://hooks.example.ng/lof", "events": ["case.opened", "recon.break"]})
    );
    c.webhooks_test("w1").unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/webhooks/w1/test");
    c.webhooks_deliveries("w1").unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/webhooks/w1/deliveries");
    c.webhooks_delete("w1").unwrap();
    let d = last(&seen);
    assert_eq!(
        (d.method.as_str(), d.path.as_str()),
        ("DELETE", "/api/v1/lof/webhooks/w1")
    );
    assert!(d.header("Idempotency-Key").is_some());
    assert!(d.body.is_empty());
}

#[test]
fn screen_and_lists() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.screen(
        "Ada Obi",
        "person",
        Some("1980-01-02"),
        Some("NG"),
        Some(90),
    )
    .unwrap();
    let s = last(&seen);
    assert_eq!(s.path, "/api/v1/lof/screen");
    assert_eq!(
        serde_json::from_str::<Value>(&s.body).unwrap(),
        json!({"name": "Ada Obi", "kind": "person", "dob": "1980-01-02", "country": "NG", "threshold": 90})
    );
    c.screen("Acme", "entity", None, None, None).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&last(&seen).body).unwrap(),
        json!({"name": "Acme", "kind": "entity"})
    );
    c.screen_lists_list().unwrap();
    c.screen_lists_create("internal", &json!([{"name": "X"}]))
        .unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/screen/lists");
    c.screen_lists_delete("l1").unwrap();
    assert_eq!(
        (last(&seen).method.as_str(), last(&seen).path.as_str()),
        ("DELETE", "/api/v1/lof/screen/lists/l1")
    );
    c.screen_status().unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/screen/status");
}

#[test]
fn vault_methods_and_reason_required() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.vault_tokenize("bvn", "22212345678").unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/vault/tokenize");
    c.vault_detokenize("lofv_ABC", "dispute 4411").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&last(&seen).body).unwrap(),
        json!({"token": "lofv_ABC", "reason": "dispute 4411"})
    );
    let n = seen.lock().unwrap().len();
    assert!(matches!(
        c.vault_detokenize("lofv_ABC", "  "),
        Err(LofError::Invalid(_))
    ));
    assert_eq!(
        seen.lock().unwrap().len(),
        n,
        "no request sent without a reason"
    );
    c.vault_delete("lofv_ABC").unwrap();
    assert_eq!(
        (last(&seen).method.as_str(), last(&seen).path.as_str()),
        ("DELETE", "/api/v1/lof/vault/lofv_ABC")
    );
    c.vault_stats().unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/vault/stats");
}

#[test]
fn audit_methods_and_export_text() {
    let (base, seen) = serve(Box::new(|_, path, _| {
        if path.contains("/export") {
            (200, vec![], "{\"seq\":1}\n{\"seq\":2}\n".into())
        } else {
            (200, vec![], r#"{"ok":true}"#.into())
        }
    }));
    let c = client(&base);
    c.audit_append(
        "staff:ada",
        "limit_change",
        "acct_1",
        &json!({"to": 5}),
        Some("2026-12-20T10:00:00Z"),
    )
    .unwrap();
    let s = last(&seen);
    assert_eq!(s.path, "/api/v1/lof/audit/events");
    assert_eq!(
        serde_json::from_str::<Value>(&s.body).unwrap()["at"],
        "2026-12-20T10:00:00Z"
    );
    c.audit_list(Some(10), 50).unwrap();
    assert_eq!(
        last(&seen).path,
        "/api/v1/lof/audit/events?from_seq=10&limit=50"
    );
    c.audit_verify().unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/audit/verify");
    assert_eq!(c.audit_export(Some(3)).unwrap().lines().count(), 2);
    assert_eq!(last(&seen).path, "/api/v1/lof/audit/export?from_seq=3");
}

#[test]
fn rules_methods() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.rules_list().unwrap();
    c.rules_create(&json!({"name": "r"})).unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/rules");
    c.rules_update("7", &json!({"enabled": false})).unwrap();
    assert_eq!(
        (last(&seen).method.as_str(), last(&seen).path.as_str()),
        ("PUT", "/api/v1/lof/rules/7")
    );
    c.rules_delete("7").unwrap();
    assert_eq!(last(&seen).method, "DELETE");
    c.rules_test(&json!({"name": "r"}), &json!({"event": "login"}))
        .unwrap();
    let s = last(&seen);
    assert_eq!(s.path, "/api/v1/lof/rules/test");
    assert_eq!(
        serde_json::from_str::<Value>(&s.body).unwrap(),
        json!({"rule": {"name": "r"}, "request": {"event": "login"}})
    );
}

#[test]
fn net_events_batch_limit() {
    let (base, seen) = ok_server();
    let c = client(&base);
    c.net_events(&[json!({"ip": "1.1.1.1", "path": "/.env", "status": 404})])
        .unwrap();
    assert_eq!(last(&seen).path, "/api/v1/lof/net/events");
    let big: Vec<Value> = (0..501).map(|_| json!({})).collect();
    assert!(matches!(c.net_events(&big), Err(LofError::Invalid(_))));
}

fn bundle_key() -> String {
    format!("lofbk_{}", "Q".repeat(43))
}

fn signed_bundle(version: i64) -> Value {
    let mut b = json!({"version": version, "issued_at": 1, "routes": [{"pattern": "/x", "rules": {"ip_deny": ["6.6.6.6"]}}]});
    let sig = sign_bundle(&b, &bundle_key()).unwrap();
    b["signature"] = json!(sig);
    b
}

#[test]
fn policy_bundle_etag_and_304() {
    let (base, seen) = serve(Box::new(|_, _, _| {
        (
            200,
            vec![("ETag".into(), "\"v1\"".into())],
            signed_bundle(1).to_string(),
        )
    }));
    let c = client(&base);
    let (b, etag) = c.net_policy_bundle(None).unwrap().unwrap();
    assert_eq!(b["version"], 1);
    assert_eq!(etag.as_deref(), Some("\"v1\""));
    assert!(last(&seen).header("If-None-Match").is_none());

    let (base2, seen2) = serve(Box::new(|_, _, _| (304, vec![], String::new())));
    let c2 = client(&base2);
    assert!(c2.net_policy_bundle(Some("\"v1\"")).unwrap().is_none());
    assert_eq!(last(&seen2).header("If-None-Match"), Some("\"v1\""));
}

#[test]
fn guard_refresh_installs_verified_bundle_and_caches() {
    let (base, seen) = serve(Box::new(|_, _, _| {
        (
            200,
            vec![("ETag".into(), "\"v1\"".into())],
            signed_bundle(1).to_string(),
        )
    }));
    let c = client(&base);
    let g = Guard::new(GuardConfig::new(&bundle_key()));
    assert!(g.refresh(&c, 1000).unwrap());
    assert!(g.has_bundle());
    // inside the 60 s TTL no request is made
    assert!(!g.refresh(&c, 1030).unwrap());
    assert_eq!(seen.lock().unwrap().len(), 1);
    // after the TTL it revalidates with the ETag
    let _ = g.refresh(&c, 1100);
    assert_eq!(last(&seen).header("If-None-Match"), Some("\"v1\""));
    let d = g.decide(&GuardRequest {
        method: "GET".into(),
        path: "/x".into(),
        ip: Some("6.6.6.6".parse().unwrap()),
        ..GuardRequest::default()
    });
    assert_eq!(d.reason, "ip_deny");
}

#[test]
fn guard_refresh_rejects_bundle_signed_with_another_key_and_keeps_old() {
    let (base, _) = serve(Box::new(|_, _, _| {
        (200, vec![], signed_bundle(2).to_string())
    }));
    let c = client(&base);
    let g = Guard::new(GuardConfig::new(&format!("lofbk_{}", "R".repeat(43))));
    assert!(g.refresh(&c, 1000).is_err());
    assert!(!g.has_bundle());
}

#[test]
fn guard_flush_events_posts_and_requeues_on_failure() {
    let (base, seen) = serve(Box::new(|_, _, n| {
        if n == 1 {
            (200, vec![], "{}".into())
        } else {
            (
                400,
                vec![],
                r#"{"error":{"code":"bad","message":"x"}}"#.into(),
            )
        }
    }));
    let c = client(&base);
    let g = Guard::new(GuardConfig::new(&bundle_key()));
    let r = GuardRequest {
        method: "GET".into(),
        path: "/.env".into(),
        ip: Some("1.2.3.4".parse().unwrap()),
        now: 5,
        ..GuardRequest::default()
    };
    g.record(&r, 404);
    g.record(&r, 404);
    assert_eq!(g.flush_events(&c, 10).unwrap(), 2);
    let body: Value = serde_json::from_str(&last(&seen).body).unwrap();
    assert_eq!(body["events"].as_array().unwrap().len(), 2);
    assert_eq!(body["events"][0]["path"], "/.env");
    g.record(&r, 404);
    assert!(g.flush_events(&c, 10).is_err());
    assert_eq!(g.queued_events(), 1, "failed batch goes back on the queue");
}
