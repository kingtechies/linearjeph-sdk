#![cfg(feature = "client")]

use linearjeph_lof::prophecy::{tool, Client};
use linearjeph_lof::LofError;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// (request line, Authorization header, body)
type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

fn serve(status: u16, reply: &'static str) -> (Client, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let (mut auth, mut len) = (String::new(), 0usize);
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let Some((k, v)) = h.trim_end().split_once(':') else {
                    break;
                };
                if k.eq_ignore_ascii_case("content-length") {
                    len = v.trim().parse().unwrap();
                }
                if k.eq_ignore_ascii_case("authorization") {
                    auth = v.trim().to_string();
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            log.lock().unwrap().push((
                line.trim_end().replace(" HTTP/1.1", ""),
                auth,
                String::from_utf8(body).unwrap(),
            ));
            let mut s = stream;
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    let c = Client::new("ljp_sk_secret", Some(&base))
        .unwrap()
        .max_retries(2)
        .base_delay(Duration::from_millis(1));
    (c, seen)
}

#[test]
fn unknown_tool_and_fields() {
    let (c, seen) = serve(
        200,
        r#"{"tool":"future.tool","version":"1.9.0","new_field":{"x":1},"plain":{"what":"W","means":"M","next":"N","trust":"T","later":1,"words":[{"term":"a","meaning":"b","later":2}]},"sections":[{"kind":"new_kind","later":1}]}"#,
    );
    let r = c.oracle("future.tool", &json!({"a": 1}), true).unwrap();
    let plain = r.plain.unwrap();
    assert_eq!(
        (plain.trust.as_str(), plain.words[0].term.as_str()),
        ("T", "a")
    );
    assert_eq!(r.sections[0]["kind"], "new_kind");
    assert_eq!(r.raw["new_field"]["x"], 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST /api/v1/prophecy/sdk/oracle");
    assert_eq!(seen[0].1, "Bearer ljp_sk_secret");
    let body: Value = serde_json::from_str(&seen[0].2).unwrap();
    assert_eq!(
        body,
        json!({"tool":"future.tool","input":{"a":1},"save":true})
    );
}

#[test]
fn quantum_physics_and_topic() {
    let (c, seen) = serve(200, r#"{"summary":"s"}"#);
    c.oracle(tool::QUANTUM_SIMILAR_DAYS, &Value::Null, false)
        .unwrap();
    c.oracle(tool::PHYSICS_FLOW, &Value::Null, false).unwrap();
    c.ask_topic("runway").unwrap();
    let seen = seen.lock().unwrap();
    let body = |i: usize| serde_json::from_str::<Value>(&seen[i].2).unwrap();
    assert_eq!(body(0)["tool"], "quantum.similar_days");
    assert_eq!(body(1)["tool"], "physics.flow");
    assert_eq!(
        body(2),
        json!({"tool":"start.ask","input":{"topic":"runway"}})
    );
}

#[test]
fn ask_report_refresh_live_tools() {
    let (c, seen) = serve(200, r#"{"summary":"s"}"#);
    assert!(c
        .ask("Should I raise my price?", &[])
        .unwrap()
        .plain
        .is_none());
    c.report(Some("revenue")).unwrap();
    c.refresh().unwrap();
    c.live().unwrap();
    c.oracle_tools().unwrap();
    c.oracle(tool::DECIDE_CHOICE, &Value::Null, false).unwrap();
    let seen = seen.lock().unwrap();
    let body: Value = serde_json::from_str(&seen[0].2).unwrap();
    assert_eq!(
        body,
        json!({"tool":"start.ask","input":{"question":"Should I raise my price?"}})
    );
    assert_eq!(seen[1].0, "GET /api/v1/prophecy/sdk/report?section=revenue");
    assert_eq!(
        (seen[2].0.as_str(), seen[2].2.as_str()),
        ("POST /api/v1/prophecy/sdk/refresh", "{}")
    );
    assert_eq!(seen[3].0, "GET /api/v1/prophecy/sdk/live");
    assert_eq!(seen[4].1, "", "the catalogue call sends no key");
    assert!(seen[5].2.contains(r#""input":{}"#));
    assert!(!format!("{c:?}").contains("ljp_sk"));
}

#[test]
fn errors() {
    for (status, calls) in [(400, 1), (402, 1), (429, 3)] {
        let (c, seen) = serve(
            status,
            r#"{"error":{"code":"some_code","message":"Question: is required."}}"#,
        );
        let e = c.ask("private-words", &[]).unwrap_err();
        assert_eq!(
            e,
            LofError::Api {
                status,
                code: "some_code".into(),
                message: "Question: is required.".into()
            }
        );
        assert_eq!(seen.lock().unwrap().len(), calls);
    }
    for (status, body) in [(400, "echo private-words"), (200, "<html>private-words")] {
        let (c, _) = serve(status, body);
        let e = c.ask("private-words", &[]).unwrap_err();
        assert!(!e.to_string().contains("private"), "{e}");
    }
    assert!(Client::new(" ", None).is_err());
    assert!(Client::new("k", Some("http://example.com")).is_err());
}

/// Fails every first attempt with 503 and records (request line, Idempotency-Key, body).
fn flaky() -> (Client, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().flatten().enumerate() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let (mut key, mut len) = (String::new(), 0usize);
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let Some((k, v)) = h.trim_end().split_once(':') else {
                    break;
                };
                if k.eq_ignore_ascii_case("content-length") {
                    len = v.trim().parse().unwrap();
                }
                if k.eq_ignore_ascii_case("idempotency-key") {
                    key = v.trim().to_string();
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            log.lock().unwrap().push((
                line.trim_end().replace(" HTTP/1.1", ""),
                key,
                String::from_utf8(body).unwrap(),
            ));
            let status = if n % 2 == 0 { 503 } else { 200 };
            let mut s = stream;
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
        }
    });
    let c = Client::new("ljp_sk_secret", Some(&base))
        .unwrap()
        .base_delay(Duration::from_millis(1));
    (c, seen)
}

#[test]
fn decisions_idempotency_and_traditions() {
    let (c, seen) = flaky();
    let take = || std::mem::take(&mut *seen.lock().unwrap());
    let d = json!({"review_on": "2027-01-31"});

    c.create_decision(&d, None).unwrap();
    let a = take();
    c.create_decision(&d, None).unwrap();
    let b = take();
    assert_eq!(a.len(), 2);
    assert_eq!(a[0].1.len(), 32);
    assert_eq!(a[0].1, a[1].1);
    assert_ne!(a[0].1, b[0].1);
    c.oracle("x.y", &Value::Null, true).unwrap();
    let s = take();
    assert_eq!((s[0].1.len(), &s[0].1), (32, &s[1].1));
    c.create_decision(&d, Some("mine-1")).unwrap();
    assert!(take().iter().all(|r| r.1 == "mine-1"));
    c.oracle_saved("x.y", &Value::Null, "mine-2").unwrap();
    let s = take();
    assert!(s
        .iter()
        .all(|r| r.1 == "mine-2" && r.2.contains(r#""save":true"#)));
    c.ask("q", &["tarot"]).unwrap();
    let s = take();
    assert!(s[0].1.is_empty() && s[0].2.contains(r#""traditions":["tarot"]"#));
    c.decisions(Some("due")).unwrap();
    assert_eq!(take()[0].0, "GET /api/v1/prophecy/sdk/decisions?status=due");
    c.update_decision(7, &json!({"actual": 3})).unwrap();
    let s = take();
    assert_eq!(s[0].0, "PATCH /api/v1/prophecy/sdk/decisions/7");
    assert_eq!(s[0].2, r#"{"actual":3}"#);
    assert!(c.create_decision(&d, Some("a b")).is_err());
    assert!(c.create_decision(&d, Some(&"a".repeat(201))).is_err());
    assert!(c.update_decision(0, &d).is_err());
}
