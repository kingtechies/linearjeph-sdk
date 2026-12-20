#![cfg(feature = "tower")]
//! The tower Layer around the Guard, driven without an async runtime.

use http::{Request, Response, StatusCode};
use linearjeph_lof::bundle::sign_bundle;
use linearjeph_lof::guard::{Guard, GuardConfig};
use linearjeph_lof::tower::GuardLayer;
use serde_json::json;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use tower_layer::Layer;
use tower_service::Service;

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = Waker::from(Arc::new(Noop));
    let mut cx = Context::from_waker(&waker);
    let mut f = Box::pin(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Clone)]
struct Echo;

impl Service<Request<()>> for Echo {
    type Response = Response<String>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<String>, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<()>) -> Self::Future {
        Box::pin(async { Ok(Response::new("inner".to_string())) })
    }
}

fn service(
) -> impl Service<Request<()>, Response = Response<String>, Error = std::convert::Infallible> {
    let key = format!("lofbk_{}", "T".repeat(43));
    let mut b = json!({"version": 1, "issued_at": 1, "routes": [
        {"pattern": "/blocked/*", "rules": {"ip_deny": ["6.6.6.6"], "country_deny": []}},
        {"pattern": "/limited", "rules": {"rate": {"per_ip": 1, "window_s": 3600}}},
        {"pattern": "/chal", "rules": {"require_challenge": true}}],
        "intel": {"indicators": [{"type": "ip", "value": "7.7.7.7"}]}});
    let sig = sign_bundle(&b, &key).unwrap();
    b["signature"] = json!(sig);
    let guard = Arc::new(Guard::new(GuardConfig::new(&key)));
    guard.set_bundle(&b).unwrap();
    GuardLayer::new(guard)
        .trusted_ip_header("x-forwarded-for")
        .layer(Echo)
}

fn get(path: &str, ip: &str) -> Request<()> {
    Request::builder()
        .uri(path)
        .header("x-forwarded-for", ip)
        .body(())
        .unwrap()
}

#[test]
fn allowed_requests_reach_inner_and_get_request_id() {
    let mut s = service();
    let res = block_on(s.call(get("/blocked/1", "8.8.8.8"))).unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "inner");
    assert!(res.headers()["lof-request-id"]
        .to_str()
        .unwrap()
        .starts_with("req_"));
}

#[test]
fn blocked_requests_never_reach_inner() {
    let mut s = service();
    let res = block_on(s.call(get("/blocked/1", "6.6.6.6, 8.8.8.8"))).unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(res.body(), "", "default body, inner not called");
    assert!(res.headers().contains_key("lof-request-id"));
}

#[test]
fn rate_limit_answers_429_with_retry_after() {
    let mut s = service();
    assert_eq!(
        block_on(s.call(get("/limited", "9.9.9.9")))
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let res = block_on(s.call(get("/limited", "9.9.9.9"))).unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        res.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
}

#[test]
fn challenge_and_indicator_shapes() {
    let mut s = service();
    let res = block_on(s.call(get("/chal", "8.8.8.8"))).unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers()["lof-challenge"], "required");
    let t = block_on(s.call(get("/anything", "7.7.7.7"))).unwrap();
    assert_eq!(t.status(), StatusCode::FORBIDDEN);
    assert!(t.headers().get("lof-tarpit-ms").is_none());
}

#[test]
fn socket_addr_extension_is_used_without_trusted_header() {
    let key = format!("lofbk_{}", "T".repeat(43));
    let mut b = json!({"version": 1, "issued_at": 1, "routes": [{"pattern": "/**", "rules": {"ip_deny": ["5.5.5.5"]}}]});
    let sig = sign_bundle(&b, &key).unwrap();
    b["signature"] = json!(sig);
    let guard = Arc::new(Guard::new(GuardConfig::new(&key)));
    guard.set_bundle(&b).unwrap();
    let mut s = GuardLayer::new(guard).layer(Echo);
    let mut req = Request::builder()
        .uri("/a")
        .header("x-forwarded-for", "8.8.8.8")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert("5.5.5.5:1234".parse::<SocketAddr>().unwrap());
    assert_eq!(
        block_on(s.call(req)).unwrap().status(),
        StatusCode::FORBIDDEN,
        "header ignored, socket used"
    );
}

#[test]
fn challenge_token_header_is_read_and_verified() {
    let key = format!("lofbk_{}", "T".repeat(43));
    let mut b = json!({"version": 1, "issued_at": 1, "routes": [
        {"pattern": "/chal", "rules": {"require_challenge": true}}]});
    let sig = sign_bundle(&b, &key).unwrap();
    b["signature"] = json!(sig);
    let guard = Arc::new(Guard::new(GuardConfig::new(&key)));
    guard.set_bundle(&b).unwrap();
    let mut s = GuardLayer::new(guard.clone()).layer(Echo);
    let with = |tok: &str| {
        Request::builder()
            .uri("/chal")
            .header("LOF-Challenge-Token", tok)
            .body(())
            .unwrap()
    };
    assert_eq!(
        block_on(s.call(with("lofc_good.sig"))).unwrap().status(),
        StatusCode::UNAUTHORIZED,
        "no verifier: header is never trusted"
    );
    guard.set_pass_verifier(Box::new(|t| t == "lofc_good.sig"));
    assert_eq!(
        block_on(s.call(with("lofc_good.sig"))).unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        block_on(s.call(with("lofc_bad.sig"))).unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}
