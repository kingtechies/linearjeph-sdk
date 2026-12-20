//! `tower` adapter for [`Guard`] (feature `tower`).
//!
//! ```ignore
//! let guard = std::sync::Arc::new(Guard::new(GuardConfig::new(&bundle_key)));
//! let app = tower::ServiceBuilder::new().layer(GuardLayer::new(guard)).service(inner);
//! ```
//!
//! The client IP comes from a `std::net::SocketAddr` request extension (axum `ConnectInfo` users should
//! copy it in), or from the header named by [`GuardLayer::trusted_ip_header`] (only set it behind a proxy
//! you control). Refused requests get an empty body (`ResBody: Default`), the decision headers and, for
//! rate limits, `Retry-After`. The evaluator never returns tarpit; a `Tarpit` action (kept for compatibility) would answer 403 with
//! `LOF-Tarpit-Ms`.
//! Every response, allowed or not, carries `LOF-Request-Id`.

use crate::guard::{Decision, Guard, GuardRequest};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

/// Layer that wraps a service with a [`Guard`].
#[derive(Clone)]
pub struct GuardLayer {
    guard: Arc<Guard>,
    ip_header: Option<HeaderName>,
    pass_header: HeaderName,
}

impl GuardLayer {
    #[must_use]
    pub fn new(guard: Arc<Guard>) -> Self {
        Self {
            guard,
            ip_header: None,
            pass_header: HeaderName::from_static("lof-challenge-token"),
        }
    }

    /// Read the client IP from this header (first comma-separated value), for example `x-forwarded-for`.
    #[must_use]
    pub fn trusted_ip_header(mut self, name: &str) -> Self {
        self.ip_header = HeaderName::from_bytes(name.as_bytes()).ok();
        self
    }

    /// Header carrying the challenge pass (default `LOF-Challenge-Token`). The pass only counts when a verifier
    /// is set with [`Guard::set_pass_verifier`].
    #[must_use]
    pub fn pass_header(mut self, name: &str) -> Self {
        if let Ok(h) = HeaderName::from_bytes(name.as_bytes()) {
            self.pass_header = h;
        }
        self
    }
}

impl<S> Layer<S> for GuardLayer {
    type Service = GuardService<S>;

    fn layer(&self, inner: S) -> GuardService<S> {
        GuardService {
            inner,
            guard: self.guard.clone(),
            ip_header: self.ip_header.clone(),
            pass_header: self.pass_header.clone(),
        }
    }
}

/// The wrapped service.
#[derive(Clone)]
pub struct GuardService<S> {
    inner: S,
    guard: Arc<Guard>,
    ip_header: Option<HeaderName>,
    pass_header: HeaderName,
}

fn header_str<'a, B>(req: &'a Request<B>, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

fn to_guard_request<B>(
    req: &Request<B>,
    ip_header: Option<&HeaderName>,
    pass_header: &HeaderName,
) -> GuardRequest {
    let ip: Option<IpAddr> = ip_header
        .and_then(|h| req.headers().get(h))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.trim().parse().ok())
        .or_else(|| req.extensions().get::<SocketAddr>().map(SocketAddr::ip));
    GuardRequest {
        method: req.method().as_str().to_string(),
        path: req.uri().path().to_string(),
        query: req.uri().query().map(str::to_string),
        ip,
        user_agent: header_str(req, "user-agent").map(str::to_string),
        body_len: header_str(req, "content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        pass_token: req
            .headers()
            .get(pass_header)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        ..GuardRequest::default()
    }
}

fn apply_headers<B>(res: &mut Response<B>, d: &Decision) {
    for (n, v) in &d.headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(n.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            res.headers_mut().insert(n, v);
        }
    }
    if let Some(ms) = d.delay_ms {
        if let Ok(v) = HeaderValue::from_str(&ms.to_string()) {
            res.headers_mut()
                .insert(HeaderName::from_static("lof-tarpit-ms"), v);
        }
    }
}

impl<S, B, R> Service<Request<B>> for GuardService<S>
where
    S: Service<Request<B>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: Send + 'static,
    R: Default + Send + 'static,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let greq = to_guard_request(&req, self.ip_header.as_ref(), &self.pass_header);
        let d = self.guard.decide(&greq);
        if !d.allowed() {
            self.guard.record(&greq, d.status);
            let mut res = Response::new(R::default());
            *res.status_mut() = StatusCode::from_u16(d.status).unwrap_or(StatusCode::FORBIDDEN);
            apply_headers(&mut res, &d);
            return Box::pin(async move { Ok(res) });
        }
        // Tower convention: the clone that was polled ready is the one we call.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let guard = self.guard.clone();
        let fut = inner.call(req);
        Box::pin(async move {
            let mut res = fut.await?;
            guard.record(&greq, res.status().as_u16());
            apply_headers(&mut res, &d);
            Ok(res)
        })
    }
}
