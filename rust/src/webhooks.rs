//! Verification of `LOF-Signature` webhook headers (alias of [`crate::crypto::verify_webhook`]).

use crate::crypto;

/// Name of the header LOF sends with every webhook delivery.
pub const HEADER: &str = "LOF-Signature";

/// Default replay tolerance in seconds.
pub const TOLERANCE_S: i64 = 300;

/// Verify the `LOF-Signature` header value (`t=<unix>,v1=<hex>`) against the raw request body.
/// `now` is the current unix time. Uses a 300 s tolerance.
#[must_use]
pub fn verify(secret: &str, body: &str, header: &str, now: i64) -> bool {
    crypto::verify_webhook(secret, body, header, now, TOLERANCE_S)
}
