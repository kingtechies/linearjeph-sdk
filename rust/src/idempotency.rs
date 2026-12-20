//! Server-side idempotency helper: run a side-effecting closure once per `Idempotency-Key`.
//!
//! * Same key, same request fingerprint: the stored result is replayed and the closure does not run.
//! * Same key, different fingerprint: [`IdemError::Conflict`] (a client bug or an attack).
//! * Same key while the first call is still running: [`IdemError::InFlight`].
//! * Closure returned `Err` (or panicked): nothing is stored, so the client may retry.

use crate::lof::hex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

/// Length-prefixed SHA-256 of request parts (method, path, body...), so `("ab","c")` != `("a","bc")`.
#[must_use]
pub fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    hex(&h.finalize())
}

/// Failure of [`IdempotencyCache::run`].
#[derive(Debug, PartialEq, Eq)]
pub enum IdemError<E> {
    /// Key reused with a different request.
    Conflict,
    /// Key is being processed right now.
    InFlight,
    /// The closure's own error.
    Inner(E),
}

enum Entry<T> {
    InFlight { fp: String },
    Done { fp: String, value: T, expires: i64 },
}

/// In-memory cache. For multi-process services keep the same state machine in your database.
pub struct IdempotencyCache<T: Clone> {
    inner: Mutex<HashMap<String, Entry<T>>>,
    ttl_s: i64,
}

struct Cleanup<'a, T: Clone> {
    cache: &'a IdempotencyCache<T>,
    key: &'a str,
    armed: bool,
}

impl<T: Clone> Drop for Cleanup<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut g) = self.cache.inner.lock() {
                g.remove(self.key);
            }
        }
    }
}

impl<T: Clone> IdempotencyCache<T> {
    #[must_use]
    pub fn new(ttl_s: i64) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl_s,
        }
    }

    /// Returns `(value, replayed)`.
    pub fn run<E>(
        &self,
        key: &str,
        fp: &str,
        now: i64,
        f: impl FnOnce() -> Result<T, E>,
    ) -> Result<(T, bool), IdemError<E>> {
        {
            let mut g = self.inner.lock().map_err(|_| IdemError::InFlight)?;
            g.retain(|_, e| !matches!(e, Entry::Done { expires, .. } if *expires <= now));
            match g.get(key) {
                Some(Entry::Done { fp: f0, value, .. }) => {
                    return if f0 == fp {
                        Ok((value.clone(), true))
                    } else {
                        Err(IdemError::Conflict)
                    };
                }
                Some(Entry::InFlight { fp: f0 }) => {
                    return Err(if f0 == fp {
                        IdemError::InFlight
                    } else {
                        IdemError::Conflict
                    });
                }
                None => {
                    g.insert(key.to_string(), Entry::InFlight { fp: fp.to_string() });
                }
            }
        }
        let mut cleanup = Cleanup {
            cache: self,
            key,
            armed: true,
        };
        let value = f().map_err(IdemError::Inner)?;
        cleanup.armed = false;
        if let Ok(mut g) = self.inner.lock() {
            g.insert(
                key.to_string(),
                Entry::Done {
                    fp: fp.to_string(),
                    value: value.clone(),
                    expires: now.saturating_add(self.ttl_s),
                },
            );
        }
        Ok((value, false))
    }
}
