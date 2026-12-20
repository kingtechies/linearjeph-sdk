//! Refresh-token rotation with reuse detection.
//!
//! Tokens are opaque (`lofr1_` + 32 random bytes). The store keeps only `SHA-256(token)`. Presenting a token
//! that was already rotated revokes the whole family (the thief and the owner both lose the session).

use crate::lof::hex;
use crate::{b64url, random_bytes};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// Result of consuming a stored token hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consume {
    Unknown,
    /// First use; carries the family id.
    Fresh(String),
    /// Already used before; carries the family id.
    Used(String),
}

/// Pluggable storage. Implementations must make `consume` atomic (a database row update, for example).
pub trait RefreshStore {
    fn insert(&self, token_hash: &str, family: &str);
    fn consume(&self, token_hash: &str) -> Consume;
    fn revoke_family(&self, family: &str);
    fn is_revoked(&self, family: &str) -> bool;
}

/// Why a rotation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshError {
    Unknown,
    /// An old token was replayed: the family has now been revoked.
    Reused {
        family: String,
    },
    Revoked {
        family: String,
    },
}

/// A freshly issued token and its family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub token: String,
    pub family: String,
}

fn hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn new_token() -> String {
    format!("lofr1_{}", b64url(&random_bytes(32)))
}

/// Start a new family (a login) or add a token to an existing one.
pub fn issue(store: &dyn RefreshStore, family: &str) -> Issued {
    let token = new_token();
    store.insert(&hash(&token), family);
    Issued {
        token,
        family: family.to_string(),
    }
}

/// Exchange `token` for a new one in the same family.
pub fn rotate(store: &dyn RefreshStore, token: &str) -> Result<Issued, RefreshError> {
    if token.len() > 128 || !token.starts_with("lofr1_") {
        return Err(RefreshError::Unknown);
    }
    match store.consume(&hash(token)) {
        Consume::Unknown => Err(RefreshError::Unknown),
        Consume::Used(family) => {
            store.revoke_family(&family);
            Err(RefreshError::Reused { family })
        }
        Consume::Fresh(family) => {
            if store.is_revoked(&family) {
                return Err(RefreshError::Revoked { family });
            }
            Ok(issue(store, &family))
        }
    }
}

#[derive(Default)]
struct MemInner {
    tokens: HashMap<String, (String, bool)>,
    revoked: HashSet<String>,
}

/// In-memory store for tests and single-process services.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<MemInner>,
}

impl MemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl RefreshStore for MemoryStore {
    fn insert(&self, token_hash: &str, family: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.tokens
                .insert(token_hash.to_string(), (family.to_string(), false));
        }
    }

    fn consume(&self, token_hash: &str) -> Consume {
        let Ok(mut g) = self.inner.lock() else {
            return Consume::Unknown;
        };
        match g.tokens.get_mut(token_hash) {
            None => Consume::Unknown,
            Some((fam, used)) => {
                if *used {
                    Consume::Used(fam.clone())
                } else {
                    *used = true;
                    Consume::Fresh(fam.clone())
                }
            }
        }
    }

    fn revoke_family(&self, family: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.revoked.insert(family.to_string());
        }
    }

    fn is_revoked(&self, family: &str) -> bool {
        self.inner
            .lock()
            .map_or(true, |g| g.revoked.contains(family))
    }
}
