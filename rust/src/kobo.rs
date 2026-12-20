//! [`Kobo`]: an integer-kobo amount for serde that refuses floats, strings and out-of-range numbers.
//!
//! `{"amount": 12.5}`, `{"amount": 100.0}` and `{"amount": "100"}` all fail to deserialize; only JSON
//! integers that fit an `i64` are accepted. Serializes as a plain integer.

use crate::error::Result;
use crate::money;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Money in kobo (1/100 naira).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Kobo(pub i64);

impl Kobo {
    /// Parse naira text such as `"12.30"` (see [`money::parse`]).
    pub fn parse_naira(text: &str) -> Result<Kobo> {
        money::parse(text).map(Kobo)
    }

    pub fn checked_add(self, other: Kobo) -> Result<Kobo> {
        money::add(self.0, other.0).map(Kobo)
    }

    pub fn checked_sub(self, other: Kobo) -> Result<Kobo> {
        money::sub(self.0, other.0).map(Kobo)
    }
}

impl fmt::Display for Kobo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&money::format(self.0))
    }
}

impl Serialize for Kobo {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_i64(self.0)
    }
}

struct KoboVisitor;

impl Visitor<'_> for KoboVisitor {
    type Value = Kobo;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an integer number of kobo (floats and strings are refused)")
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Kobo, E> {
        Ok(Kobo(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Kobo, E> {
        i64::try_from(v)
            .map(Kobo)
            .map_err(|_| E::custom("kobo amount out of range"))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> std::result::Result<Kobo, E> {
        Err(E::custom(
            "money must be an integer number of kobo, not a float",
        ))
    }
}

impl<'de> Deserialize<'de> for Kobo {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Kobo, D::Error> {
        d.deserialize_any(KoboVisitor)
    }
}
