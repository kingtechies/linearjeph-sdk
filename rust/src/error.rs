use std::fmt;

/// Errors from the LOF SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LofError {
    /// Input failed validation (bad identifier, malformed amount, bad key size, ...).
    Invalid(String),
    /// Integer overflow in kobo arithmetic.
    Overflow,
    /// Decryption failed: wrong key, wrong AAD, tampering or malformed value.
    Decrypt,
    /// The API answered with a non-2xx status.
    Api {
        status: u16,
        code: String,
        message: String,
    },
    /// Network failure or unreadable response.
    Transport(String),
}

impl LofError {
    pub(crate) fn invalid(msg: impl Into<String>) -> Self {
        LofError::Invalid(msg.into())
    }
}

impl fmt::Display for LofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LofError::Invalid(m) => write!(f, "invalid input: {m}"),
            LofError::Overflow => write!(f, "integer overflow"),
            LofError::Decrypt => write!(f, "could not open sealed value"),
            LofError::Api {
                status,
                code,
                message,
            } => write!(f, "api error {status} {code}: {message}"),
            LofError::Transport(m) => write!(f, "transport error: {m}"),
        }
    }
}

impl std::error::Error for LofError {}

pub type Result<T> = std::result::Result<T, LofError>;
