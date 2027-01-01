//! Offline inspection and deterministic conversion. All offsets count bytes from zero.
#![forbid(unsafe_code)]
use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("verification mismatch: {0}")]
    Mismatch(&'static str),
}
pub type Result<T> = std::result::Result<T, Error>;
fn invalid(e: impl std::fmt::Display) -> Error {
    Error::Invalid(e.to_string())
}
fn bounded(r: impl io::Read, max: u64) -> Result<Vec<u8>> {
    use io::Read;
    let mut b = Vec::new();
    r.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err(Error::Limit("input byte budget"));
    }
    Ok(b)
}
#[cfg(feature = "convert")]
pub mod convert;
#[cfg(feature = "formats")]
pub mod formats;
#[cfg(feature = "proof")]
pub mod proof;
pub mod scan;
