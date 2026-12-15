//! Domain types shared by every SENTINEL crate.
//!
//! This crate performs no I/O. Types that cross the frontend boundary derive
//! `TS`; `cargo test -p sentinel-core` regenerates the TypeScript definitions.

mod error;
mod mac;
mod model;
mod subnet;

pub use error::{Error, ErrorKind, Result};
pub use mac::MacAddr;
pub use model::*;
pub use subnet::{MAX_SWEEP_HOSTS, SweepTarget, SweepTargetError};

/// Milliseconds since the Unix epoch (UTC).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
