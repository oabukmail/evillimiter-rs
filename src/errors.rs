// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only

use std::fmt;

/// Error types mirroring evillimiter_ng.lib.errors.
#[derive(Debug, Clone)]
pub enum Error {
    /// Byte value out of representable range.
    #[allow(dead_code)]
    ByteValue(String),
    /// Bitrate out of representable range / invalid.
    Bit(String),
    /// Environment / network setup failure.
    Envnet(String),
    /// System is not supported (not Linux).
    UnsupportedSystem(String),
    /// Program not run as root.
    Permission(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::ByteValue(m) => write!(f, "{m}"),
            Error::Bit(m) => write!(f, "{m}"),
            Error::Envnet(m) => write!(f, "{m}"),
            Error::UnsupportedSystem(m) => write!(f, "{m}"),
            Error::Permission(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
