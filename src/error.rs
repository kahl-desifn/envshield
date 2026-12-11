//! Error type for the crate.

use thiserror::Error;

/// Everything that can go wrong while scanning.
#[derive(Debug, Error)]
pub enum Error {
    /// Filesystem failure carrying the offending path.
    #[error("io error on {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A rule pattern failed to compile (a bug, not user input).
    #[error("invalid rule {rule}: {detail}")]
    Rule {
        /// Rule identifier.
        rule: String,
        /// Regex error message.
        detail: String,
    },
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Build an [`Error::Io`] from a path and an io error.
pub fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Error {
    Error::Io {
        path: path.as_ref().display().to_string(),
        source,
    }
}
