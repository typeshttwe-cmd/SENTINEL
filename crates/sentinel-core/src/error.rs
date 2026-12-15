use serde::Serialize;
use ts_rs::TS;

pub type Result<T> = std::result::Result<T, Error>;

/// Errors raised by platform, discovery and monitoring code.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{operation} was denied by the operating system: {detail}")]
    PermissionDenied { operation: String, detail: String },
    #[error("{0}")]
    Unsupported(String),
    #[error("{operation} failed: {detail}")]
    Os { operation: String, detail: String },
}

/// Machine-readable error category for the frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ErrorKind {
    InvalidInput,
    NotFound,
    PermissionDenied,
    Unsupported,
    Os,
    Storage,
}

impl Error {
    pub fn os(operation: impl Into<String>, detail: impl std::fmt::Display) -> Self {
        Self::Os {
            operation: operation.into(),
            detail: detail.to_string(),
        }
    }

    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::InvalidInput(_) => ErrorKind::InvalidInput,
            Self::NotFound(_) => ErrorKind::NotFound,
            Self::PermissionDenied { .. } => ErrorKind::PermissionDenied,
            Self::Unsupported(_) => ErrorKind::Unsupported,
            Self::Os { .. } => ErrorKind::Os,
        }
    }
}
