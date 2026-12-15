use sentinel_core::ErrorKind;
use sentinel_storage::StorageError;
use serde::Serialize;
use ts_rs::TS;

/// Error shape received by the frontend.
#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct AppError {
    pub kind: ErrorKind,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, AppError>;

impl AppError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    pub fn os(operation: &str, e: impl std::fmt::Display) -> Self {
        sentinel_core::Error::os(operation, e).into()
    }
}

impl From<sentinel_core::Error> for AppError {
    fn from(e: sentinel_core::Error) -> Self {
        Self {
            kind: e.kind(),
            message: e.to_string(),
        }
    }
}

impl From<StorageError> for AppError {
    fn from(e: StorageError) -> Self {
        Self {
            kind: match e {
                StorageError::Invalid(_) => ErrorKind::InvalidInput,
                _ => ErrorKind::Storage,
            },
            message: e.to_string(),
        }
    }
}
