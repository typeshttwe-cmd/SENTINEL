//! SQLite persistence: settings, device inventory and measurements.

mod devices;
mod metrics;
mod settings;

use std::{path::Path, time::Duration};

use sentinel_core::Interface;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

pub use devices::{Device, DeviceAddress, DeviceEdit, DeviceEvent, DeviceEventKind};
pub use metrics::{
    BandwidthHistory, BandwidthPoint, LatencyHistory, LatencyPoint, LatencyRecord, MetricRecord,
    MonitoringSession,
};
pub use settings::{Settings, Theme};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the database could not be upgraded: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("stored data could not be read: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Clone)]
pub struct Storage {
    pool: SqlitePool,
}

impl Storage {
    /// Opens the database, creating and upgrading it as needed.
    pub async fn open(path: &Path) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Runs SQLite's integrity check. An empty list means no problems.
    pub async fn integrity_problems(&self) -> Result<Vec<String>> {
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().filter(|r| r != "ok").collect())
    }

    /// Writes a consistent copy of the database to a path that does not exist.
    pub async fn backup(&self, to: &Path) -> Result<()> {
        if to.exists() {
            return Err(StorageError::Invalid(
                "the backup file already exists; choose a new name".into(),
            ));
        }
        let to = to
            .to_str()
            .ok_or_else(|| StorageError::Invalid("the backup path is not valid text".into()))?;
        sqlx::query("VACUUM INTO ?")
            .bind(to)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Remembers interface names so that history stays readable after an
    /// adapter is removed.
    pub async fn remember_interfaces(&self, list: &[Interface], now: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for i in list {
            let kind = serde_json::to_value(i.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            sqlx::query(
                "INSERT INTO interfaces (id, name, kind, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT (id) DO UPDATE SET name = ?2, kind = ?3, last_seen = ?4",
            )
            .bind(&i.id)
            .bind(&i.name)
            .bind(kind)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn test_storage() -> (tempfile::TempDir, Storage) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::open(&dir.path().join("test.db")).await.unwrap();
    (dir, storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn data_survives_reopening() {
        let (dir, s) = test_storage().await;
        let settings = Settings {
            retention_days: 30,
            ..Default::default()
        };
        s.save_settings(&settings).await.unwrap();
        s.close().await;
        let s = Storage::open(&dir.path().join("test.db")).await.unwrap();
        assert_eq!(s.settings().await.unwrap(), settings);
        assert!(s.integrity_problems().await.unwrap().is_empty());
        s.close().await;
    }

    #[tokio::test]
    async fn backup_is_a_usable_copy_and_never_overwrites() {
        let (dir, s) = test_storage().await;
        let copy = dir.path().join("it's a copy.db");
        s.backup(&copy).await.unwrap();
        assert!(matches!(
            s.backup(&copy).await,
            Err(StorageError::Invalid(_))
        ));
        let c = Storage::open(&copy).await.unwrap();
        assert!(c.integrity_problems().await.unwrap().is_empty());
        c.close().await;
        s.close().await;
    }
}
