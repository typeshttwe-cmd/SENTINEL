use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Result, Storage, StorageError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Theme {
    Dark,
    Light,
    System,
}

/// User preferences. New fields need a default so old databases still load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct Settings {
    pub theme: Theme,
    pub sample_interval_ms: u32,
    /// Measurements older than this are deleted.
    pub retention_days: u32,
    /// Probe the gateway of the selected interface while monitoring.
    pub measure_latency: bool,
    /// Ask the DNS server for device names after a scan.
    pub resolve_hostnames: bool,
    pub start_monitoring_on_launch: bool,
    /// `None` selects an interface automatically.
    pub interface_id: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            sample_interval_ms: 1000,
            retention_days: 7,
            measure_latency: true,
            resolve_hostnames: true,
            start_monitoring_on_launch: false,
            interface_id: None,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        if !(500..=60_000).contains(&self.sample_interval_ms) {
            return Err(StorageError::Invalid(
                "the sampling interval must be between 0.5 and 60 seconds".into(),
            ));
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err(StorageError::Invalid(
                "measurements can be kept for 1 to 365 days".into(),
            ));
        }
        Ok(())
    }
}

impl Storage {
    pub async fn settings(&self) -> Result<Settings> {
        let text: Option<String> =
            sqlx::query_scalar("SELECT value FROM application_settings WHERE key = 'settings'")
                .fetch_optional(&self.pool)
                .await?;
        text.map_or_else(
            || Ok(Settings::default()),
            |t| serde_json::from_str(&t).map_err(|e| StorageError::Corrupt(e.to_string())),
        )
    }

    pub async fn save_settings(&self, settings: &Settings) -> Result<()> {
        settings.validate()?;
        let text =
            serde_json::to_string(settings).map_err(|e| StorageError::Invalid(e.to_string()))?;
        sqlx::query(
            "INSERT INTO application_settings (key, value) VALUES ('settings', ?1)
             ON CONFLICT (key) DO UPDATE SET value = ?1",
        )
        .bind(text)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_settings_load_with_defaults() {
        let s: Settings = serde_json::from_str(r#"{"theme":"light","removed":1}"#).unwrap();
        assert_eq!(s.theme, Theme::Light);
        assert_eq!(s.retention_days, 7);
    }

    #[tokio::test]
    async fn out_of_range_settings_are_rejected() {
        let (_dir, s) = crate::test_storage().await;
        let bad = Settings {
            sample_interval_ms: 1,
            ..Default::default()
        };
        assert!(s.save_settings(&bad).await.is_err());
        assert_eq!(s.settings().await.unwrap(), Settings::default());
        s.close().await;
    }
}
