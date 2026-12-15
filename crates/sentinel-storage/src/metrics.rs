use sentinel_core::PingOutcome;
use serde::Serialize;
use sqlx::FromRow;
use ts_rs::TS;

use crate::{Result, Storage, StorageError};

const DAY_MS: i64 = 86_400_000;
/// Upper bound on points per chart, which also bounds the response size.
const MAX_POINTS: i64 = 2000;

/// One stored interval of interface traffic.
#[derive(Debug, Clone)]
pub struct MetricRecord {
    pub interface_id: String,
    pub at: i64,
    pub interval_ms: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub errors: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone)]
pub struct LatencyRecord {
    pub interface_id: String,
    pub at: i64,
    pub target: String,
    /// `None` when the probe could not be sent.
    pub result: Option<PingOutcome>,
}

/// Average and peak rates in bits per second. All `None` means no measurement
/// exists for this bucket, which is different from zero traffic.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct BandwidthPoint {
    #[ts(type = "number")]
    pub at: i64,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub rx_peak_bps: Option<f64>,
    pub tx_peak_bps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct BandwidthHistory {
    #[ts(type = "number")]
    pub bucket_ms: i64,
    pub points: Vec<BandwidthPoint>,
    #[ts(type = "number")]
    pub rx_bytes: i64,
    #[ts(type = "number")]
    pub tx_bytes: i64,
    #[ts(type = "number")]
    pub rx_packets: i64,
    #[ts(type = "number")]
    pub tx_packets: i64,
    #[ts(type = "number")]
    pub errors: i64,
    #[ts(type = "number")]
    pub dropped: i64,
    /// How much of the requested range was actually measured.
    #[ts(type = "number")]
    pub measured_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct LatencyPoint {
    #[ts(type = "number")]
    pub at: i64,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Percentage of probes without a reply. `None` without probes.
    pub loss_pct: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct LatencyHistory {
    #[ts(type = "number")]
    pub bucket_ms: i64,
    pub points: Vec<LatencyPoint>,
    pub replies: u32,
    /// Timeouts and unreachable reports.
    pub lost: u32,
    /// Probes that could not be sent; excluded from the loss percentage.
    pub errors: u32,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    /// Addresses probed in this range.
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, FromRow, TS)]
#[ts(export)]
pub struct MonitoringSession {
    #[ts(type = "number")]
    pub id: i64,
    #[ts(type = "number")]
    pub started_at: i64,
    #[ts(type = "number | null")]
    pub ended_at: Option<i64>,
    pub interval_ms: u32,
    pub interrupted: bool,
}

#[derive(FromRow)]
struct TrafficRow {
    bucket: i64,
    rx: i64,
    tx: i64,
    ms: i64,
    rx_peak: f64,
    tx_peak: f64,
    rx_packets: i64,
    tx_packets: i64,
    errors: i64,
    dropped: i64,
}

#[derive(FromRow)]
struct LatencyRow {
    bucket: i64,
    sum_us: Option<i64>,
    min_us: Option<i64>,
    max_us: Option<i64>,
    replies: i64,
    lost: i64,
    errors: i64,
}

/// SQLite integers are signed; real counters never reach this limit.
fn int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn percent(lost: i64, replies: i64) -> Option<f64> {
    (lost + replies > 0).then(|| lost as f64 * 100.0 / (lost + replies) as f64)
}

/// Bucket numbers covering `from..to`, aligned to multiples of the bucket size
/// so that repeated queries return the same boundaries.
fn buckets(from: i64, to: i64, size: i64) -> Result<std::ops::RangeInclusive<i64>> {
    if from < 0 || to <= from || size <= 0 || (to - from) / size > MAX_POINTS {
        return Err(StorageError::Invalid("invalid time range".into()));
    }
    Ok(from / size..=(to - 1) / size)
}

impl Storage {
    pub async fn start_session(&self, at: i64, interval_ms: u32) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "INSERT INTO monitoring_sessions (started_at, interval_ms) VALUES (?, ?) RETURNING id",
        )
        .bind(at)
        .bind(interval_ms)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn end_session(&self, id: i64, at: i64) -> Result<()> {
        sqlx::query("UPDATE monitoring_sessions SET ended_at = ? WHERE id = ?")
            .bind(at)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Closes sessions left open by a crash, using their last measurement as
    /// the end time. Call once at startup.
    pub async fn close_interrupted_sessions(&self) -> Result<u64> {
        Ok(sqlx::query(
            "UPDATE monitoring_sessions SET interrupted = 1, ended_at = MAX(started_at, COALESCE(
                (SELECT MAX(at) FROM interface_metrics), started_at))
             WHERE ended_at IS NULL",
        )
        .execute(&self.pool)
        .await?
        .rows_affected())
    }

    pub async fn sessions(&self, limit: u32) -> Result<Vec<MonitoringSession>> {
        Ok(sqlx::query_as(
            "SELECT id, started_at, ended_at, interval_ms, interrupted FROM monitoring_sessions
             ORDER BY started_at DESC, id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn save_metrics(&self, list: &[MetricRecord]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for m in list {
            // A clock set backwards can repeat a timestamp; the first value stays.
            sqlx::query(
                "INSERT OR IGNORE INTO interface_metrics (interface_id, at, interval_ms, rx_bytes,
                    tx_bytes, rx_packets, tx_packets, errors, dropped)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&m.interface_id)
            .bind(m.at)
            .bind(m.interval_ms)
            .bind(int(m.rx_bytes))
            .bind(int(m.tx_bytes))
            .bind(int(m.rx_packets))
            .bind(int(m.tx_packets))
            .bind(int(m.errors))
            .bind(int(m.dropped))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn save_latency(&self, r: &LatencyRecord) -> Result<()> {
        let (outcome, rtt) = match &r.result {
            Some(PingOutcome::Reply { rtt_us }) => ("reply", Some(*rtt_us)),
            Some(PingOutcome::Timeout) => ("timeout", None),
            Some(PingOutcome::Unreachable { .. }) => ("unreachable", None),
            None => ("error", None),
        };
        sqlx::query(
            "INSERT OR IGNORE INTO latency_samples (interface_id, at, target, outcome, rtt_us)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&r.interface_id)
        .bind(r.at)
        .bind(&r.target)
        .bind(outcome)
        .bind(rtt)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Traffic of one interface in `from..to`, grouped into fixed buckets.
    pub async fn bandwidth_history(
        &self,
        interface_id: &str,
        from: i64,
        to: i64,
        bucket_ms: i64,
    ) -> Result<BandwidthHistory> {
        let range = buckets(from, to, bucket_ms)?;
        let rows: Vec<TrafficRow> = sqlx::query_as(
            "SELECT at / ?4 AS bucket, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx,
                    SUM(interval_ms) AS ms,
                    MAX(rx_bytes * 8000.0 / interval_ms) AS rx_peak,
                    MAX(tx_bytes * 8000.0 / interval_ms) AS tx_peak,
                    SUM(rx_packets) AS rx_packets, SUM(tx_packets) AS tx_packets,
                    SUM(errors) AS errors, SUM(dropped) AS dropped
             FROM interface_metrics WHERE interface_id = ?1 AND at >= ?2 AND at < ?3
             GROUP BY bucket ORDER BY bucket",
        )
        .bind(interface_id)
        .bind(from)
        .bind(to)
        .bind(bucket_ms)
        .fetch_all(&self.pool)
        .await?;
        let sum = |f: fn(&TrafficRow) -> i64| rows.iter().map(f).sum();
        let (rx_bytes, tx_bytes) = (sum(|r| r.rx), sum(|r| r.tx));
        let (rx_packets, tx_packets) = (sum(|r| r.rx_packets), sum(|r| r.tx_packets));
        let (errors, dropped) = (sum(|r| r.errors), sum(|r| r.dropped));
        let measured_ms = sum(|r| r.ms);
        let mut rows = rows.into_iter().peekable();
        let points = range
            .map(|b| {
                let row = rows.next_if(|r| r.bucket == b);
                let rate = |bytes: i64, ms: i64| bytes as f64 * 8000.0 / ms as f64;
                BandwidthPoint {
                    at: b * bucket_ms,
                    rx_bps: row.as_ref().map(|r| rate(r.rx, r.ms)),
                    tx_bps: row.as_ref().map(|r| rate(r.tx, r.ms)),
                    rx_peak_bps: row.as_ref().map(|r| r.rx_peak),
                    tx_peak_bps: row.as_ref().map(|r| r.tx_peak),
                }
            })
            .collect();
        Ok(BandwidthHistory {
            bucket_ms,
            points,
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            errors,
            dropped,
            measured_ms,
        })
    }

    pub async fn latency_history(
        &self,
        interface_id: &str,
        from: i64,
        to: i64,
        bucket_ms: i64,
    ) -> Result<LatencyHistory> {
        let range = buckets(from, to, bucket_ms)?;
        let rows: Vec<LatencyRow> = sqlx::query_as(
            "SELECT at / ?4 AS bucket, SUM(rtt_us) AS sum_us, MIN(rtt_us) AS min_us,
                    MAX(rtt_us) AS max_us,
                    SUM(outcome = 'reply') AS replies,
                    SUM(outcome IN ('timeout', 'unreachable')) AS lost,
                    SUM(outcome = 'error') AS errors
             FROM latency_samples WHERE interface_id = ?1 AND at >= ?2 AND at < ?3
             GROUP BY bucket ORDER BY bucket",
        )
        .bind(interface_id)
        .bind(from)
        .bind(to)
        .bind(bucket_ms)
        .fetch_all(&self.pool)
        .await?;
        let targets = sqlx::query_scalar(
            "SELECT DISTINCT target FROM latency_samples
             WHERE interface_id = ? AND at >= ? AND at < ? ORDER BY target LIMIT 20",
        )
        .bind(interface_id)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;

        let ms = |us: i64| us as f64 / 1000.0;
        let replies: i64 = rows.iter().map(|r| r.replies).sum();
        let lost: i64 = rows.iter().map(|r| r.lost).sum();
        let errors: i64 = rows.iter().map(|r| r.errors).sum();
        let total_us: i64 = rows.iter().filter_map(|r| r.sum_us).sum();
        let min_us = rows.iter().filter_map(|r| r.min_us).min();
        let max_us = rows.iter().filter_map(|r| r.max_us).max();
        let mut rows = rows.into_iter().peekable();
        let points = range
            .map(|b| {
                let row = rows.next_if(|r| r.bucket == b);
                let row = row.as_ref();
                LatencyPoint {
                    at: b * bucket_ms,
                    avg_ms: row.and_then(|r| r.sum_us.map(|s| ms(s) / r.replies as f64)),
                    max_ms: row.and_then(|r| r.max_us.map(ms)),
                    loss_pct: row.and_then(|r| percent(r.lost, r.replies)),
                }
            })
            .collect();
        let count = |v: i64| u32::try_from(v).unwrap_or(u32::MAX);
        Ok(LatencyHistory {
            bucket_ms,
            points,
            replies: count(replies),
            lost: count(lost),
            errors: count(errors),
            avg_ms: (replies > 0).then(|| ms(total_us) / replies as f64),
            min_ms: min_us.map(ms),
            max_ms: max_us.map(ms),
            loss_pct: percent(lost, replies),
            targets,
        })
    }

    /// Deletes measurements and finished sessions older than the retention
    /// period. The device inventory is never pruned.
    pub async fn prune(&self, now: i64, retention_days: u32) -> Result<u64> {
        let limit = now - i64::from(retention_days) * DAY_MS;
        let mut tx = self.pool.begin().await?;
        let mut removed = 0;
        for sql in [
            "DELETE FROM interface_metrics WHERE at < ?",
            "DELETE FROM latency_samples WHERE at < ?",
            "DELETE FROM monitoring_sessions WHERE ended_at < ?",
        ] {
            removed += sqlx::query(sql)
                .bind(limit)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
        tx.commit().await?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metric(at: i64, interval_ms: u32, rx: u64) -> MetricRecord {
        MetricRecord {
            interface_id: "eth0".into(),
            at,
            interval_ms,
            rx_bytes: rx,
            tx_bytes: 0,
            rx_packets: 1,
            tx_packets: 0,
            errors: 0,
            dropped: 0,
        }
    }

    fn probe(at: i64, result: Option<PingOutcome>) -> LatencyRecord {
        LatencyRecord {
            interface_id: "eth0".into(),
            at,
            target: "10.0.0.1".into(),
            result,
        }
    }

    #[tokio::test]
    async fn gaps_are_missing_rather_than_zero() {
        let (_d, s) = crate::test_storage().await;
        s.save_metrics(&[
            metric(1000, 1000, 1000),
            metric(1500, 500, 1500),
            metric(6000, 1000, 0),
        ])
        .await
        .unwrap();
        let h = s.bandwidth_history("eth0", 0, 8000, 2000).await.unwrap();
        let rates: Vec<_> = h.points.iter().map(|p| p.rx_bps).collect();
        // 2500 bytes in 1.5 s, then two empty buckets' worth of real zero/no data.
        assert_eq!(rates, [Some(2500.0 * 8.0 / 1.5), None, None, Some(0.0)]);
        assert_eq!(h.points[0].rx_peak_bps, Some(24_000.0));
        assert_eq!((h.rx_bytes, h.rx_packets, h.measured_ms), (2500, 3, 2500));
        s.close().await;
    }

    #[tokio::test]
    async fn loss_ignores_probes_that_were_never_sent() {
        let (_d, s) = crate::test_storage().await;
        for r in [
            probe(1, Some(PingOutcome::Reply { rtt_us: 2000 })),
            probe(2, Some(PingOutcome::Reply { rtt_us: 4000 })),
            probe(3, Some(PingOutcome::Timeout)),
            probe(
                4,
                Some(PingOutcome::Unreachable {
                    detail: String::new(),
                }),
            ),
            probe(5, None),
            probe(1500, None),
        ] {
            s.save_latency(&r).await.unwrap();
        }
        let h = s.latency_history("eth0", 0, 3000, 1000).await.unwrap();
        assert_eq!((h.replies, h.lost, h.errors), (2, 2, 2));
        assert_eq!((h.avg_ms, h.loss_pct), (Some(3.0), Some(50.0)));
        assert_eq!((h.min_ms, h.max_ms), (Some(2.0), Some(4.0)));
        assert_eq!(h.points[1].loss_pct, None);
        assert_eq!(h.points[2].avg_ms, None);
        assert_eq!(h.targets, ["10.0.0.1"]);
        s.close().await;
    }

    #[tokio::test]
    async fn unreasonable_ranges_are_rejected() {
        let (_d, s) = crate::test_storage().await;
        for (from, to, bucket) in [(0, i64::MAX, 1), (5, 5, 1), (0, 10, 0), (-5, 10, 1)] {
            assert!(s.bandwidth_history("x", from, to, bucket).await.is_err());
        }
        s.close().await;
    }

    #[tokio::test]
    async fn prune_keeps_recent_measurements() {
        let (_d, s) = crate::test_storage().await;
        let now = 100 * DAY_MS;
        s.save_metrics(&[
            metric(now - 8 * DAY_MS, 1000, 1),
            metric(now - 6 * DAY_MS, 1000, 1),
        ])
        .await
        .unwrap();
        assert_eq!(s.prune(now, 7).await.unwrap(), 1);
        assert_eq!(s.prune(now, 7).await.unwrap(), 0);
        s.close().await;
    }

    #[tokio::test]
    async fn crashed_session_ends_at_its_last_measurement() {
        let (_d, s) = crate::test_storage().await;
        s.start_session(1000, 1000).await.unwrap();
        s.save_metrics(&[metric(5000, 1000, 1)]).await.unwrap();
        assert_eq!(s.close_interrupted_sessions().await.unwrap(), 1);
        let x = &s.sessions(10).await.unwrap()[0];
        assert_eq!((x.ended_at, x.interrupted), (Some(5000), true));
        s.close().await;
    }
}
