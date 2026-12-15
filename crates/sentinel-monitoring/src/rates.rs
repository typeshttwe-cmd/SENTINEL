use std::{collections::HashMap, time::Duration};

use sentinel_core::InterfaceCounters;
use serde::Serialize;
use ts_rs::TS;

/// Traffic of one interface during one measured interval.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct InterfaceSample {
    pub interface_id: String,
    /// End of the interval, in Unix milliseconds.
    #[ts(type = "number")]
    pub at: i64,
    /// Measured length of the interval, not the configured one.
    pub interval_ms: u32,
    #[ts(type = "number")]
    pub rx_bytes: u64,
    #[ts(type = "number")]
    pub tx_bytes: u64,
    #[ts(type = "number")]
    pub rx_packets: u64,
    #[ts(type = "number")]
    pub tx_packets: u64,
    /// Errors and drops in both directions.
    #[ts(type = "number")]
    pub errors: u64,
    #[ts(type = "number")]
    pub dropped: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

/// Converts cumulative counters into per-interval samples.
#[derive(Debug, Default)]
pub struct RateTracker {
    last: HashMap<String, (InterfaceCounters, Duration)>,
}

impl RateTracker {
    /// `clock` is a monotonic time; `at` is the wall-clock time to report.
    ///
    /// Returns `None` for the first reading and whenever a counter went
    /// backwards (adapter reset), because no truthful rate exists then.
    pub fn update(
        &mut self,
        interface_id: &str,
        now: InterfaceCounters,
        clock: Duration,
        at: i64,
    ) -> Option<InterfaceSample> {
        let (old, then) = self.last.insert(interface_id.to_owned(), (now, clock))?;
        let elapsed = clock.checked_sub(then)?;
        let interval_ms = u32::try_from(elapsed.as_millis())
            .ok()
            .filter(|ms| *ms > 0)?;
        let rx_bytes = now.rx_bytes.checked_sub(old.rx_bytes)?;
        let tx_bytes = now.tx_bytes.checked_sub(old.tx_bytes)?;
        let bps = |bytes: u64| bytes as f64 * 8.0 / elapsed.as_secs_f64();
        Some(InterfaceSample {
            interface_id: interface_id.to_owned(),
            at,
            interval_ms,
            rx_bytes,
            tx_bytes,
            rx_packets: now.rx_packets.checked_sub(old.rx_packets)?,
            tx_packets: now.tx_packets.checked_sub(old.tx_packets)?,
            errors: now.rx_errors.checked_sub(old.rx_errors)?
                + now.tx_errors.checked_sub(old.tx_errors)?,
            dropped: now.rx_dropped.checked_sub(old.rx_dropped)?
                + now.tx_dropped.checked_sub(old.tx_dropped)?,
            rx_bps: bps(rx_bytes),
            tx_bps: bps(tx_bytes),
        })
    }

    /// Forgets interfaces that no longer exist, so that a returning adapter
    /// starts with a fresh reading.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.last.retain(|id, _| keep(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(rx: u64, tx: u64) -> InterfaceCounters {
        InterfaceCounters {
            rx_bytes: rx,
            tx_bytes: tx,
            ..Default::default()
        }
    }
    const S: Duration = Duration::from_secs(1);

    #[test]
    fn rate_uses_the_measured_interval() {
        let mut t = RateTracker::default();
        assert!(t.update("a", c(1000, 0), S, 1000).is_none());
        let s = t
            .update(
                "a",
                c(251_000, 125_000),
                S + Duration::from_millis(2000),
                3000,
            )
            .unwrap();
        assert_eq!((s.interval_ms, s.rx_bytes), (2000, 250_000));
        assert_eq!((s.rx_bps, s.tx_bps), (1_000_000.0, 500_000.0));
    }

    #[test]
    fn counter_reset_creates_a_gap_then_recovers() {
        let mut t = RateTracker::default();
        t.update("a", c(5000, 5000), S, 0);
        assert!(t.update("a", c(10, 10), S * 2, 0).is_none());
        assert_eq!(t.update("a", c(20, 10), S * 3, 0).unwrap().rx_bytes, 10);
    }

    #[test]
    fn zero_interval_is_not_a_division_by_zero() {
        let mut t = RateTracker::default();
        t.update("a", c(0, 0), S, 0);
        assert!(t.update("a", c(9, 9), S, 0).is_none());
    }

    #[test]
    fn removed_interface_starts_over() {
        let mut t = RateTracker::default();
        t.update("a", c(0, 0), S, 0);
        t.retain(|_| false);
        assert!(t.update("a", c(1_000_000, 0), S * 2, 0).is_none());
    }
}
