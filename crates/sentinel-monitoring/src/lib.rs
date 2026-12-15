//! Interface throughput and gateway latency monitoring.
//!
//! The engine sends [`MonitorEvent`]s into a bounded channel. If the consumer
//! falls behind, sampling waits instead of queueing without limit; the next
//! sample then covers the longer interval, so no bytes are lost or invented.

mod engine;
mod rates;

pub use engine::{CounterSource, LatencyProbe, LatencyTarget, MonitorConfig, MonitorEvent, run};
pub use rates::{InterfaceSample, RateTracker};
