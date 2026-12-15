use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use sentinel_core::{Interface, InterfaceCounters, OperState, PingOutcome, Result, now_ms};
use serde::Serialize;
use tokio::{
    sync::mpsc,
    time::{MissedTickBehavior, interval},
};
use tokio_util::sync::CancellationToken;
use ts_rs::TS;

use crate::{InterfaceSample, RateTracker};

/// How often the interface list is read again to notice adapters and gateways
/// that came or went.
const INTERFACE_REFRESH: Duration = Duration::from_secs(10);
const LATENCY_INTERVAL: Duration = Duration::from_secs(2);
const LATENCY_TIMEOUT: Duration = Duration::from_secs(1);

/// Blocking access to interface data.
pub trait CounterSource: Send + Sync + 'static {
    fn interfaces(&self) -> Result<Vec<Interface>>;
    fn counters(&self, interface: &Interface) -> Result<InterfaceCounters>;
    fn ping(
        &self,
        target: Ipv4Addr,
        source: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> Result<PingOutcome>;
}

/// The gateway of one interface, probed from that interface's own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyTarget {
    pub interface_id: String,
    pub address: Ipv4Addr,
    pub source: Option<Ipv4Addr>,
}

impl LatencyTarget {
    pub fn gateway_of(interface: &Interface) -> Option<Self> {
        (interface.state == OperState::Up).then_some(())?;
        Some(Self {
            interface_id: interface.id.clone(),
            address: interface.ipv4_gateway()?,
            source: interface.ipv4().map(|n| n.addr()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub interval: Duration,
    /// Interface whose gateway is probed, or `None` to send no probes.
    pub latency_interface: Option<String>,
}

/// One latency measurement.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct LatencyProbe {
    pub interface_id: String,
    pub target: String,
    #[ts(type = "number")]
    pub at: i64,
    /// `None` if the probe could not be sent, which says nothing about the
    /// network and is not counted as loss.
    pub result: Option<PingOutcome>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MonitorEvent {
    Samples(Vec<InterfaceSample>),
    Latency(LatencyProbe),
    /// The interface list could not be read; sampling keeps trying.
    Problem(String),
}

/// Runs until cancelled or until the receiver is dropped.
pub async fn run(
    config: MonitorConfig,
    source: Arc<dyn CounterSource>,
    events: mpsc::Sender<MonitorEvent>,
    cancel: CancellationToken,
) {
    let latency = async {
        match &config.latency_interface {
            Some(id) => probe_latency(id, &source, &events).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = cancel.cancelled() => {}
        () = sample_counters(config.interval, &source, &events) => {}
        () = latency => {}
    }
}

async fn sample_counters(
    period: Duration,
    source: &Arc<dyn CounterSource>,
    events: &mpsc::Sender<MonitorEvent>,
) {
    let start = Instant::now();
    let mut tracker = RateTracker::default();
    let mut interfaces: Arc<Vec<Interface>> = Arc::default();
    let mut refreshed: Option<Instant> = None;
    let mut tick = interval(period);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if refreshed.is_none_or(|t| t.elapsed() >= INTERFACE_REFRESH) {
            let s = source.clone();
            match blocking(move || s.interfaces()).await {
                Ok(list) => {
                    interfaces = Arc::new(
                        list.into_iter()
                            .filter(|i| i.state == OperState::Up)
                            .collect(),
                    );
                    tracker.retain(|id| interfaces.iter().any(|i| i.id == id));
                }
                Err(e) => {
                    if events
                        .send(MonitorEvent::Problem(e.to_string()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            refreshed = Some(Instant::now());
        }
        let (s, list) = (source.clone(), interfaces.clone());
        // Each reading keeps its own time, so slow reads do not skew rates.
        let readings = blocking(move || {
            Ok(list
                .iter()
                .filter_map(|i| {
                    let c = s.counters(i).ok()?;
                    Some((i.id.clone(), c, start.elapsed(), now_ms()))
                })
                .collect::<Vec<_>>())
        })
        .await
        .unwrap_or_default();
        let samples: Vec<_> = readings
            .into_iter()
            .filter_map(|(id, c, clock, at)| tracker.update(&id, c, clock, at))
            .collect();
        if !samples.is_empty() && events.send(MonitorEvent::Samples(samples)).await.is_err() {
            return;
        }
    }
}

async fn probe_latency(
    interface_id: &str,
    source: &Arc<dyn CounterSource>,
    events: &mpsc::Sender<MonitorEvent>,
) {
    let mut tick = interval(LATENCY_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut target: Option<LatencyTarget> = None;
    let mut refreshed: Option<Instant> = None;
    loop {
        tick.tick().await;
        if refreshed.is_none_or(|t| t.elapsed() >= INTERFACE_REFRESH) {
            let s = source.clone();
            // The gateway changes when the computer joins another network.
            target = blocking(move || s.interfaces()).await.ok().and_then(|l| {
                l.iter()
                    .find(|i| i.id == interface_id)
                    .and_then(LatencyTarget::gateway_of)
            });
            refreshed = Some(Instant::now());
        }
        let Some(t) = target.clone() else { continue };
        let s = source.clone();
        let outcome = blocking(move || s.ping(t.address, t.source, LATENCY_TIMEOUT)).await;
        let Some(t) = &target else { continue };
        let (result, error) = match outcome {
            Ok(o) => (Some(o), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let probe = LatencyProbe {
            interface_id: t.interface_id.clone(),
            target: t.address.to_string(),
            at: now_ms(),
            result,
            error,
        };
        if events.send(MonitorEvent::Latency(probe)).await.is_err() {
            return;
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(sentinel_core::Error::os("Background task", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{InterfaceAddress, InterfaceKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct Fake {
        reads: AtomicU64,
    }

    fn iface(id: &str, state: OperState) -> Interface {
        Interface {
            id: id.into(),
            index: 1,
            name: id.into(),
            description: String::new(),
            kind: InterfaceKind::Ethernet,
            hardware: None,
            state,
            mac: None,
            mtu: None,
            rx_link_bps: None,
            tx_link_bps: None,
            addresses: vec![InterfaceAddress {
                ip: "10.0.0.2".parse().unwrap(),
                prefix: 24,
            }],
            gateways: vec!["10.0.0.1".parse().unwrap()],
            dns_servers: vec![],
        }
    }

    impl CounterSource for Fake {
        fn interfaces(&self) -> Result<Vec<Interface>> {
            Ok(vec![
                iface("up", OperState::Up),
                iface("down", OperState::Down),
            ])
        }
        fn counters(&self, _: &Interface) -> Result<InterfaceCounters> {
            let n = self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(InterfaceCounters {
                rx_bytes: n * 1000,
                ..Default::default()
            })
        }
        fn ping(&self, t: Ipv4Addr, s: Option<Ipv4Addr>, _: Duration) -> Result<PingOutcome> {
            assert_eq!(t.to_string(), "10.0.0.1");
            assert_eq!(s.unwrap().to_string(), "10.0.0.2");
            Ok(PingOutcome::Timeout)
        }
    }

    fn config(latency: bool) -> MonitorConfig {
        MonitorConfig {
            interval: Duration::from_millis(20),
            latency_interface: latency.then(|| "up".into()),
        }
    }

    #[tokio::test]
    async fn emits_samples_for_active_interfaces_and_latency() {
        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(
            config(true),
            Arc::new(Fake::default()),
            tx,
            cancel.clone(),
        ));
        let (mut samples, mut probes) = (0, 0);
        while samples < 3 || probes < 1 {
            match rx.recv().await.unwrap() {
                MonitorEvent::Samples(s) => {
                    assert_eq!(s.len(), 1);
                    assert_eq!((s[0].interface_id.as_str(), s[0].rx_bytes), ("up", 1000));
                    samples += 1;
                }
                MonitorEvent::Latency(p) => {
                    assert_eq!(p.result, Some(PingOutcome::Timeout));
                    probes += 1;
                }
                MonitorEvent::Problem(p) => panic!("{p}"),
            }
        }
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_slow_consumer_pauses_sampling() {
        let fake = Arc::new(Fake::default());
        let (tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(config(false), fake.clone(), tx, cancel.clone()));
        tokio::time::sleep(Duration::from_millis(400)).await;
        // First reading, one queued sample, one blocked in send.
        assert!(fake.reads.load(Ordering::SeqCst) <= 3);
        assert!(rx.recv().await.is_some());
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn stops_when_the_receiver_is_gone() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let done = run(
            config(false),
            Arc::new(Fake::default()),
            tx,
            CancellationToken::new(),
        );
        tokio::time::timeout(Duration::from_secs(2), done)
            .await
            .expect("engine stops by itself");
    }
}
