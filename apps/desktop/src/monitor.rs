//! Connects the monitoring engine to storage and the window.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use sentinel_core::{Interface, InterfaceCounters, PingOutcome, now_ms};
use sentinel_monitoring::{CounterSource, MonitorConfig, MonitorEvent};
use sentinel_storage::{LatencyRecord, MetricRecord, Storage};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, async_runtime::JoinHandle};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use ts_rs::TS;

use crate::{
    error::Result,
    state::{AppState, choose_interface, interfaces},
};

pub struct Running {
    status: MonitorStatus,
    session: i64,
    cancel: CancellationToken,
    consumer: JoinHandle<()>,
}

#[derive(Debug, Clone, Default, Serialize, TS)]
#[ts(export)]
pub struct MonitorStatus {
    pub running: bool,
    #[ts(type = "number | null")]
    pub started_at: Option<i64>,
    pub interval_ms: Option<u32>,
    /// Interface whose gateway is being probed.
    pub latency_interface: Option<String>,
}

struct Platform;

impl CounterSource for Platform {
    fn interfaces(&self) -> sentinel_core::Result<Vec<Interface>> {
        sentinel_platform::interfaces()
    }
    fn counters(&self, i: &Interface) -> sentinel_core::Result<InterfaceCounters> {
        sentinel_platform::counters(i)
    }
    fn ping(
        &self,
        target: Ipv4Addr,
        source: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> sentinel_core::Result<PingOutcome> {
        sentinel_platform::ping(target, source, timeout)
    }
}

pub async fn status(app: &AppHandle) -> MonitorStatus {
    let state = app.state::<AppState>();
    let guard = state.monitor.lock().await;
    guard.as_ref().map(|r| r.status.clone()).unwrap_or_default()
}

/// Starts monitoring. Does nothing if it is already running.
pub async fn start(app: &AppHandle) -> Result<MonitorStatus> {
    let state = app.state::<AppState>();
    let mut guard = state.monitor.lock().await;
    if let Some(r) = guard.as_ref() {
        return Ok(r.status.clone());
    }
    let settings = state.storage.settings().await?;
    let list = interfaces().await?;
    let now = now_ms();
    state.storage.remember_interfaces(&list, now).await?;
    let latency_interface = settings
        .measure_latency
        .then(|| choose_interface(&list, settings.interface_id.as_deref()))
        .flatten()
        .map(|i| i.id.clone());
    let session = state
        .storage
        .start_session(now, settings.sample_interval_ms)
        .await?;

    let status = MonitorStatus {
        running: true,
        started_at: Some(now),
        interval_ms: Some(settings.sample_interval_ms),
        latency_interface: latency_interface.clone(),
    };
    let cancel = CancellationToken::new();
    let (tx, rx) = mpsc::channel(16);
    tauri::async_runtime::spawn(sentinel_monitoring::run(
        MonitorConfig {
            interval: Duration::from_millis(settings.sample_interval_ms.into()),
            latency_interface,
        },
        Arc::new(Platform),
        tx,
        cancel.clone(),
    ));
    let consumer = tauri::async_runtime::spawn(consume(app.clone(), state.storage.clone(), rx));
    *guard = Some(Running {
        status: status.clone(),
        session,
        cancel,
        consumer,
    });
    tracing::info!(session, "monitoring started");
    let _ = app.emit("monitor-status", &status);
    Ok(status)
}

/// Stops monitoring after the last measurement has been stored.
pub async fn stop(app: &AppHandle) -> Result<MonitorStatus> {
    let state = app.state::<AppState>();
    let mut guard = state.monitor.lock().await;
    if let Some(r) = guard.take() {
        r.cancel.cancel();
        // The engine drops its sender, which lets the consumer drain and end.
        if let Err(e) = r.consumer.await {
            tracing::error!(error = %e, "monitoring consumer failed");
        }
        let _ = app.emit("monitor-status", MonitorStatus::default());
        state.storage.end_session(r.session, now_ms()).await?;
        tracing::info!(session = r.session, "monitoring stopped");
    }
    Ok(MonitorStatus::default())
}

async fn consume(app: AppHandle, storage: Storage, mut events: mpsc::Receiver<MonitorEvent>) {
    let mut failing = false;
    while let Some(event) = events.recv().await {
        let saved = match event {
            MonitorEvent::Samples(samples) => {
                let _ = app.emit("monitor-samples", &samples);
                let records: Vec<_> = samples
                    .into_iter()
                    .map(|s| MetricRecord {
                        interface_id: s.interface_id,
                        at: s.at,
                        interval_ms: s.interval_ms,
                        rx_bytes: s.rx_bytes,
                        tx_bytes: s.tx_bytes,
                        rx_packets: s.rx_packets,
                        tx_packets: s.tx_packets,
                        errors: s.errors,
                        dropped: s.dropped,
                    })
                    .collect();
                storage.save_metrics(&records).await
            }
            MonitorEvent::Latency(probe) => {
                let _ = app.emit("monitor-latency", &probe);
                storage
                    .save_latency(&LatencyRecord {
                        interface_id: probe.interface_id,
                        at: probe.at,
                        target: probe.target,
                        result: probe.result,
                    })
                    .await
            }
            MonitorEvent::Problem(message) => {
                tracing::warn!(message, "monitoring problem");
                let _ = app.emit("monitor-problem", message);
                Ok(())
            }
        };
        // Report a persistent storage failure once instead of every second.
        match saved {
            Ok(()) => failing = false,
            Err(e) if !failing => {
                failing = true;
                tracing::error!(error = %e, "measurements are not being saved");
                let _ = app.emit(
                    "monitor-problem",
                    format!("Measurements are not being saved: {e}"),
                );
            }
            Err(_) => {}
        }
    }
}
