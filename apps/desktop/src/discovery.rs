//! Runs scans and keeps the device inventory current.

use std::{
    net::IpAddr,
    sync::{Arc, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use futures::{StreamExt, stream};
use ipnet::Ipv4Net;
use sentinel_core::{Interface, InterfaceKind, Observation, OperState, SweepTarget, now_ms};
use sentinel_discovery::{observe_neighbors, observe_sweep, sweep};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio_util::sync::CancellationToken;
use ts_rs::TS;

use crate::{
    error::{AppError, Result},
    state::{AppState, blocking, interfaces},
};

const PROGRESS_EVERY: Duration = Duration::from_millis(100);
const LOOKUPS: usize = 8;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct ScanState {
    status: ScanStatus,
    cancel: Option<CancellationToken>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ScanPhase {
    #[default]
    Idle,
    Probing,
    /// Asking DNS for host names.
    Naming,
}

#[derive(Debug, Clone, Default, Serialize, TS)]
#[ts(export)]
pub struct ScanStatus {
    pub phase: ScanPhase,
    pub network: Option<String>,
    pub probed: u32,
    pub total: u32,
    pub replies: u32,
    /// Outcome of the most recent scan.
    pub last: Option<ScanSummary>,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct ScanSummary {
    pub network: String,
    #[ts(type = "number")]
    pub finished_at: i64,
    pub probed: u32,
    pub total: u32,
    pub replies: u32,
    /// Devices seen only through the neighbour protocol.
    pub silent: u32,
    /// Probes that could not be sent.
    pub errors: u32,
    pub new_devices: u32,
    pub cancelled: bool,
    pub error: Option<String>,
}

/// A network that could be scanned, or the reason why it cannot.
#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct ScanOption {
    pub interface_id: String,
    pub interface_name: String,
    pub network: String,
    pub hosts: u32,
    /// True when only the part around this computer is offered.
    pub partial: bool,
    pub refusal: Option<String>,
}

fn lock(state: &AppState) -> MutexGuard<'_, ScanState> {
    state.scan.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn status(app: &AppHandle) -> ScanStatus {
    lock(&app.state::<AppState>()).status.clone()
}

pub fn cancel(app: &AppHandle) {
    if let Some(c) = &lock(&app.state::<AppState>()).cancel {
        c.cancel();
    }
}

pub fn options(list: &[Interface]) -> Vec<ScanOption> {
    list.iter()
        .filter(|i| i.state == OperState::Up && i.kind != InterfaceKind::Loopback)
        .filter_map(|i| {
            let attached = i.ipv4()?;
            let partial = attached.prefix_len() < 22;
            let offered = if partial {
                Ipv4Net::new(attached.addr(), 22).ok()?.trunc()
            } else {
                attached.trunc()
            };
            let target = SweepTarget::new(attached, offered);
            Some(ScanOption {
                interface_id: i.id.clone(),
                interface_name: i.name.clone(),
                network: offered.to_string(),
                hosts: target.as_ref().map_or(0, |t| t.hosts().count() as u32),
                partial,
                refusal: target.err().map(|e| e.to_string()),
            })
        })
        .collect()
}

/// Updates the inventory from the neighbour cache without sending traffic.
pub async fn refresh(app: &AppHandle) -> Result<u32> {
    let list = interfaces().await?;
    let neighbors = blocking(sentinel_platform::neighbors).await?;
    let seen = observe_neighbors(&neighbors, &list, now_ms());
    let created = app
        .state::<AppState>()
        .storage
        .record_observations(&seen)
        .await?;
    let _ = app.emit("devices-changed", ());
    Ok(created)
}

/// Validates the request and starts the scan in the background.
pub async fn start(app: &AppHandle, interface_id: &str, network: &str) -> Result<()> {
    let requested: Ipv4Net = network
        .parse()
        .map_err(|_| AppError::invalid(format!("'{network}' is not an IPv4 network")))?;
    let interface = interfaces()
        .await?
        .into_iter()
        .find(|i| i.id == interface_id && i.state == OperState::Up)
        .ok_or_else(|| AppError::invalid("this interface is not active"))?;
    let attached = interface
        .ipv4()
        .ok_or_else(|| AppError::invalid("this interface has no IPv4 address"))?;
    let target =
        SweepTarget::new(attached, requested).map_err(|e| AppError::invalid(e.to_string()))?;

    let cancel = CancellationToken::new();
    {
        let state = app.state::<AppState>();
        let mut scan = lock(&state);
        if scan.cancel.is_some() {
            return Err(AppError::invalid("a scan is already running"));
        }
        scan.cancel = Some(cancel.clone());
        scan.status = ScanStatus {
            phase: ScanPhase::Probing,
            network: Some(target.network().to_string()),
            total: target.hosts().count() as u32,
            last: scan.status.last.take(),
            ..Default::default()
        };
    }
    emit_status(app);

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut summary = ScanSummary {
            network: target.network().to_string(),
            finished_at: 0,
            probed: 0,
            total: 0,
            replies: 0,
            silent: 0,
            errors: 0,
            new_devices: 0,
            cancelled: false,
            error: None,
        };
        if let Err(e) = scan(&app, &interface, target, cancel, &mut summary).await {
            tracing::error!(error = %e.message, "scan failed");
            summary.error = Some(e.message);
        }
        summary.finished_at = now_ms();
        tracing::info!(
            probed = summary.probed,
            replies = summary.replies,
            cancelled = summary.cancelled,
            "scan finished"
        );
        *lock(&app.state::<AppState>()) = ScanState {
            status: ScanStatus {
                last: Some(summary),
                ..Default::default()
            },
            cancel: None,
        };
        emit_status(&app);
        let _ = app.emit("devices-changed", ());
    });
    Ok(())
}

fn emit_status(app: &AppHandle) {
    let _ = app.emit("scan-status", status(app));
}

async fn scan(
    app: &AppHandle,
    interface: &Interface,
    target: SweepTarget,
    cancel: CancellationToken,
    summary: &mut ScanSummary,
) -> Result<()> {
    let state = app.state::<AppState>();
    let mut emitted = Instant::now();
    let outcome = sweep(
        target,
        Arc::new(sentinel_platform::ping),
        cancel.clone(),
        |p| {
            {
                let mut scan = lock(&state);
                scan.status.probed = p.probed;
                scan.status.replies = p.replies;
            }
            if emitted.elapsed() >= PROGRESS_EVERY {
                emitted = Instant::now();
                emit_status(app);
            }
        },
    )
    .await?;
    summary.probed = outcome.probed;
    summary.total = outcome.total;
    summary.errors = outcome.errors;
    summary.replies = outcome.hits.len() as u32;
    summary.cancelled = outcome.cancelled;

    // Hosts that ignore ICMP still had to answer the neighbour protocol.
    let neighbors = blocking(sentinel_platform::neighbors).await?;
    let mut seen = observe_sweep(&outcome.hits, interface, &neighbors);
    let passive = observe_neighbors(&neighbors, std::slice::from_ref(interface), now_ms());
    summary.silent = passive
        .iter()
        .filter(|p| {
            p.confirmed
                && matches!(p.ip, IpAddr::V4(ip) if target.network().contains(&ip))
                && !seen.iter().any(|s| s.ip == p.ip)
        })
        .count() as u32;
    let known: Vec<IpAddr> = seen.iter().map(|s| s.ip).collect();
    seen.extend(passive.into_iter().filter(|p| !known.contains(&p.ip)));

    if state.storage.settings().await?.resolve_hostnames && !cancel.is_cancelled() {
        lock(&state).status.phase = ScanPhase::Naming;
        emit_status(app);
        tokio::select! {
            () = cancel.cancelled() => {}
            () = resolve_names(&mut seen) => {}
        }
    }
    summary.new_devices = state.storage.record_observations(&seen).await?;
    Ok(())
}

async fn resolve_names(seen: &mut [Observation]) {
    stream::iter(seen.iter_mut().filter(|o| o.confirmed && o.ip.is_ipv4()))
        .for_each_concurrent(LOOKUPS, |o| async move {
            let ip = o.ip;
            let lookup =
                tauri::async_runtime::spawn_blocking(move || sentinel_platform::reverse_lookup(ip));
            if let Ok(Ok(name)) = tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
                o.hostname = name;
            }
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::InterfaceAddress;

    fn iface(address: &str, prefix: u8) -> Interface {
        Interface {
            id: "a".into(),
            index: 1,
            name: "a".into(),
            description: String::new(),
            kind: InterfaceKind::Ethernet,
            hardware: None,
            state: OperState::Up,
            mac: None,
            mtu: None,
            rx_link_bps: None,
            tx_link_bps: None,
            addresses: vec![InterfaceAddress {
                ip: address.parse().unwrap(),
                prefix,
            }],
            gateways: vec![],
            dns_servers: vec![],
        }
    }

    #[test]
    fn every_offered_network_is_accepted_or_explained() {
        let o = options(&[
            iface("192.168.1.9", 24),
            iface("10.9.8.7", 8),
            iface("10.2.0.2", 32),
            iface("203.0.113.5", 24),
        ]);
        let got: Vec<_> = o
            .iter()
            .map(|o| (o.network.as_str(), o.hosts, o.partial, o.refusal.is_some()))
            .collect();
        assert_eq!(
            got,
            [
                ("192.168.1.0/24", 253, false, false),
                ("10.9.8.0/22", 1021, true, false),
                ("10.2.0.2/32", 0, false, true),
                ("203.0.113.0/24", 0, false, true),
            ]
        );
    }
}
