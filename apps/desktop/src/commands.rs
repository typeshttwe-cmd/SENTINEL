//! The complete interface between the window and the Rust core.
//!
//! Commands never accept file paths: every file is chosen in a system dialog
//! opened from here.

use std::{fs, io::Read, path::PathBuf, sync::Arc};

use sentinel_core::{Interface, PlatformStatus, now_ms};
use sentinel_diagnostics::{CheckReport, Host};
use sentinel_discovery::OuiDatabase;
use sentinel_storage::{
    BandwidthHistory, Device, DeviceEdit, DeviceEvent, LatencyHistory, MonitoringSession, Settings,
};
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;
use ts_rs::TS;

use crate::{
    discovery::{self, ScanOption, ScanStatus},
    error::{AppError, Result},
    monitor::{self, MonitorStatus},
    state::{AppState, blocking, choose_interface, interfaces},
};

const MAX_VENDOR_FILE: u64 = 64 * 1024 * 1024;
const MAX_SVG: usize = 16 * 1024 * 1024;
const MAX_ROWS: u32 = 500;

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct InterfaceList {
    interfaces: Vec<Interface>,
    /// The interface the dashboard shows: the user's choice or the best guess.
    selected: Option<String>,
}

#[tauri::command]
pub async fn list_interfaces(state: State<'_, AppState>) -> Result<InterfaceList> {
    let preferred = state.storage.settings().await?.interface_id;
    let interfaces = interfaces().await?;
    let selected = choose_interface(&interfaces, preferred.as_deref()).map(|i| i.id.clone());
    Ok(InterfaceList {
        interfaces,
        selected,
    })
}

#[tauri::command]
pub async fn platform_status() -> Result<PlatformStatus> {
    blocking(|| Ok::<_, AppError>(sentinel_platform::status())).await
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<Settings> {
    Ok(state.storage.settings().await?)
}

/// Saves preferences and restarts monitoring if they affect it.
#[tauri::command]
pub async fn save_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<()> {
    let old = state.storage.settings().await?;
    state.storage.save_settings(&settings).await?;
    let relevant = |s: &Settings| {
        (
            s.sample_interval_ms,
            s.measure_latency,
            s.interface_id.clone(),
        )
    };
    if relevant(&old) != relevant(&settings) && monitor::status(&app).await.running {
        monitor::stop(&app).await?;
        monitor::start(&app).await?;
    }
    if settings.retention_days < old.retention_days {
        state
            .storage
            .prune(now_ms(), settings.retention_days)
            .await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn monitor_status(app: AppHandle) -> MonitorStatus {
    monitor::status(&app).await
}

#[tauri::command]
pub async fn monitor_start(app: AppHandle) -> Result<MonitorStatus> {
    monitor::start(&app).await
}

#[tauri::command]
pub async fn monitor_stop(app: AppHandle) -> Result<MonitorStatus> {
    monitor::stop(&app).await
}

#[tauri::command]
pub async fn bandwidth_history(
    state: State<'_, AppState>,
    interface_id: String,
    from: i64,
    to: i64,
    bucket_ms: i64,
) -> Result<BandwidthHistory> {
    Ok(state
        .storage
        .bandwidth_history(&interface_id, from, to, bucket_ms)
        .await?)
}

#[tauri::command]
pub async fn latency_history(
    state: State<'_, AppState>,
    interface_id: String,
    from: i64,
    to: i64,
    bucket_ms: i64,
) -> Result<LatencyHistory> {
    Ok(state
        .storage
        .latency_history(&interface_id, from, to, bucket_ms)
        .await?)
}

#[tauri::command]
pub async fn monitoring_sessions(
    state: State<'_, AppState>,
    limit: u32,
) -> Result<Vec<MonitoringSession>> {
    Ok(state.storage.sessions(limit.min(MAX_ROWS)).await?)
}

#[tauri::command]
pub async fn scan_options() -> Result<Vec<ScanOption>> {
    Ok(discovery::options(&interfaces().await?))
}

#[tauri::command]
pub fn scan_status(app: AppHandle) -> ScanStatus {
    discovery::status(&app)
}

#[tauri::command]
pub async fn scan_start(app: AppHandle, interface_id: String, network: String) -> Result<()> {
    discovery::start(&app, &interface_id, &network).await
}

#[tauri::command]
pub fn scan_cancel(app: AppHandle) {
    discovery::cancel(&app);
}

#[tauri::command]
pub async fn refresh_devices(app: AppHandle) -> Result<u32> {
    discovery::refresh(&app).await
}

/// A device with facts derived from its addresses.
#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct DeviceView {
    #[serde(flatten)]
    #[ts(flatten)]
    device: Device,
    /// Registered owner of the MAC prefix: the network hardware's maker, which
    /// is not always the device's brand.
    vendor: Option<String>,
    /// The MAC address was assigned by software, as privacy features do.
    software_mac: bool,
    /// Currently configured as a gateway on one of this computer's interfaces.
    gateway: bool,
}

#[tauri::command]
pub async fn list_devices(state: State<'_, AppState>) -> Result<Vec<DeviceView>> {
    let devices = state.storage.devices().await?;
    let list = interfaces().await?;
    Ok(state.with_vendors(|vendors| {
        devices
            .into_iter()
            .map(|device| {
                let mac = device
                    .mac
                    .as_deref()
                    .and_then(|m| m.parse::<sentinel_core::MacAddr>().ok());
                DeviceView {
                    vendor: mac.and_then(|m| vendors.lookup(m)).map(str::to_owned),
                    software_mac: mac.is_some_and(|m| m.is_locally_administered()),
                    gateway: device.addresses.iter().any(|a| {
                        list.iter().any(|i| {
                            i.id == a.interface_id
                                && i.gateways.iter().any(|g| g.to_string() == a.ip)
                        })
                    }),
                    device,
                }
            })
            .collect()
    }))
}

#[tauri::command]
pub async fn edit_device(state: State<'_, AppState>, id: i64, edit: DeviceEdit) -> Result<()> {
    Ok(state.storage.edit_device(id, &edit).await?)
}

#[tauri::command]
pub async fn forget_device(state: State<'_, AppState>, id: i64) -> Result<()> {
    Ok(state.storage.forget_device(id).await?)
}

#[tauri::command]
pub async fn device_events(
    state: State<'_, AppState>,
    device_id: Option<i64>,
    limit: u32,
) -> Result<Vec<DeviceEvent>> {
    Ok(state
        .storage
        .device_events(device_id, limit.min(MAX_ROWS))
        .await?)
}

/// Number of vendor prefixes loaded; zero means none were imported.
#[tauri::command]
pub fn vendor_status(state: State<'_, AppState>) -> u32 {
    state.with_vendors(|v| u32::try_from(v.len()).unwrap_or(u32::MAX))
}

/// Lets the user choose an IEEE CSV file. Returns `None` if they cancel.
#[tauri::command]
pub async fn import_vendors(app: AppHandle, state: State<'_, AppState>) -> Result<Option<u32>> {
    let dialog = app
        .dialog()
        .file()
        .set_title("Import IEEE vendor list")
        .add_filter("IEEE CSV", &["csv"]);
    let target = state.vendor_file();
    let imported = blocking(move || {
        let Some(path) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let path = path
            .into_path()
            .map_err(|e| AppError::os("Opening the file", e))?;
        let read = |e| AppError::os("Reading the file", e);
        let mut data = Vec::new();
        fs::File::open(&path)
            .map_err(read)?
            .take(MAX_VENDOR_FILE + 1)
            .read_to_end(&mut data)
            .map_err(read)?;
        if data.len() as u64 > MAX_VENDOR_FILE {
            return Err(AppError::invalid("the file is larger than 64 MB"));
        }
        let db =
            OuiDatabase::read(data.as_slice()).map_err(|e| AppError::invalid(e.to_string()))?;
        // Write next to the target first so a failure keeps the old list.
        let partial = target.with_extension("csv.part");
        fs::write(&partial, &data)
            .and_then(|()| fs::rename(&partial, &target))
            .map_err(|e| AppError::os("Saving the vendor list", e))?;
        Ok(Some(db))
    })
    .await?;
    Ok(imported.map(|db| {
        let count = u32::try_from(db.len()).unwrap_or(u32::MAX);
        state.set_vendors(db);
        count
    }))
}

/// Checks one host, and one port if given, at the user's request.
#[tauri::command]
pub async fn check_connection(host: String, port: Option<u16>) -> Result<CheckReport> {
    let host = Host::parse(&host).map_err(AppError::invalid)?;
    if port == Some(0) {
        return Err(AppError::invalid("the port must be between 1 and 65535"));
    }
    let ping = Arc::new(|ip, timeout| sentinel_platform::ping(ip, None, timeout));
    Ok(sentinel_diagnostics::check(host, port, ping).await)
}

pub async fn choose_save_path(
    app: &AppHandle,
    title: &str,
    name: String,
    kind: &str,
    extension: &'static str,
) -> Result<Option<PathBuf>> {
    let dialog = app
        .dialog()
        .file()
        .set_title(title)
        .set_file_name(name)
        .add_filter(kind, &[extension]);
    blocking(move || {
        dialog
            .blocking_save_file()
            .map(|p| p.into_path())
            .transpose()
            .map_err(|e| AppError::os("Choosing a file", e))
    })
    .await
}

/// Returns the path written, or `None` if the user cancelled.
#[tauri::command]
pub async fn backup_database(app: AppHandle, state: State<'_, AppState>) -> Result<Option<String>> {
    let name = format!("sentinel-backup-{}.db", now_ms() / 1000);
    let Some(path) = choose_save_path(&app, "Back up data", name, "Database", "db").await? else {
        return Ok(None);
    };
    // The dialog already confirmed replacing an existing file. The copy is
    // completed first, so a failed backup never destroys an older one.
    let partial = path.with_extension("db.part");
    let saved = path.display().to_string();
    let _ = fs::remove_file(&partial);
    state.storage.backup(&partial).await?;
    blocking(move || fs::rename(&partial, &path).map_err(|e| AppError::os("Saving the backup", e)))
        .await?;
    Ok(Some(saved))
}

/// Problems found by SQLite's integrity check; empty when the data is sound.
#[tauri::command]
pub async fn check_database(state: State<'_, AppState>) -> Result<Vec<String>> {
    Ok(state.storage.integrity_problems().await?)
}

#[tauri::command]
pub async fn export_svg(app: AppHandle, svg: String) -> Result<Option<String>> {
    if !svg.starts_with("<svg") || svg.len() > MAX_SVG {
        return Err(AppError::invalid("the drawing cannot be exported"));
    }
    let name = "sentinel-topology.svg".to_owned();
    let Some(path) = choose_save_path(&app, "Export topology", name, "SVG image", "svg").await?
    else {
        return Ok(None);
    };
    let saved = path.display().to_string();
    blocking(move || fs::write(&path, svg).map_err(|e| AppError::os("Saving the image", e)))
        .await?;
    Ok(Some(saved))
}
