#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod commands;
mod discovery;
mod error;
mod monitor;
mod state;

use std::{path::PathBuf, time::Duration};

use sentinel_core::now_ms;
use sentinel_storage::Storage;
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

use state::AppState;

const PRUNE_EVERY: Duration = Duration::from_secs(3600);

type BoxError = Box<dyn std::error::Error>;

/// `SENTINEL_DATA_DIR` isolates a development or test run from real data.
fn data_dir(app: &AppHandle) -> Result<PathBuf, BoxError> {
    let dir = match std::env::var_os("SENTINEL_DATA_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => app.path().app_local_data_dir()?,
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn setup(app: &mut tauri::App) -> Result<(), BoxError> {
    let handle = app.handle().clone();
    let dir = data_dir(&handle)?;

    let log = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("sentinel")
        .filename_suffix("log")
        .max_log_files(7)
        .build(dir.join("logs"))?;
    tracing_subscriber::fmt()
        .with_writer(std::sync::Mutex::new(log))
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting");

    let state = tauri::async_runtime::block_on(async {
        let storage = Storage::open(&dir.join("sentinel.db")).await?;
        let interrupted = storage.close_interrupted_sessions().await?;
        if interrupted > 0 {
            tracing::warn!(interrupted, "closed sessions left open by a previous run");
        }
        Ok::<_, sentinel_storage::StorageError>(AppState::new(storage, dir))
    })?;
    state.load_vendors();
    app.manage(state);

    WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("SENTINEL")
        .inner_size(1280.0, 820.0)
        .min_inner_size(900.0, 600.0)
        .build()?;

    let background = handle.clone();
    tauri::async_runtime::spawn(async move {
        let state = background.state::<AppState>();
        match state.storage.settings().await {
            Ok(s) if s.start_monitoring_on_launch => {
                if let Err(e) = monitor::start(&background).await {
                    tracing::error!(error = %e.message, "could not start monitoring");
                }
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "could not read settings"),
        }
        let mut tick = tokio::time::interval(PRUNE_EVERY);
        loop {
            tick.tick().await;
            let result = match state.storage.settings().await {
                Ok(s) => state.storage.prune(now_ms(), s.retention_days).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "deleted expired measurements"),
                Err(e) => tracing::error!(error = %e, "could not delete expired measurements"),
            }
        }
    });
    Ok(())
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(setup)
        .invoke_handler(tauri::generate_handler![
            commands::list_interfaces,
            commands::platform_status,
            commands::get_settings,
            commands::save_settings,
            commands::monitor_status,
            commands::monitor_start,
            commands::monitor_stop,
            commands::bandwidth_history,
            commands::latency_history,
            commands::monitoring_sessions,
            commands::scan_options,
            commands::scan_status,
            commands::scan_start,
            commands::scan_cancel,
            commands::refresh_devices,
            commands::list_devices,
            commands::edit_device,
            commands::forget_device,
            commands::device_events,
            commands::vendor_status,
            commands::import_vendors,
            commands::backup_database,
            commands::check_database,
            commands::export_svg,
            commands::check_connection,
            capture::capture_current,
            capture::capture_open,
            capture::capture_cancel,
            capture::capture_close,
            capture::capture_packets,
            capture::capture_packet,
            capture::capture_export,
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|app, event| {
            if let RunEvent::Exit = event {
                tauri::async_runtime::block_on(async {
                    discovery::cancel(app);
                    if let Err(e) = monitor::stop(app).await {
                        tracing::error!(error = %e.message, "could not close the session");
                    }
                    app.state::<AppState>().storage.close().await;
                });
            }
        }),
        Err(e) => {
            eprintln!("SENTINEL could not start: {e}");
            std::process::exit(1);
        }
    }
}
