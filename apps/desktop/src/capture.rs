//! Opening and reading capture files. At most one is open at a time.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use sentinel_pcap::{Analysis, Capture, Error, PacketDetail, PacketFilter, PacketPage};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;
use ts_rs::TS;

use crate::{
    commands::choose_save_path,
    error::{AppError, Result},
    state::{AppState, blocking},
};

const PROGRESS_EVERY: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct CaptureState {
    open: Option<Arc<Capture>>,
    /// Set while a file is being chosen or read; `true` cancels reading.
    loading: Option<Arc<AtomicBool>>,
}

fn lock(state: &Mutex<CaptureState>) -> MutexGuard<'_, CaptureState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clears the loading mark however the command ends.
struct Loading<'a>(&'a Mutex<CaptureState>);

impl Drop for Loading<'_> {
    fn drop(&mut self) {
        lock(self.0).loading = None;
    }
}

fn opened(state: &AppState) -> Result<Arc<Capture>> {
    lock(&state.capture)
        .open
        .clone()
        .ok_or_else(|| AppError::invalid("no capture file is open"))
}

#[tauri::command]
pub fn capture_current(state: State<'_, AppState>) -> Option<Analysis> {
    Some(lock(&state.capture).open.as_ref()?.analysis.clone())
}

/// Lets the user choose a file and analyses it. Returns `None` if they cancel;
/// the file opened before then stays open.
#[tauri::command]
pub async fn capture_open(app: AppHandle, state: State<'_, AppState>) -> Result<Option<Analysis>> {
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut s = lock(&state.capture);
        if s.loading.is_some() {
            return Err(AppError::invalid("another file is being opened"));
        }
        s.loading = Some(cancel.clone());
    }
    let _loading = Loading(&state.capture);

    let dialog = app
        .dialog()
        .file()
        .set_title("Open capture file")
        .add_filter("Capture files", &["pcap", "pcapng", "cap"])
        .add_filter("All files", &["*"]);
    let result = blocking(move || {
        let Some(path) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let path = path
            .into_path()
            .map_err(|e| AppError::os("Opening the file", e))?;
        let mut emitted: Option<Instant> = None;
        let capture = Capture::open(&path, |progress| {
            if emitted.is_none_or(|at| at.elapsed() >= PROGRESS_EVERY) {
                emitted = Some(Instant::now());
                let _ = app.emit("capture-progress", progress);
            }
            !cancel.load(Ordering::Relaxed)
        });
        match capture {
            Ok(c) => Ok(Some(c)),
            Err(Error::Cancelled) => Ok(None),
            Err(e) => Err(AppError::from(e)),
        }
    })
    .await?;
    Ok(result.map(|capture| {
        let analysis = capture.analysis.clone();
        lock(&state.capture).open = Some(Arc::new(capture));
        analysis
    }))
}

#[tauri::command]
pub fn capture_cancel(state: State<'_, AppState>) {
    if let Some(cancel) = &lock(&state.capture).loading {
        cancel.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub fn capture_close(state: State<'_, AppState>) {
    lock(&state.capture).open = None;
}

#[tauri::command]
pub async fn capture_packets(
    state: State<'_, AppState>,
    filter: PacketFilter,
    after: u64,
) -> Result<PacketPage> {
    let capture = opened(&state)?;
    let matcher = filter.compile().map_err(AppError::invalid)?;
    blocking(move || capture.page(&matcher, after)).await
}

#[tauri::command]
pub async fn capture_packet(state: State<'_, AppState>, number: u64) -> Result<PacketDetail> {
    let capture = opened(&state)?;
    blocking(move || capture.packet(number)).await
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct CaptureExport {
    path: String,
    #[ts(type = "number")]
    packets: u64,
}

/// Saves matching packets as a new PCAP file. Returns `None` if the user
/// cancels.
#[tauri::command]
pub async fn capture_export(
    app: AppHandle,
    state: State<'_, AppState>,
    filter: PacketFilter,
) -> Result<Option<CaptureExport>> {
    let capture = opened(&state)?;
    let matcher = filter.compile().map_err(AppError::invalid)?;
    let stem = capture.path().file_stem().unwrap_or_default();
    let name = format!("{}-filtered.pcap", stem.to_string_lossy());
    let title = "Export packets";
    let Some(path) = choose_save_path(&app, title, name, "PCAP", "pcap").await? else {
        return Ok(None);
    };
    let saved = path.display().to_string();
    let packets = blocking(move || capture.export(&matcher, &path)).await?;
    Ok(Some(CaptureExport {
        path: saved,
        packets,
    }))
}
