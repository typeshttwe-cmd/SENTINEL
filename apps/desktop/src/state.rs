use std::{
    fs::File,
    io::BufReader,
    path::PathBuf,
    sync::{Mutex, PoisonError, RwLock},
};

use sentinel_core::{Interface, OperState};
use sentinel_discovery::OuiDatabase;
use sentinel_storage::Storage;

use crate::{
    capture::CaptureState,
    discovery::ScanState,
    error::{AppError, Result},
    monitor::Running,
};

pub struct AppState {
    pub storage: Storage,
    pub dir: PathBuf,
    /// Held while starting or stopping, so the two cannot overlap.
    pub monitor: tokio::sync::Mutex<Option<Running>>,
    pub scan: Mutex<ScanState>,
    pub capture: Mutex<CaptureState>,
    vendors: RwLock<OuiDatabase>,
}

impl AppState {
    pub fn new(storage: Storage, dir: PathBuf) -> Self {
        Self {
            storage,
            dir,
            monitor: tokio::sync::Mutex::default(),
            scan: Mutex::default(),
            capture: Mutex::default(),
            vendors: RwLock::default(),
        }
    }

    pub fn vendor_file(&self) -> PathBuf {
        self.dir.join("oui.csv")
    }

    /// Loads a previously imported vendor database, if there is one.
    pub fn load_vendors(&self) {
        let Ok(file) = File::open(self.vendor_file()) else {
            return;
        };
        match OuiDatabase::read(BufReader::new(file)) {
            Ok(db) => self.set_vendors(db),
            Err(e) => tracing::error!(error = %e, "could not read the vendor database"),
        }
    }

    pub fn set_vendors(&self, db: OuiDatabase) {
        *self.vendors.write().unwrap_or_else(PoisonError::into_inner) = db;
    }

    pub fn with_vendors<T>(&self, f: impl FnOnce(&OuiDatabase) -> T) -> T {
        f(&self.vendors.read().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Runs blocking work off the async threads.
pub async fn blocking<T, E>(
    f: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
) -> Result<T>
where
    T: Send + 'static,
    E: Into<AppError> + Send + 'static,
{
    match tauri::async_runtime::spawn_blocking(f).await {
        Ok(r) => r.map_err(Into::into),
        Err(e) => Err(AppError::os("Background task", e)),
    }
}

pub async fn interfaces() -> Result<Vec<Interface>> {
    blocking(sentinel_platform::interfaces).await
}

/// The preferred interface if it exists, otherwise the best guess: active
/// hardware with a gateway first, then anything active.
pub fn choose_interface<'a>(
    list: &'a [Interface],
    preferred: Option<&str>,
) -> Option<&'a Interface> {
    if let Some(i) = list.iter().find(|i| Some(i.id.as_str()) == preferred) {
        return Some(i);
    }
    let up = || {
        list.iter().filter(|i| {
            i.state == OperState::Up && i.kind != sentinel_core::InterfaceKind::Loopback
        })
    };
    up().find(|i| i.hardware != Some(false) && i.ipv4_gateway().is_some())
        .or_else(|| up().find(|i| !i.gateways.is_empty()))
        .or_else(|| up().next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::InterfaceKind;

    fn iface(id: &str, hardware: bool, gateway: &str) -> Interface {
        Interface {
            id: id.into(),
            index: 0,
            name: id.into(),
            description: String::new(),
            kind: InterfaceKind::Ethernet,
            hardware: Some(hardware),
            state: OperState::Up,
            mac: None,
            mtu: None,
            rx_link_bps: None,
            tx_link_bps: None,
            addresses: vec![],
            gateways: vec![gateway.parse().unwrap()],
            dns_servers: vec![],
        }
    }

    #[test]
    fn hardware_is_preferred_over_a_vpn_tunnel() {
        let list = [
            iface("vpn", false, "0.0.0.0"),
            iface("wifi", true, "192.168.1.1"),
        ];
        assert_eq!(choose_interface(&list, None).unwrap().id, "wifi");
        assert_eq!(choose_interface(&list, Some("vpn")).unwrap().id, "vpn");
        assert_eq!(choose_interface(&list, Some("gone")).unwrap().id, "wifi");
        assert_eq!(choose_interface(&list[..1], None).unwrap().id, "vpn");
        assert!(choose_interface(&[], None).is_none());
    }
}
