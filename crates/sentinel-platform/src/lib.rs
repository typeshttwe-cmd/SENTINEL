//! Operating-system access for SENTINEL: interfaces, counters, neighbours,
//! ICMP echo and capture prerequisites.
//!
//! Every function here blocks. Async callers must use a blocking thread.
//! Nothing in this crate needs administrator rights.

#[cfg(any(target_os = "linux", test))]
mod linux_parse;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("SENTINEL supports Windows and Linux only");

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use sentinel_core::{Interface, InterfaceCounters, Neighbor, PingOutcome, PlatformStatus, Result};

/// Lists every network interface the OS reports, including inactive ones.
pub fn interfaces() -> Result<Vec<Interface>> {
    imp::interfaces()
}

/// Reads the cumulative counters of one interface.
pub fn counters(interface: &Interface) -> Result<InterfaceCounters> {
    imp::counters(interface)
}

/// Reads the OS neighbour cache. Sends no traffic. Entries that cannot
/// identify a device (multicast, broadcast, incomplete) are left out.
///
/// On Linux only the IPv4 cache is available at present.
pub fn neighbors() -> Result<Vec<Neighbor>> {
    let mut list = imp::neighbors()?;
    list.retain(|n| n.mac.is_unicast_device() && !n.ip.is_multicast() && !n.ip.is_unspecified());
    Ok(list)
}

/// Sends one ICMP echo request with a 32-byte payload.
pub fn ping(target: Ipv4Addr, source: Option<Ipv4Addr>, timeout: Duration) -> Result<PingOutcome> {
    imp::ping(target, source, timeout)
}

/// Asks the system resolver for the name of an address.
///
/// Returns `None` when there is no name. This sends a query to the configured
/// DNS server, so callers must make it optional.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&ip).ok()?;
    // The resolver returns the address itself when it has no name.
    (name.parse::<IpAddr>().is_err() && !name.is_empty()).then_some(name)
}

pub fn status() -> PlatformStatus {
    imp::status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::InterfaceKind;

    #[test]
    fn lists_a_loopback_interface_with_its_address() {
        let list = interfaces().unwrap();
        let lo = list
            .iter()
            .find(|i| i.kind == InterfaceKind::Loopback)
            .expect("loopback interface");
        assert!(lo.addresses.iter().any(|a| a.ip.is_loopback()));
        assert!(list.iter().all(|i| !i.id.is_empty() && !i.name.is_empty()));
    }

    #[test]
    fn counters_are_readable_and_never_go_backwards() {
        for i in interfaces().unwrap() {
            let a = counters(&i).unwrap();
            let b = counters(&i).unwrap();
            assert!(
                b.rx_bytes >= a.rx_bytes && b.tx_bytes >= a.tx_bytes,
                "{}",
                i.name
            );
        }
    }

    #[test]
    fn neighbors_only_contain_device_addresses() {
        for n in neighbors().unwrap() {
            assert!(n.mac.is_unicast_device());
            assert!(!n.ip.is_multicast());
        }
    }

    #[test]
    fn loopback_answers_ping() {
        match ping(Ipv4Addr::LOCALHOST, None, Duration::from_secs(1)) {
            Ok(PingOutcome::Reply { rtt_us }) => assert!(rtt_us < 1_000_000),
            // Containers and some distributions forbid unprivileged ICMP.
            Err(sentinel_core::Error::PermissionDenied { .. }) if cfg!(target_os = "linux") => {}
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn status_reports_this_platform() {
        let s = status();
        assert!(!s.os.is_empty() && !s.capture.guidance.is_empty());
    }
}
