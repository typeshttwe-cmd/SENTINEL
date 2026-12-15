use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::MacAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum InterfaceKind {
    Ethernet,
    Wifi,
    Loopback,
    Tunnel,
    Cellular,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum OperState {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct InterfaceAddress {
    #[ts(type = "string")]
    pub ip: IpAddr,
    /// On-link prefix length.
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Interface {
    /// Stable identifier: adapter GUID on Windows, interface name on Linux.
    pub id: String,
    /// Operating-system index. May change after a reboot or reconnect.
    pub index: u32,
    pub name: String,
    pub description: String,
    pub kind: InterfaceKind,
    /// Whether the OS reports real hardware. `None` when it does not say.
    pub hardware: Option<bool>,
    pub state: OperState,
    #[ts(type = "string | null")]
    pub mac: Option<MacAddr>,
    pub mtu: Option<u32>,
    /// Negotiated receive link speed in bits per second.
    #[ts(type = "number | null")]
    pub rx_link_bps: Option<u64>,
    #[ts(type = "number | null")]
    pub tx_link_bps: Option<u64>,
    pub addresses: Vec<InterfaceAddress>,
    #[ts(type = "string[]")]
    pub gateways: Vec<IpAddr>,
    #[ts(type = "string[]")]
    pub dns_servers: Vec<IpAddr>,
}

impl Interface {
    /// The first IPv4 address with its on-link prefix.
    pub fn ipv4(&self) -> Option<ipnet::Ipv4Net> {
        self.addresses.iter().find_map(|a| match a.ip {
            IpAddr::V4(ip) => ipnet::Ipv4Net::new(ip, a.prefix).ok(),
            IpAddr::V6(_) => None,
        })
    }

    pub fn ipv4_gateway(&self) -> Option<std::net::Ipv4Addr> {
        self.gateways.iter().find_map(|g| match g {
            IpAddr::V4(ip) if !ip.is_unspecified() => Some(*ip),
            _ => None,
        })
    }
}

/// Cumulative counters as reported by the operating system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// How certain the OS is that a neighbour is present right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NeighborState {
    /// Recently confirmed by the neighbour protocol.
    Reachable,
    /// Cached. The device was there at some point and may have left.
    Stale,
    /// Configured by an administrator, not observed.
    Permanent,
    /// Resolution failed or has not finished.
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: IpAddr,
    pub mac: MacAddr,
    pub interface_index: u32,
    pub state: NeighborState,
}

/// Result of one ICMP echo request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[ts(export)]
pub enum PingOutcome {
    Reply {
        /// Round-trip time in microseconds, measured around the OS call.
        rtt_us: u32,
    },
    /// No answer in time. The host may be absent or may ignore ICMP.
    Timeout,
    /// A router or the local stack reported that the target is unreachable.
    Unreachable { detail: String },
}

/// Whether the packet-capture prerequisites are present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct CaptureSupport {
    pub library: String,
    pub library_found: bool,
    /// `None` when access cannot be determined without opening a capture.
    pub permitted: Option<bool>,
    pub guidance: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct PlatformStatus {
    pub os: String,
    pub elevated: bool,
    pub capture: CaptureSupport,
}

/// How a device address was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum DiscoveryMethod {
    /// Read from the OS neighbour (ARP / NDP) cache; nothing was sent.
    NeighborCache,
    /// Answered an ICMP echo request during a scan.
    IcmpEcho,
}

impl DiscoveryMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NeighborCache => "neighbor_cache",
            Self::IcmpEcho => "icmp_echo",
        }
    }
}

/// One piece of evidence that an address is, or was, in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub interface_id: String,
    pub ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub method: DiscoveryMethod,
    /// True only if the device was shown to be present at `observed_at`.
    pub confirmed: bool,
    pub observed_at: i64,
    pub rtt_us: Option<u32>,
    pub hostname: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_json_uses_plain_strings_for_addresses() {
        let i = Interface {
            id: "x".into(),
            index: 1,
            name: "eth0".into(),
            description: String::new(),
            kind: InterfaceKind::Ethernet,
            hardware: None,
            state: OperState::Up,
            mac: Some(MacAddr([0, 1, 2, 3, 4, 5])),
            mtu: Some(1500),
            rx_link_bps: None,
            tx_link_bps: None,
            addresses: vec![InterfaceAddress {
                ip: "10.0.0.2".parse().unwrap(),
                prefix: 24,
            }],
            gateways: vec!["fe80::1".parse().unwrap(), "10.0.0.1".parse().unwrap()],
            dns_servers: vec![],
        };
        let v = serde_json::to_value(&i).unwrap();
        assert_eq!(v["mac"], "00:01:02:03:04:05");
        assert_eq!(v["addresses"][0]["ip"], "10.0.0.2");
        assert_eq!(i.ipv4_gateway().unwrap().to_string(), "10.0.0.1");
        assert_eq!(i.ipv4().unwrap().to_string(), "10.0.0.2/24");
    }
}
