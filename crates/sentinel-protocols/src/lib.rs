//! Bounds-checked packet dissection.
//!
//! [`summarize`] extracts what lists and statistics need without building any
//! text. [`dissect`] runs the same parsers and also records every field for
//! the packet inspector. Neither panics on malformed input.

mod app;
mod net;
mod reader;
#[cfg(test)]
mod tests;
mod transport;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use reader::{Out, Stop};

/// Link-layer header types, numbered as in capture files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkType(pub u32);

impl LinkType {
    pub const NULL: Self = Self(0);
    pub const ETHERNET: Self = Self(1);
    pub const RAW: Self = Self(101);
    pub const LINUX_SLL: Self = Self(113);
    pub const IPV4: Self = Self(228);
    pub const IPV6: Self = Self(229);
    pub const LINUX_SLL2: Self = Self(276);

    pub fn name(self) -> String {
        match self {
            Self::NULL => "BSD loopback".into(),
            Self::ETHERNET => "Ethernet".into(),
            Self::RAW | Self::IPV4 | Self::IPV6 => "Raw IP".into(),
            Self::LINUX_SLL | Self::LINUX_SLL2 => "Linux cooked capture".into(),
            Self(n) => format!("Unsupported link type {n}"),
        }
    }
}

/// The innermost protocol recognised from packet content. Port numbers alone
/// never decide this, except that they select which parser is tried.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize, TS,
)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Protocol {
    #[default]
    Other,
    Arp,
    Ipv4,
    Ipv6,
    Icmp,
    Icmpv6,
    Tcp,
    Udp,
    Dns,
    Mdns,
    Http,
    Tls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ParseStatus {
    #[default]
    Complete,
    /// The capture kept only the start of the packet.
    Truncated,
    /// A header contradicts itself or the packet's length.
    Malformed,
    /// A layer has no parser here; the layers before it are valid.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    pub source: Option<IpAddr>,
    pub destination: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub transport: Option<Transport>,
    pub tcp_flags: Option<u8>,
    pub protocol: Protocol,
    pub status: ParseStatus,
    /// Server name from a TLS ClientHello or HTTP Host header.
    pub server_name: Option<String>,
}

/// One decoded header. Positions are byte offsets into the packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct Layer {
    pub name: String,
    pub start: u32,
    pub len: u32,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub start: u32,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dissection {
    pub summary: Summary,
    pub layers: Vec<Layer>,
    /// Why dissection stopped early.
    pub problem: Option<String>,
}

fn run(link: LinkType, data: &[u8], original_len: u32, detailed: bool) -> Dissection {
    let mut out = Out::new(detailed);
    let result = net::link(&mut out, link, data);
    let cut = data.len() < original_len as usize;
    let problem = match result {
        Ok(()) => None,
        // Running out of bytes is expected when the capture cut the packet.
        Err(Stop::Short(what)) if cut => {
            out.summary.status = ParseStatus::Truncated;
            Some(format!("The capture ends inside the {what}"))
        }
        Err(Stop::Short(what)) => {
            out.summary.status = ParseStatus::Malformed;
            Some(format!("The packet ends inside the {what}"))
        }
        Err(Stop::Invalid(why)) => {
            out.summary.status = ParseStatus::Malformed;
            Some(why.to_owned())
        }
        Err(Stop::Unsupported(what)) => {
            out.summary.status = ParseStatus::Unsupported;
            Some(format!("SENTINEL does not decode {what}"))
        }
    };
    Dissection {
        summary: out.summary,
        layers: out.layers,
        problem,
    }
}

pub fn summarize(link: LinkType, data: &[u8], original_len: u32) -> Summary {
    run(link, data, original_len, false).summary
}

pub fn dissect(link: LinkType, data: &[u8], original_len: u32) -> Dissection {
    run(link, data, original_len, true)
}

/// Names of the TCP flags that are set, such as "SYN, ACK".
pub fn tcp_flag_names(flags: u8) -> String {
    const NAMES: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    let set: Vec<_> = (0..8)
        .filter(|i| flags & 1 << i != 0)
        .map(|i| NAMES[i])
        .collect();
    set.join(", ")
}
