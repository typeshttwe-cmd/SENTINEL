use std::net::IpAddr;

use ipnet::IpNet;
use sentinel_protocols::{Protocol, Summary, Transport};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Which end of a packet an address or port must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Side {
    #[default]
    Either,
    Source,
    Destination,
}

/// Filter as entered by the user. Empty fields match everything; all others
/// must match together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct PacketFilter {
    pub protocol: Option<Protocol>,
    /// An IP address or a network such as 10.0.0.0/8.
    pub address: String,
    pub port: Option<u16>,
    pub side: Side,
    pub min_len: Option<u32>,
    pub max_len: Option<u32>,
    /// TCP flag bits that must all be set.
    pub tcp_flags: Option<u8>,
    /// Restricts the result to one conversation.
    pub conversation: Option<FlowKey>,
}

/// Both ends of a TCP or UDP conversation. `a` sent the first packet seen.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FlowKey {
    pub tcp: bool,
    #[ts(type = "string")]
    pub a_address: IpAddr,
    pub a_port: u16,
    #[ts(type = "string")]
    pub b_address: IpAddr,
    pub b_port: u16,
}

impl FlowKey {
    pub fn of(s: &Summary) -> Option<Self> {
        Some(Self {
            tcp: s.transport? == Transport::Tcp,
            a_address: s.source?,
            a_port: s.source_port?,
            b_address: s.destination?,
            b_port: s.destination_port?,
        })
    }

    pub fn reversed(&self) -> Self {
        Self {
            tcp: self.tcp,
            a_address: self.b_address,
            a_port: self.b_port,
            b_address: self.a_address,
            b_port: self.a_port,
        }
    }
}

/// A validated filter, ready to test packets.
pub struct Matcher {
    filter: PacketFilter,
    network: Option<IpNet>,
}

impl PacketFilter {
    pub fn compile(self) -> Result<Matcher, String> {
        let text = self.address.trim();
        let network = if text.is_empty() {
            None
        } else if let Ok(ip) = text.parse::<IpAddr>() {
            Some(IpNet::from(ip))
        } else {
            let net = text.parse::<IpNet>();
            Some(net.map_err(|_| format!("'{text}' is not an IP address or network"))?)
        };
        if let (Some(min), Some(max)) = (self.min_len, self.max_len)
            && min > max
        {
            return Err("the minimum length is above the maximum length".into());
        }
        Ok(Matcher {
            filter: self,
            network,
        })
    }
}

/// Protocols contain each other: a TLS packet is also a TCP and an IPv4 packet.
fn includes(wanted: Protocol, s: &Summary) -> bool {
    match wanted {
        Protocol::Tcp => s.transport == Some(Transport::Tcp),
        Protocol::Udp => s.transport == Some(Transport::Udp),
        // ARP carries IPv4 addresses without being IPv4.
        Protocol::Ipv4 => matches!(s.source, Some(IpAddr::V4(_))) && s.protocol != Protocol::Arp,
        Protocol::Ipv6 => matches!(s.source, Some(IpAddr::V6(_))),
        other => s.protocol == other,
    }
}

impl Matcher {
    pub fn matches(&self, s: &Summary, original_len: u32) -> bool {
        let f = &self.filter;
        let sides = |source: bool, destination: bool| match f.side {
            Side::Either => source || destination,
            Side::Source => source,
            Side::Destination => destination,
        };
        f.protocol.is_none_or(|p| includes(p, s))
            && self.network.is_none_or(|n| {
                let inside = |ip: Option<IpAddr>| ip.is_some_and(|ip| n.contains(&ip));
                sides(inside(s.source), inside(s.destination))
            })
            && f.port
                .is_none_or(|p| sides(s.source_port == Some(p), s.destination_port == Some(p)))
            && f.min_len.is_none_or(|n| original_len >= n)
            && f.max_len.is_none_or(|n| original_len <= n)
            && f.tcp_flags
                .is_none_or(|want| s.tcp_flags.is_some_and(|have| have & want == want))
            && f.conversation
                .as_ref()
                .is_none_or(|c| FlowKey::of(s).is_some_and(|k| k == *c || k.reversed() == *c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet() -> Summary {
        Summary {
            source: Some("10.0.0.5".parse().unwrap()),
            destination: Some("1.1.1.1".parse().unwrap()),
            source_port: Some(50_000),
            destination_port: Some(443),
            transport: Some(Transport::Tcp),
            tcp_flags: Some(0x12),
            protocol: Protocol::Tls,
            ..Default::default()
        }
    }

    fn hit(change: impl FnOnce(&mut PacketFilter)) -> bool {
        let mut f = PacketFilter::default();
        change(&mut f);
        f.compile().unwrap().matches(&packet(), 100)
    }

    #[test]
    fn empty_filter_matches_everything() {
        assert!(hit(|_| {}));
    }

    #[test]
    fn protocols_include_the_ones_they_carry() {
        for (p, want) in [
            (Protocol::Tls, true),
            (Protocol::Tcp, true),
            (Protocol::Ipv4, true),
            (Protocol::Udp, false),
            (Protocol::Http, false),
        ] {
            assert_eq!(hit(|f| f.protocol = Some(p)), want, "{p:?}");
        }
    }

    #[test]
    fn side_applies_to_addresses_and_ports() {
        assert!(hit(|f| f.address = "10.0.0.0/8".into()));
        assert!(!hit(|f| {
            f.address = "10.0.0.0/8".into();
            f.side = Side::Destination;
        }));
        assert!(hit(|f| {
            f.port = Some(443);
            f.side = Side::Destination;
        }));
        assert!(!hit(|f| f.port = Some(80)));
    }

    #[test]
    fn lengths_flags_and_conversations() {
        assert!(hit(|f| (f.min_len, f.max_len) = (Some(100), Some(100))));
        assert!(!hit(|f| f.min_len = Some(101)));
        assert!(hit(|f| f.tcp_flags = Some(0x02)));
        assert!(!hit(|f| f.tcp_flags = Some(0x03)));
        let key = FlowKey::of(&packet()).unwrap();
        assert!(hit(|f| f.conversation = Some(key.reversed())));
        assert!(!hit(
            |f| f.conversation = Some(FlowKey { tcp: false, ..key })
        ));
    }

    #[test]
    fn mistakes_are_explained() {
        let bad = |f: PacketFilter| f.compile().err().unwrap();
        let address = PacketFilter {
            address: "example".into(),
            ..Default::default()
        };
        assert!(bad(address).contains("example"));
        let lengths = PacketFilter {
            min_len: Some(2),
            max_len: Some(1),
            ..Default::default()
        };
        assert!(bad(lengths).contains("minimum"));
    }
}
