//! Device discovery on directly attached private networks.
//!
//! Two sources exist: reading the OS neighbour cache, which sends nothing, and
//! an ICMP sweep, which only runs against a validated [`SweepTarget`].

mod sweep;
mod vendor;

use sentinel_core::{DiscoveryMethod, Interface, Neighbor, NeighborState, Observation, OperState};

pub use sweep::{Pinger, SweepHit, SweepOutcome, SweepProgress, sweep};
pub use vendor::{OuiDatabase, OuiError};

/// Turns neighbour-cache entries into observations.
///
/// Permanent entries are configuration rather than evidence and are skipped.
/// Stale entries are kept but not marked as confirmed.
pub fn observe_neighbors(
    neighbors: &[Neighbor],
    interfaces: &[Interface],
    now: i64,
) -> Vec<Observation> {
    neighbors
        .iter()
        .filter(|n| n.state != NeighborState::Permanent && n.state != NeighborState::Unresolved)
        .filter_map(|n| {
            let interface = interfaces
                .iter()
                .find(|i| i.index == n.interface_index && i.state == OperState::Up)?;
            // Our own addresses are not neighbours.
            if interface.mac == Some(n.mac) || interface.addresses.iter().any(|a| a.ip == n.ip) {
                return None;
            }
            Some(Observation {
                interface_id: interface.id.clone(),
                ip: n.ip,
                mac: Some(n.mac),
                method: DiscoveryMethod::NeighborCache,
                confirmed: n.state == NeighborState::Reachable,
                observed_at: now,
                rtt_us: None,
                hostname: None,
            })
        })
        .collect()
}

/// Turns sweep replies into observations, adding the MAC address the OS
/// learned for each address while the sweep ran.
pub fn observe_sweep(
    hits: &[SweepHit],
    interface: &Interface,
    neighbors: &[Neighbor],
) -> Vec<Observation> {
    hits.iter()
        .map(|h| Observation {
            interface_id: interface.id.clone(),
            ip: h.ip.into(),
            mac: neighbors
                .iter()
                .find(|n| n.interface_index == interface.index && n.ip == h.ip)
                .map(|n| n.mac),
            method: DiscoveryMethod::IcmpEcho,
            confirmed: true,
            observed_at: h.at,
            rtt_us: Some(h.rtt_us),
            hostname: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{InterfaceAddress, InterfaceKind, MacAddr};

    fn iface() -> Interface {
        Interface {
            id: "eth0".into(),
            index: 7,
            name: "eth0".into(),
            description: String::new(),
            kind: InterfaceKind::Ethernet,
            hardware: Some(true),
            state: OperState::Up,
            mac: Some(MacAddr([2, 0, 0, 0, 0, 1])),
            mtu: None,
            rx_link_bps: None,
            tx_link_bps: None,
            addresses: vec![InterfaceAddress {
                ip: "192.168.1.2".parse().unwrap(),
                prefix: 24,
            }],
            gateways: vec![],
            dns_servers: vec![],
        }
    }

    fn neighbor(last: u8, state: NeighborState) -> Neighbor {
        Neighbor {
            ip: std::net::IpAddr::from([192, 168, 1, last]),
            mac: MacAddr([0, 0, 0, 0, 1, last]),
            interface_index: 7,
            state,
        }
    }

    #[test]
    fn only_reachable_neighbours_are_confirmed() {
        let list = [
            neighbor(1, NeighborState::Reachable),
            neighbor(3, NeighborState::Stale),
            neighbor(4, NeighborState::Permanent),
            neighbor(2, NeighborState::Reachable), // our own address
        ];
        let seen = observe_neighbors(&list, &[iface()], 5);
        let got: Vec<_> = seen
            .iter()
            .map(|o| (o.ip.to_string(), o.confirmed))
            .collect();
        assert_eq!(
            got,
            [
                ("192.168.1.1".to_owned(), true),
                ("192.168.1.3".to_owned(), false)
            ]
        );
    }

    #[test]
    fn neighbours_of_unknown_or_down_interfaces_are_ignored() {
        let mut down = iface();
        down.state = OperState::Down;
        let n = [neighbor(1, NeighborState::Reachable)];
        assert!(observe_neighbors(&n, &[], 0).is_empty());
        assert!(observe_neighbors(&n, &[down], 0).is_empty());
    }

    #[test]
    fn sweep_hit_without_a_known_mac_does_not_invent_one() {
        let hits = [1, 9].map(|last| SweepHit {
            ip: [192, 168, 1, last].into(),
            rtt_us: 900,
            at: 1,
        });
        let seen = observe_sweep(&hits, &iface(), &[neighbor(1, NeighborState::Stale)]);
        assert!(seen[0].mac.is_some());
        assert_eq!(seen[1].mac, None);
    }
}
