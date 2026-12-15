//! Parsers for `/proc` text formats. Pure functions, tested on every platform.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sentinel_core::{MacAddr, NeighborState};

const RTF_GATEWAY: u32 = 0x2;
const ATF_COMPLETE: u32 = 0x2;
const ATF_PERMANENT: u32 = 0x4;

/// `/proc/net/route` as (interface name, gateway) pairs for default routes.
pub fn ipv4_gateways(text: &str) -> Vec<(String, IpAddr)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            if f[1] != "00000000" || flags & RTF_GATEWAY == 0 {
                return None;
            }
            // The kernel prints the raw network-order word in host byte order.
            let gw = u32::from_str_radix(f[2], 16).ok()?;
            Some((f[0].to_owned(), Ipv4Addr::from(gw.to_ne_bytes()).into()))
        })
        .collect()
}

/// `/proc/net/ipv6_route` as (interface name, gateway) pairs for default routes.
pub fn ipv6_gateways(text: &str) -> Vec<(String, IpAddr)> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            let name = f.get(9)?;
            let flags = u32::from_str_radix(f[8], 16).ok()?;
            let destination = u128::from_str_radix(f[0], 16).ok()?;
            if f[1] != "00" || destination != 0 || flags & RTF_GATEWAY == 0 {
                return None;
            }
            let gw = Ipv6Addr::from(u128::from_str_radix(f[4], 16).ok()?);
            Some(((*name).to_owned(), gw.into()))
        })
        .collect()
}

/// `/proc/net/arp` as (address, MAC, interface name, state).
///
/// The file does not say whether an entry is fresh, so complete entries are
/// reported as `Stale` rather than claiming the device is present.
pub fn arp(text: &str) -> Vec<(Ipv4Addr, MacAddr, String, NeighborState)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            let name = f.get(5)?;
            let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).ok()?;
            let state = if flags & ATF_PERMANENT != 0 {
                NeighborState::Permanent
            } else if flags & ATF_COMPLETE != 0 {
                NeighborState::Stale
            } else {
                NeighborState::Unresolved
            };
            Some((
                f[0].parse().ok()?,
                f[3].parse().ok()?,
                (*name).to_owned(),
                state,
            ))
        })
        .collect()
}

/// Name servers from `resolv.conf`. Scoped addresses lose their zone.
pub fn resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "nameserver").then_some(())?;
            w.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

/// Effective capability mask from `/proc/self/status`.
pub fn effective_capabilities(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_ipv4_route_only() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
                    eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n\
                    broken\n";
        assert_eq!(
            ipv4_gateways(text),
            [("eth0".into(), "192.168.1.1".parse().unwrap())]
        );
    }

    #[test]
    fn parses_default_ipv6_route_only() {
        let z = "0".repeat(32);
        let text = format!(
            "{z} 00 {z} 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wlan0\n\
             {z} 00 {z} 00 {z} ffffffff 00000001 00000000 00200200 lo\nshort line\n"
        );
        assert_eq!(
            ipv6_gateways(&text),
            [("wlan0".into(), "fe80::1".parse().unwrap())]
        );
    }

    #[test]
    fn arp_never_claims_presence() {
        let text = "IP address HW type Flags HW address Mask Device\n\
                    192.168.1.1 0x1 0x2 00:11:22:33:44:55 * eth0\n\
                    192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0\n\
                    192.168.1.7 0x1 0x6 00:11:22:33:44:66 * eth0\n";
        let states: Vec<_> = arp(text).into_iter().map(|r| r.3).collect();
        assert_eq!(
            states,
            [
                NeighborState::Stale,
                NeighborState::Unresolved,
                NeighborState::Permanent
            ]
        );
    }

    #[test]
    fn parses_resolv_conf_and_capabilities() {
        let conf = "# c\nnameserver 1.1.1.1\nsearch lan\nnameserver fe80::1%eth0\nnameserver\n";
        assert_eq!(resolv_conf(conf).len(), 2);
        assert_eq!(
            effective_capabilities("Name: x\nCapEff:\t0000000000002000\n"),
            Some(0x2000)
        );
        assert_eq!(effective_capabilities(""), None);
    }
}
