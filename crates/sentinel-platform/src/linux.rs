use std::{
    collections::BTreeMap,
    fs, io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    time::{Duration, Instant},
};

use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
use sentinel_core::*;
use socket2::{Domain, Protocol, Socket, Type};

use crate::linux_parse as parse;

const CAP_NET_RAW: u64 = 1 << 13;

fn read_sys(name: &str, file: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/{file}"))
        .ok()
        .map(|s| s.trim().to_owned())
}

/// A missing file means the feature (for example IPv6) is disabled.
fn read_optional(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

pub fn interfaces() -> Result<Vec<Interface>> {
    let mut gateways = parse::ipv4_gateways(&read_optional("/proc/net/route"));
    gateways.extend(parse::ipv6_gateways(&read_optional("/proc/net/ipv6_route")));
    let dns = parse::resolv_conf(&read_optional("/etc/resolv.conf"));

    let mut out: BTreeMap<String, Interface> = BTreeMap::new();
    for entry in getifaddrs().map_err(|e| Error::os("Listing network interfaces", e))? {
        let name = entry.interface_name;
        let flags = entry.flags;
        let iface = out
            .entry(name.clone())
            .or_insert_with(|| describe(&name, flags, &gateways, &dns));
        let Some(address) = entry.address else {
            continue;
        };
        let ip: IpAddr = if let Some(v4) = address.as_sockaddr_in() {
            v4.ip().into()
        } else if let Some(v6) = address.as_sockaddr_in6() {
            v6.ip().into()
        } else {
            continue;
        };
        let prefix = entry.netmask.and_then(|m| {
            if let Some(v4) = m.as_sockaddr_in() {
                Some(u32::from(v4.ip()).leading_ones() as u8)
            } else {
                m.as_sockaddr_in6()
                    .map(|v6| u128::from(v6.ip()).leading_ones() as u8)
            }
        });
        iface.addresses.push(InterfaceAddress {
            ip,
            prefix: prefix.unwrap_or(if ip.is_ipv4() { 32 } else { 128 }),
        });
    }
    Ok(out.into_values().collect())
}

fn describe(
    name: &str,
    flags: InterfaceFlags,
    gateways: &[(String, IpAddr)],
    dns: &[IpAddr],
) -> Interface {
    let sys = Path::new("/sys/class/net").join(name);
    let kind = if flags.contains(InterfaceFlags::IFF_LOOPBACK) {
        InterfaceKind::Loopback
    } else if sys.join("wireless").exists() || sys.join("phy80211").exists() {
        InterfaceKind::Wifi
    } else {
        // ARPHRD constants from linux/if_arp.h.
        match read_sys(name, "type").as_deref() {
            Some("1") => InterfaceKind::Ethernet,
            Some("65534" | "768" | "769" | "776" | "778") => InterfaceKind::Tunnel,
            _ => InterfaceKind::Other,
        }
    };
    let state = match read_sys(name, "operstate").as_deref() {
        Some("up") => OperState::Up,
        Some("down" | "lowerlayerdown" | "notpresent" | "dormant") => OperState::Down,
        // Loopback and tunnels report "unknown"; fall back to the flag.
        _ if flags.contains(InterfaceFlags::IFF_RUNNING) => OperState::Up,
        _ => OperState::Unknown,
    };
    // Reads as -1 or fails when the link is down or has no defined speed.
    let speed = read_sys(name, "speed")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map(|mbps| mbps.saturating_mul(1_000_000));
    let gateways: Vec<_> = gateways
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, ip)| *ip)
        .collect();
    Interface {
        id: name.to_owned(),
        index: read_sys(name, "ifindex")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        name: name.to_owned(),
        description: String::new(),
        kind,
        hardware: Some(sys.join("device").exists()),
        state,
        mac: read_sys(name, "address")
            .and_then(|s| s.parse::<MacAddr>().ok())
            .filter(|m| !m.is_zero()),
        mtu: read_sys(name, "mtu").and_then(|s| s.parse().ok()),
        rx_link_bps: speed,
        tx_link_bps: speed,
        addresses: vec![],
        // resolv.conf is system-wide; attach it to interfaces with a default route.
        dns_servers: if gateways.is_empty() {
            vec![]
        } else {
            dns.to_vec()
        },
        gateways,
    }
}

pub fn counters(interface: &Interface) -> Result<InterfaceCounters> {
    let read = |file: &str| {
        read_sys(&interface.id, &format!("statistics/{file}"))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::NotFound(format!("Counter {file} of {}", interface.name)))
    };
    Ok(InterfaceCounters {
        rx_bytes: read("rx_bytes")?,
        tx_bytes: read("tx_bytes")?,
        rx_packets: read("rx_packets")?,
        tx_packets: read("tx_packets")?,
        rx_errors: read("rx_errors")?,
        tx_errors: read("tx_errors")?,
        rx_dropped: read("rx_dropped")?,
        tx_dropped: read("tx_dropped")?,
    })
}

pub fn neighbors() -> Result<Vec<Neighbor>> {
    let text = fs::read_to_string("/proc/net/arp")
        .map_err(|e| Error::os("Reading the neighbour cache", e))?;
    Ok(parse::arp(&text)
        .into_iter()
        .filter(|r| r.3 != NeighborState::Unresolved)
        .filter_map(|(ip, mac, name, state)| {
            Some(Neighbor {
                ip: ip.into(),
                mac,
                interface_index: read_sys(&name, "ifindex")?.parse().ok()?,
                state,
            })
        })
        .collect())
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Maps "unreachable" errors to an outcome and everything else to an error.
fn classify(e: io::Error) -> Result<PingOutcome> {
    const OP: &str = "Sending an ICMP echo request";
    match e.kind() {
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            Ok(PingOutcome::Unreachable {
                detail: e.to_string(),
            })
        }
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(PingOutcome::Timeout),
        io::ErrorKind::PermissionDenied => Err(Error::PermissionDenied {
            operation: OP.into(),
            detail: "unprivileged ICMP is disabled; see net.ipv4.ping_group_range in docs/LINUX.md"
                .into(),
        }),
        _ => Err(Error::os(OP, e)),
    }
}

pub fn ping(target: Ipv4Addr, source: Option<Ipv4Addr>, timeout: Duration) -> Result<PingOutcome> {
    ping_io(target, source, timeout).or_else(classify)
}

fn ping_io(
    target: Ipv4Addr,
    source: Option<Ipv4Addr>,
    timeout: Duration,
) -> io::Result<PingOutcome> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    if let Some(ip) = source {
        socket.bind(&SocketAddr::V4(SocketAddrV4::new(ip, 0)).into())?;
    }
    // A connected socket only receives datagrams from the target.
    socket.connect(&SocketAddr::V4(SocketAddrV4::new(target, 0)).into())?;

    // Type 8, code 0, checksum, identifier (set by the kernel), sequence, payload.
    let mut packet = [0u8; 40];
    packet[0] = 8;
    packet[7] = 1;
    packet[8..].copy_from_slice(b"SENTINEL echo request payload 32");
    let sum = checksum(&packet).to_be_bytes();
    packet[2..4].copy_from_slice(&sum);

    let start = Instant::now();
    socket.send(&packet)?;
    loop {
        let Some(left) = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return Ok(PingOutcome::Timeout);
        };
        socket.set_read_timeout(Some(left))?;
        let mut buf = [MaybeUninit::<u8>::uninit(); 128];
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let rtt = start.elapsed();
        // SAFETY: recv initialised the first `n` bytes of the buffer.
        let data = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
        // Echo reply (type 0) carrying our payload.
        if data.first() == Some(&0) && data.get(8..) == Some(&packet[8..]) {
            return Ok(PingOutcome::Reply {
                rtt_us: u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX),
            });
        }
    }
}

pub fn status() -> PlatformStatus {
    let pretty = read_optional("/etc/os-release")
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|s| s.trim_matches('"').to_owned());
    let library_found = [
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/local/lib",
    ]
    .iter()
    .flat_map(|d| ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"].map(|f| Path::new(d).join(f)))
    .any(|p| p.exists());
    let permitted = parse::effective_capabilities(&read_optional("/proc/self/status"))
        .map(|caps| caps & CAP_NET_RAW != 0);
    let guidance = match (library_found, permitted) {
        (false, _) => {
            "libpcap was not found. Install it with your package manager (libpcap0.8 on Debian and Ubuntu, libpcap on Fedora and Arch)."
        }
        (true, Some(true)) => "libpcap is installed and this process may open capture sockets.",
        (true, _) => {
            "libpcap is installed, but this process lacks CAP_NET_RAW, which packet capture needs."
        }
    };
    PlatformStatus {
        os: pretty.unwrap_or_else(|| "Linux".into()),
        elevated: nix::unistd::Uid::effective().is_root(),
        capture: CaptureSupport {
            library: "libpcap".into(),
            library_found,
            permitted,
            guidance: guidance.into(),
        },
    }
}
