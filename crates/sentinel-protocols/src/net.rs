//! Link and network layers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sentinel_core::MacAddr;

use crate::{
    LinkType, Protocol,
    reader::{Bytes, Out, Parse, Stop},
    transport,
};

/// Limits for repeated headers, which a hostile packet could nest endlessly.
const MAX_VLAN_TAGS: usize = 4;
const MAX_EXTENSIONS: usize = 8;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;

pub fn link(out: &mut Out, link: LinkType, data: &[u8]) -> Parse {
    let b = Bytes::new(data);
    match link {
        LinkType::ETHERNET => ethernet(out, b),
        LinkType::RAW | LinkType::IPV4 | LinkType::IPV6 => raw_ip(out, b),
        LinkType::NULL => {
            const H: &str = "loopback header";
            b.get(0, 4, H)?;
            out.layer("BSD loopback", &b, 4);
            // The family's value and byte order depend on the capturing
            // system, so the IP version field decides instead.
            raw_ip(out, b.from(4))
        }
        LinkType::LINUX_SLL => {
            const H: &str = "Linux cooked header";
            let kind = b.u16(14, H)?;
            out.layer("Linux cooked capture", &b, 16);
            out.field(&b, 14, 2, "Protocol", || ethertype_name(kind));
            network(out, b.from(16), kind)
        }
        LinkType::LINUX_SLL2 => {
            const H: &str = "Linux cooked header";
            let kind = b.u16(0, H)?;
            b.get(0, 20, H)?;
            out.layer("Linux cooked capture v2", &b, 20);
            out.field(&b, 0, 2, "Protocol", || ethertype_name(kind));
            network(out, b.from(20), kind)
        }
        other => Err(Stop::Unsupported(other.name())),
    }
}

fn raw_ip(out: &mut Out, b: Bytes) -> Parse {
    match b.u8(0, "IP header")? >> 4 {
        4 => ipv4(out, b),
        6 => ipv6(out, b),
        _ => Err(Stop::Invalid("The IP version is neither 4 nor 6")),
    }
}

fn ethertype_name(kind: u16) -> String {
    match kind {
        ETHERTYPE_IPV4 => "IPv4 (0x0800)".into(),
        ETHERTYPE_ARP => "ARP (0x0806)".into(),
        ETHERTYPE_IPV6 => "IPv6 (0x86dd)".into(),
        0x8100 | 0x88a8 | 0x9100 => format!("VLAN tag ({kind:#06x})"),
        _ => format!("{kind:#06x}"),
    }
}

fn ethernet(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "Ethernet header";
    let destination = MacAddr(b.array(0, H)?);
    let source = MacAddr(b.array(6, H)?);
    let mut kind = b.u16(12, H)?;
    out.layer("Ethernet II", &b, 14);
    out.field(&b, 0, 6, "Destination", || destination);
    out.field(&b, 6, 6, "Source", || source);
    // Values up to 1500 are a length: an IEEE 802.3 frame without EtherType.
    if kind <= 1500 {
        out.field(&b, 12, 2, "Length", || kind);
        return Err(Stop::Unsupported("IEEE 802.3 frames".into()));
    }
    out.field(&b, 12, 2, "Type", || ethertype_name(kind));

    let mut rest = b.from(14);
    for _ in 0..MAX_VLAN_TAGS {
        if !matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
            return network(out, rest, kind);
        }
        let tag = rest.u16(0, "VLAN tag")?;
        kind = rest.u16(2, "VLAN tag")?;
        out.layer("VLAN", &rest, 4);
        out.field(&rest, 0, 2, "VLAN ID", || tag & 0x0fff);
        out.field(&rest, 0, 2, "Priority", || tag >> 13);
        out.field(&rest, 2, 2, "Type", || ethertype_name(kind));
        rest = rest.from(4);
    }
    Err(Stop::Invalid("The frame has too many VLAN tags"))
}

fn network(out: &mut Out, b: Bytes, kind: u16) -> Parse {
    match kind {
        ETHERTYPE_IPV4 => ipv4(out, b),
        ETHERTYPE_IPV6 => ipv6(out, b),
        ETHERTYPE_ARP => arp(out, b),
        other => Err(Stop::Unsupported(format!("EtherType {other:#06x}"))),
    }
}

fn arp(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "ARP message";
    out.summary.protocol = Protocol::Arp;
    let hardware = b.u16(0, H)?;
    let protocol = b.u16(2, H)?;
    let sizes = (b.u8(4, H)?, b.u8(5, H)?);
    let operation = b.u16(6, H)?;
    if hardware != 1 || protocol != ETHERTYPE_IPV4 || sizes != (6, 4) {
        return Err(Stop::Unsupported(
            "ARP other than IPv4 over Ethernet".into(),
        ));
    }
    let sender_mac = MacAddr(b.array(8, H)?);
    let sender = Ipv4Addr::from(b.array::<4>(14, H)?);
    let target_mac = MacAddr(b.array(18, H)?);
    let target = Ipv4Addr::from(b.array::<4>(24, H)?);
    out.summary.source = Some(sender.into());
    out.summary.destination = Some(target.into());
    out.layer("ARP", &b, 28);
    out.field(&b, 6, 2, "Operation", || match operation {
        1 => "Request (1)".to_owned(),
        2 => "Reply (2)".to_owned(),
        n => n.to_string(),
    });
    out.field(&b, 8, 6, "Sender MAC", || sender_mac);
    out.field(&b, 14, 4, "Sender IP", || sender);
    out.field(&b, 18, 6, "Target MAC", || target_mac);
    out.field(&b, 24, 4, "Target IP", || target);
    Ok(())
}

fn protocol_name(n: u8) -> String {
    let name = match n {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        58 => "ICMPv6",
        89 => "OSPF",
        132 => "SCTP",
        _ => return n.to_string(),
    };
    format!("{name} ({n})")
}

fn ipv4(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "IPv4 header";
    out.summary.protocol = Protocol::Ipv4;
    let first = b.u8(0, H)?;
    if first >> 4 != 4 {
        return Err(Stop::Invalid("The IPv4 header has another version number"));
    }
    let header = usize::from(first & 0x0f) * 4;
    if header < 20 {
        return Err(Stop::Invalid("The IPv4 header length is below 20 bytes"));
    }
    let total = usize::from(b.u16(2, H)?);
    let id = b.u16(4, H)?;
    let fragment = b.u16(6, H)?;
    let ttl = b.u8(8, H)?;
    let protocol = b.u8(9, H)?;
    let source = Ipv4Addr::from(b.array::<4>(12, H)?);
    let destination = Ipv4Addr::from(b.array::<4>(16, H)?);
    b.get(0, header, H)?;
    // Segmentation offload leaves the length at zero in local captures.
    if total != 0 && total < header {
        return Err(Stop::Invalid(
            "The IPv4 total length is below its header length",
        ));
    }
    out.summary.source = Some(source.into());
    out.summary.destination = Some(destination.into());
    let (more, offset) = (fragment & 0x2000 != 0, u32::from(fragment & 0x1fff) * 8);

    out.layer("IPv4", &b, header);
    out.field(&b, 0, 1, "Header length", || format!("{header} bytes"));
    out.field(&b, 2, 2, "Total length", || match total {
        0 => "0 (left to the network card)".to_owned(),
        n => format!("{n} bytes"),
    });
    out.field(&b, 4, 2, "Identification", || format!("{id:#06x}"));
    out.field(&b, 6, 2, "Flags", || match (fragment & 0x4000 != 0, more) {
        (true, false) => "Don't fragment",
        (false, true) => "More fragments",
        (true, true) => "Don't fragment, more fragments",
        (false, false) => "None",
    });
    out.field(&b, 6, 2, "Fragment offset", || offset);
    out.field(&b, 8, 1, "Time to live", || ttl);
    out.field(&b, 9, 1, "Protocol", || protocol_name(protocol));
    out.field(&b, 12, 4, "Source", || source);
    out.field(&b, 16, 4, "Destination", || destination);

    // Excludes Ethernet padding after short packets.
    let b = if total == 0 { b } else { b.up_to(total) };
    if offset > 0 {
        // Only the first fragment has a transport header.
        return Ok(());
    }
    payload(out, b.from(header), protocol, more)
}

fn ipv6(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "IPv6 header";
    out.summary.protocol = Protocol::Ipv6;
    if b.u8(0, H)? >> 4 != 6 {
        return Err(Stop::Invalid("The IPv6 header has another version number"));
    }
    let length = usize::from(b.u16(4, H)?);
    let mut next = b.u8(6, H)?;
    let hops = b.u8(7, H)?;
    let source = Ipv6Addr::from(b.array::<16>(8, H)?);
    let destination = Ipv6Addr::from(b.array::<16>(24, H)?);
    out.summary.source = Some(IpAddr::V6(source));
    out.summary.destination = Some(IpAddr::V6(destination));
    out.layer("IPv6", &b, 40);
    out.field(&b, 4, 2, "Payload length", || format!("{length} bytes"));
    out.field(&b, 6, 1, "Next header", || protocol_name(next));
    out.field(&b, 7, 1, "Hop limit", || hops);
    out.field(&b, 8, 16, "Source", || source);
    out.field(&b, 24, 16, "Destination", || destination);

    let mut rest = b.from(40);
    if length != 0 {
        rest = rest.up_to(length);
    }
    let mut more = false;
    for _ in 0..MAX_EXTENSIONS {
        const E: &str = "IPv6 extension header";
        let (name, size) = match next {
            0 => ("Hop-by-hop options", (usize::from(rest.u8(1, E)?) + 1) * 8),
            43 => ("Routing header", (usize::from(rest.u8(1, E)?) + 1) * 8),
            60 => ("Destination options", (usize::from(rest.u8(1, E)?) + 1) * 8),
            51 => (
                "Authentication header",
                (usize::from(rest.u8(1, E)?) + 2) * 4,
            ),
            44 => ("Fragment header", 8),
            59 => return Ok(()),
            _ => return payload(out, rest, next, more),
        };
        rest.get(0, size, E)?;
        let following = rest.u8(0, E)?;
        out.layer(name, &rest, size);
        out.field(&rest, 0, 1, "Next header", || protocol_name(following));
        if next == 44 {
            let word = rest.u16(2, E)?;
            let offset = word & 0xfff8;
            more = word & 1 != 0;
            out.field(&rest, 2, 2, "Fragment offset", || offset);
            out.field(&rest, 2, 2, "More fragments", || more);
            if offset > 0 {
                return Ok(());
            }
        }
        next = following;
        rest = rest.from(size);
    }
    Err(Stop::Invalid(
        "The packet has too many IPv6 extension headers",
    ))
}

fn payload(out: &mut Out, b: Bytes, protocol: u8, fragmented: bool) -> Parse {
    match protocol {
        1 => transport::icmp(out, b),
        6 => transport::tcp(out, b),
        17 => transport::udp(out, b, fragmented),
        58 => transport::icmpv6(out, b),
        n => Err(Stop::Unsupported(format!(
            "IP protocol {}",
            protocol_name(n)
        ))),
    }
}
