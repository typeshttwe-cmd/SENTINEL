use crate::{
    Protocol, Transport, app,
    reader::{Bytes, Out, Parse, Stop},
    tcp_flag_names,
};

pub fn icmp(out: &mut Out, b: Bytes) -> Parse {
    out.summary.protocol = Protocol::Icmp;
    icmp_message(out, b, "ICMP", |kind| match kind {
        0 => "Echo reply",
        3 => "Destination unreachable",
        5 => "Redirect",
        8 => "Echo request",
        11 => "Time exceeded",
        12 => "Parameter problem",
        _ => "Type",
    })
}

pub fn icmpv6(out: &mut Out, b: Bytes) -> Parse {
    out.summary.protocol = Protocol::Icmpv6;
    icmp_message(out, b, "ICMPv6", |kind| match kind {
        1 => "Destination unreachable",
        2 => "Packet too big",
        3 => "Time exceeded",
        128 => "Echo request",
        129 => "Echo reply",
        133 => "Router solicitation",
        134 => "Router advertisement",
        135 => "Neighbour solicitation",
        136 => "Neighbour advertisement",
        _ => "Type",
    })
}

fn icmp_message(
    out: &mut Out,
    b: Bytes,
    name: &'static str,
    kinds: fn(u8) -> &'static str,
) -> Parse {
    let kind = b.u8(0, "ICMP header")?;
    let code = b.u8(1, "ICMP header")?;
    let checksum = b.u16(2, "ICMP header")?;
    out.layer(name, &b, b.len());
    out.field(&b, 0, 1, "Type", || format!("{} ({kind})", kinds(kind)));
    out.field(&b, 1, 1, "Code", || code);
    out.field(&b, 2, 2, "Checksum", || format!("{checksum:#06x}"));
    if matches!(kinds(kind), "Echo request" | "Echo reply") {
        let id = b.u16(4, "ICMP header")?;
        let sequence = b.u16(6, "ICMP header")?;
        out.field(&b, 4, 2, "Identifier", || id);
        out.field(&b, 6, 2, "Sequence", || sequence);
    }
    Ok(())
}

fn ports(out: &mut Out, b: &Bytes, transport: Transport, what: &'static str) -> Parse<(u16, u16)> {
    let (source, destination) = (b.u16(0, what)?, b.u16(2, what)?);
    out.summary.source_port = Some(source);
    out.summary.destination_port = Some(destination);
    out.summary.transport = Some(transport);
    Ok((source, destination))
}

pub fn tcp(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "TCP header";
    out.summary.protocol = Protocol::Tcp;
    let (source, destination) = ports(out, &b, Transport::Tcp, H)?;
    let sequence = b.u32(4, H)?;
    let acknowledgement = b.u32(8, H)?;
    let header = usize::from(b.u8(12, H)? >> 4) * 4;
    let flags = b.u8(13, H)?;
    let window = b.u16(14, H)?;
    out.summary.tcp_flags = Some(flags);
    if header < 20 {
        return Err(Stop::Invalid("The TCP header length is below 20 bytes"));
    }
    b.get(0, header, H)?;
    let data = b.from(header);
    out.layer("TCP", &b, header);
    out.field(&b, 0, 2, "Source port", || source);
    out.field(&b, 2, 2, "Destination port", || destination);
    out.field(&b, 4, 4, "Sequence number", || sequence);
    out.field(&b, 8, 4, "Acknowledgement number", || acknowledgement);
    out.field(&b, 12, 1, "Header length", || format!("{header} bytes"));
    out.field(&b, 13, 1, "Flags", || tcp_flag_names(flags));
    out.field(&b, 14, 2, "Window", || window);
    out.field(&b, header, data.len(), "Data", || {
        format!("{} bytes", data.len())
    });
    if data.is_empty() {
        return Ok(());
    }
    if source == 53 || destination == 53 {
        // A message can span segments, which is normal and not an error, so a
        // failed attempt leaves the packet classified as plain TCP.
        if let Ok(len) = data.u16(0, "DNS length")
            && usize::from(len) == data.len() - 2
        {
            return app::dns(out, data.from(2), Protocol::Dns);
        }
        return Ok(());
    }
    app::tls(out, data);
    app::http(out, data);
    Ok(())
}

pub fn udp(out: &mut Out, b: Bytes, fragmented: bool) -> Parse {
    const H: &str = "UDP header";
    out.summary.protocol = Protocol::Udp;
    let (source, destination) = ports(out, &b, Transport::Udp, H)?;
    let length = usize::from(b.u16(4, H)?);
    let checksum = b.u16(6, H)?;
    // Zero is used by IPv6 jumbograms and by segmentation offload.
    if length != 0 && length < 8 {
        return Err(Stop::Invalid("The UDP length is below 8 bytes"));
    }
    out.layer("UDP", &b, 8);
    out.field(&b, 0, 2, "Source port", || source);
    out.field(&b, 2, 2, "Destination port", || destination);
    out.field(&b, 4, 2, "Length", || format!("{length} bytes"));
    out.field(&b, 6, 2, "Checksum", || format!("{checksum:#06x}"));
    let data = if length == 0 {
        b.from(8)
    } else {
        b.up_to(length).from(8)
    };
    // The rest of a fragmented message is in later packets.
    if fragmented || data.is_empty() {
        return Ok(());
    }
    let uses = |port| source == port || destination == port;
    if uses(53) {
        app::dns(out, data, Protocol::Dns)
    } else if uses(5353) {
        app::dns(out, data, Protocol::Mdns)
    } else {
        Ok(())
    }
}
