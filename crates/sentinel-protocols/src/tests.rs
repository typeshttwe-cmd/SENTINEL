//! Packets are written out by hand from the protocol specifications.

use super::*;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

const MACS: &str = "ffffffffffff 001122334455";
const TCP_PORTS: &str = "c001 01bb";

fn ipv4_header(protocol: u8, payload: usize) -> Vec<u8> {
    let mut h = hex("4500 0000 1234 4000 40 00 0000 c0a80102 5db8d822");
    h[2..4].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
    h[9] = protocol;
    h
}

fn ethernet(kind: &str, rest: &[&[u8]]) -> Vec<u8> {
    let mut p = hex(MACS);
    p.extend(hex(kind));
    rest.iter().for_each(|r| p.extend(*r));
    p
}

fn over_udp(ports: &str, data: &[u8]) -> Vec<u8> {
    let mut udp = hex(ports);
    udp.extend(((8 + data.len()) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(data);
    ethernet("0800", &[&ipv4_header(17, udp.len()), &udp])
}

fn over_tcp(ports: &str, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut tcp = hex(ports);
    tcp.extend(hex("00000001 00000000 50"));
    tcp.push(flags);
    tcp.extend(hex("ffff 0000 0000"));
    tcp.extend(data);
    ethernet("0800", &[&ipv4_header(6, tcp.len()), &tcp])
}

fn full(data: &[u8]) -> Dissection {
    dissect(LinkType::ETHERNET, data, data.len() as u32)
}

fn field<'a>(d: &'a Dissection, name: &str) -> &'a str {
    d.layers
        .iter()
        .flat_map(|l| &l.fields)
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
        .unwrap_or_else(|| panic!("no field {name} in {d:#?}"))
}

fn dns_response() -> Vec<u8> {
    // example.com A, answered through a compression pointer to offset 12.
    hex("abcd 8180 0001 0001 0000 0000
         07 6578616d706c65 03 636f6d 00 0001 0001
         c00c 0001 0001 0000003c 0004 5db8d822")
}

fn client_hello(host: &str) -> Vec<u8> {
    let mut sni = vec![0];
    sni.extend((host.len() as u16).to_be_bytes());
    sni.extend(host.as_bytes());
    let mut ext = hex("0000");
    ext.extend(((sni.len() + 2) as u16).to_be_bytes());
    ext.extend((sni.len() as u16).to_be_bytes());
    ext.extend(sni);
    ext.extend(hex("0010 0005 0003 02 6832")); // ALPN h2
    ext.extend(hex("002b 0005 04 0304 0303")); // TLS 1.3 and 1.2
    let mut body = hex("0303");
    body.extend([7; 32]);
    body.extend(hex("00 0004 1301 1302 01 00"));
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut record = hex("16 0301");
    record.extend(((body.len() + 4) as u16).to_be_bytes());
    record.extend([1, 0]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
}

/// One valid packet of every kind, reused by the robustness tests.
fn samples() -> Vec<Vec<u8>> {
    let arp = hex("0001 0800 06 04 0001 001122334455 c0a80102 000000000000 c0a80101");
    let mut v6 = hex("60000000 0010 00 40");
    v6.extend([0xfe; 32]);
    // Hop-by-hop options, then an ICMPv6 echo request.
    v6.extend(hex("3a 00 0104 00000000 8000 0000 0001 0002"));
    vec![
        ethernet("0806", &[&arp]),
        ethernet("86dd", &[&v6]),
        ethernet(
            "8100 0064 0800",
            &[&ipv4_header(1, 8), &hex("0800 0000 0001 0002")],
        ),
        over_udp("c001 0035", &dns_response()),
        over_tcp(TCP_PORTS, 0x18, &client_hello("example.com")),
        over_tcp(
            "c001 0050",
            0x18,
            b"GET /a?token=s3cret HTTP/1.1\r\nHost: example.com\r\nCookie: x\r\n\r\n",
        ),
    ]
}

#[test]
fn decodes_arp_and_vlan() {
    let d = full(&samples()[0]);
    assert_eq!(d.summary.protocol, Protocol::Arp);
    assert_eq!(field(&d, "Operation"), "Request (1)");
    assert_eq!(field(&d, "Target IP"), "192.168.1.1");

    let d = full(&samples()[2]);
    assert_eq!(field(&d, "VLAN ID"), "100");
    assert_eq!(field(&d, "Sequence"), "2");
    assert_eq!(d.summary.protocol, Protocol::Icmp);
}

#[test]
fn skips_ipv6_extension_headers() {
    let d = full(&samples()[1]);
    assert_eq!(d.problem, None);
    assert_eq!(d.summary.protocol, Protocol::Icmpv6);
    let names: Vec<_> = d.layers.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(
        names,
        ["Ethernet II", "IPv6", "Hop-by-hop options", "ICMPv6"]
    );
}

#[test]
fn decodes_dns_with_compression() {
    let d = full(&samples()[3]);
    assert_eq!(d.summary.protocol, Protocol::Dns);
    assert_eq!(field(&d, "Question"), "example.com A");
    assert_eq!(
        field(&d, "Answer"),
        "example.com A 93.184.216.34 (TTL 60 s)"
    );
    assert_eq!(d.summary.destination_port, Some(53));
}

#[test]
fn dns_pointer_loops_end() {
    for pointer in ["c00c", "c00e", "c0ff"] {
        let message = hex(&format!(
            "0001 0100 0001 0000 0000 0000 {pointer} 0001 0001"
        ));
        let d = full(&over_udp("c001 0035", &message));
        assert_eq!(d.summary.status, ParseStatus::Malformed, "{pointer}");
    }
}

#[test]
fn reads_tls_client_hello() {
    let d = full(&samples()[4]);
    assert_eq!(d.summary.protocol, Protocol::Tls);
    assert_eq!(d.summary.server_name.as_deref(), Some("example.com"));
    assert_eq!(field(&d, "Application protocols"), "h2");
    assert_eq!(field(&d, "Highest version offered"), "TLS 1.3");
    assert_eq!(tcp_flag_names(d.summary.tcp_flags.unwrap()), "PSH, ACK");
}

#[test]
fn a_hello_split_across_segments_is_not_malformed() {
    let hello = client_hello("example.com");
    let d = full(&over_tcp(TCP_PORTS, 0x10, &hello[..60]));
    assert_eq!(d.summary.protocol, Protocol::Tls);
    assert_eq!(d.summary.status, ParseStatus::Complete);
}

#[test]
fn http_hides_queries_and_cookies() {
    let d = full(&samples()[5]);
    assert_eq!(d.summary.protocol, Protocol::Http);
    assert_eq!(field(&d, "Path"), "/a");
    assert_eq!(field(&d, "Host"), "example.com");
    let shown = format!("{:?}", d.layers);
    assert!(!shown.contains("s3cret") && !shown.contains("Cookie"));
}

#[test]
fn ports_alone_do_not_decide_the_protocol() {
    let d = full(&over_tcp(TCP_PORTS, 0x18, b"not tls at all"));
    assert_eq!(d.summary.protocol, Protocol::Tcp);
    let d = full(&over_tcp("c001 0050", 0x18, b"GET lost\r\n"));
    assert_eq!(d.summary.protocol, Protocol::Tcp);
}

#[test]
fn ethernet_padding_is_not_payload() {
    let mut p = over_tcp(TCP_PORTS, 0x10, b"");
    p.extend([0; 6]);
    assert_eq!(field(&full(&p), "Data"), "0 bytes");
}

#[test]
fn later_fragments_have_no_ports() {
    let mut p = over_udp("c001 0035", &dns_response());
    p[20..22].copy_from_slice(&[0x00, 0x10]);
    let s = full(&p).summary;
    assert_eq!((s.protocol, s.source_port), (Protocol::Ipv4, None));
    assert_eq!(s.status, ParseStatus::Complete);
}

#[test]
fn truncated_and_malformed_are_distinguished() {
    let p = over_tcp(TCP_PORTS, 2, b"");
    let cut = &p[..40];
    assert_eq!(
        dissect(LinkType::ETHERNET, cut, p.len() as u32)
            .summary
            .status,
        ParseStatus::Truncated
    );
    assert_eq!(full(cut).summary.status, ParseStatus::Malformed);
    let mut bad = p;
    bad[14] = 0x41; // header length of 4 bytes
    assert_eq!(full(&bad).summary.status, ParseStatus::Malformed);
}

#[test]
fn unknown_layers_are_unsupported_not_malformed() {
    let d = full(&ethernet("88cc", &[&[0; 20]]));
    assert_eq!(d.summary.status, ParseStatus::Unsupported);
    let d = dissect(LinkType(9999), &[1, 2, 3], 3);
    assert_eq!(d.summary.status, ParseStatus::Unsupported);
}

const LINKS: [LinkType; 7] = [
    LinkType::NULL,
    LinkType::ETHERNET,
    LinkType::RAW,
    LinkType::LINUX_SLL,
    LinkType::IPV4,
    LinkType::IPV6,
    LinkType::LINUX_SLL2,
];

/// Checks what must hold for any input at all.
fn check(link: LinkType, data: &[u8], original: u32) {
    let d = dissect(link, data, original);
    assert_eq!(d.summary, summarize(link, data, original));
    for l in &d.layers {
        assert!((l.start + l.len) as usize <= data.len(), "{l:?}");
    }
}

#[test]
fn every_prefix_of_every_sample_is_safe() {
    for p in samples() {
        for end in 0..=p.len() {
            for link in LINKS {
                check(link, &p[..end], p.len() as u32);
            }
        }
    }
}

#[test]
fn random_damage_is_safe() {
    // A fixed seed keeps failures reproducible.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };
    let samples = samples();
    for _ in 0..60_000 {
        let mut p = samples[random() % samples.len()].clone();
        for _ in 0..=random() % 6 {
            let at = random() % p.len();
            p[at] = random() as u8;
        }
        p.truncate(random() % (p.len() + 1));
        check(LINKS[random() % LINKS.len()], &p, p.len() as u32);
        check(LinkType::ETHERNET, &p, 1500);
    }
}
