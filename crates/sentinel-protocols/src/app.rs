//! Application metadata: DNS messages, TLS hellos and HTTP/1 first lines.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{
    Protocol,
    reader::{Bytes, Out, Parse, Stop},
};

/// Records shown per DNS message; the rest are counted.
const MAX_RECORDS: u16 = 50;
const MAX_NAME: usize = 255;

// --- DNS ---------------------------------------------------------------

/// Reads a possibly compressed name. Returns it with the position after it.
///
/// Every compression pointer must point before the place it was found, so the
/// walk always ends.
fn name(b: &Bytes, start: usize) -> Parse<(String, usize)> {
    const N: &str = "DNS name";
    let mut text = String::new();
    let mut total = 0;
    let mut at = start;
    let mut lowest = start;
    let mut end = None;
    loop {
        let len = usize::from(b.u8(at, N)?);
        match len >> 6 {
            0 if len == 0 => {
                if text.is_empty() {
                    text.push('.');
                }
                return Ok((text, end.unwrap_or(at + 1)));
            }
            0 => {
                total += len + 1;
                if total > MAX_NAME {
                    return Err(Stop::Invalid("A DNS name is longer than 255 bytes"));
                }
                if !text.is_empty() {
                    text.push('.');
                }
                push_escaped(&mut text, b.get(at + 1, len, N)?);
                at += 1 + len;
            }
            3 => {
                let target = usize::from(b.u16(at, N)? & 0x3fff);
                if target >= lowest {
                    return Err(Stop::Invalid("A DNS name points forward or to itself"));
                }
                end.get_or_insert(at + 2);
                lowest = target;
                at = target;
            }
            _ => return Err(Stop::Invalid("A DNS name has a reserved label type")),
        }
    }
}

/// Appends bytes as text, escaping everything that is not printable ASCII.
fn push_escaped(text: &mut String, bytes: &[u8]) {
    for &c in bytes {
        if c.is_ascii_graphic() && c != b'\\' || c == b' ' {
            text.push(char::from(c));
        } else {
            text.push_str(&format!("\\x{c:02x}"));
        }
    }
}

fn record_type(n: u16) -> String {
    match n {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        47 => "NSEC".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

pub fn dns(out: &mut Out, b: Bytes, protocol: Protocol) -> Parse {
    const H: &str = "DNS header";
    let id = b.u16(0, H)?;
    let flags = b.u16(2, H)?;
    let counts = [b.u16(4, H)?, b.u16(6, H)?, b.u16(8, H)?, b.u16(10, H)?];
    out.summary.protocol = protocol;
    let label = if protocol == Protocol::Mdns {
        "Multicast DNS"
    } else {
        "DNS"
    };
    out.layer(label, &b, b.len());
    out.field(&b, 0, 2, "Transaction ID", || format!("{id:#06x}"));
    out.field(&b, 2, 2, "Message", || {
        if flags & 0x8000 == 0 {
            return "Query".to_owned();
        }
        let code = match flags & 0xf {
            0 => "no error".to_owned(),
            1 => "format error".to_owned(),
            2 => "server failure".to_owned(),
            3 => "no such name".to_owned(),
            5 => "refused".to_owned(),
            n => format!("code {n}"),
        };
        format!("Response, {code}")
    });

    let mut at = 12;
    let mut left = MAX_RECORDS;
    for _ in 0..counts[0] {
        if left == 0 {
            return Ok(());
        }
        left -= 1;
        let (question, next) = name(&b, at)?;
        let kind = b.u16(next, "DNS question")?;
        b.get(next, 4, "DNS question")?;
        out.field(&b, at, next + 4 - at, "Question", || {
            format!("{question} {}", record_type(kind))
        });
        at = next + 4;
    }
    for (section, count) in ["Answer", "Authority", "Additional"]
        .iter()
        .zip(&counts[1..])
    {
        for _ in 0..*count {
            if left == 0 {
                return Ok(());
            }
            left -= 1;
            const R: &str = "DNS record";
            let (owner, next) = name(&b, at)?;
            let kind = b.u16(next, R)?;
            let ttl = b.u32(next + 4, R)?;
            let size = usize::from(b.u16(next + 8, R)?);
            let body = next + 10;
            let data = b.get(body, size, R)?;
            let value = match (kind, size) {
                (1, 4) => Ipv4Addr::from(b.array::<4>(body, R)?).to_string(),
                (28, 16) => Ipv6Addr::from(b.array::<16>(body, R)?).to_string(),
                (2 | 5 | 12, _) => name(&b, body)?.0,
                (16, _) => {
                    let mut text = String::new();
                    push_escaped(&mut text, data.get(1..).unwrap_or_default());
                    text
                }
                _ => format!("{size} bytes"),
            };
            out.field(&b, at, body + size - at, section, || {
                format!("{owner} {} {value} (TTL {ttl} s)", record_type(kind))
            });
            at = body + size;
        }
    }
    Ok(())
}

// --- TLS ---------------------------------------------------------------

fn tls_version(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        v => format!("{v:#06x}"),
    }
}

/// Recognises a TLS record and reads a hello if the segment starts with one.
///
/// Hellos often span segments. Whatever is missing is simply not shown: a
/// partial hello is not a malformed packet.
pub fn tls(out: &mut Out, b: Bytes) {
    const R: &str = "TLS record";
    let (Ok(kind), Ok(version), Ok(length)) = (b.u8(0, R), b.u16(1, R), b.u16(3, R)) else {
        return;
    };
    // Type, major version and the maximum record size of RFC 8446 together
    // make an accidental match unlikely.
    if !(20..=23).contains(&kind) || version >> 8 != 3 || length == 0 || length > 16_640 {
        return;
    }
    out.summary.protocol = Protocol::Tls;
    out.layer("TLS", &b, 5 + usize::from(length));
    out.field(&b, 0, 1, "Record", || match kind {
        20 => "Change cipher spec",
        21 => "Alert",
        22 => "Handshake",
        _ => "Application data (encrypted)",
    });
    out.field(&b, 3, 2, "Length", || format!("{length} bytes"));
    if kind == 22 {
        let _ = hello(out, b.from(5));
    }
}

fn hello(out: &mut Out, b: Bytes) -> Parse {
    const H: &str = "TLS hello";
    let kind = b.u8(0, H)?;
    if !matches!(kind, 1 | 2) {
        return Ok(());
    }
    let client = kind == 1;
    out.field(&b, 0, 1, "Handshake", || {
        if client {
            "Client hello"
        } else {
            "Server hello"
        }
    });
    let legacy = b.u16(4, H)?;
    // Version (2) and random (32) follow the four-byte message header.
    let session = usize::from(b.u8(38, H)?);
    let mut at = 39 + session;
    if client {
        let ciphers = usize::from(b.u16(at, H)?);
        out.field(&b, at, 2 + ciphers, "Cipher suites offered", || ciphers / 2);
        at += 2 + ciphers;
        at += 1 + usize::from(b.u8(at, H)?);
    } else {
        let cipher = b.u16(at, H)?;
        out.field(&b, at, 2, "Cipher suite", || format!("{cipher:#06x}"));
        at += 3;
    }
    let end = at + 2 + usize::from(b.u16(at, H)?);
    at += 2;
    let mut version = legacy;
    while at + 4 <= end {
        let extension = b.u16(at, H)?;
        let size = usize::from(b.u16(at + 2, H)?);
        let body = at + 4;
        match extension {
            // Server name: list length (2), type (1), name length (2), name.
            0 if client && size >= 5 && b.u8(body + 2, H)? == 0 => {
                let len = usize::from(b.u16(body + 3, H)?);
                if len <= size - 5 {
                    let mut host = String::new();
                    push_escaped(&mut host, b.get(body + 5, len.min(MAX_NAME), H)?);
                    out.field(&b, body + 5, len, "Server name", || host.clone());
                    out.summary.server_name = Some(host);
                }
            }
            // Application protocols: list length (2), then length-prefixed names.
            16 if size >= 2 => {
                let list = b.get(body + 2, size - 2, H)?;
                let mut names = vec![];
                let mut rest = list;
                while let Some((&len, tail)) = rest.split_first() {
                    let Some(item) = tail.get(..usize::from(len)) else {
                        break;
                    };
                    let mut text = String::new();
                    push_escaped(&mut text, item);
                    names.push(text);
                    rest = &tail[usize::from(len)..];
                }
                out.field(&b, body, size, "Application protocols", || names.join(", "));
            }
            43 if !client && size == 2 => version = b.u16(body, H)?,
            // A client lists versions; the highest known one is what it wants.
            43 if client && size >= 3 => {
                let list = b.get(body + 1, size - 1, H)?;
                version = list
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .filter(|v| (0x0300..=0x0304).contains(v))
                    .max()
                    .unwrap_or(version);
            }
            _ => {}
        }
        at = body + size;
    }
    let label = if client {
        "Highest version offered"
    } else {
        "Version"
    };
    out.field(&b, 4, 2, label, || tls_version(version));
    Ok(())
}

// --- HTTP --------------------------------------------------------------

/// Recognises the first segment of an HTTP/1 message.
///
/// Only harmless headers are decoded. Query strings are left out because they
/// often carry personal data or tokens.
pub fn http(out: &mut Out, b: Bytes) {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    let data = b.all();
    let request = METHODS.iter().any(|m| data.starts_with(m));
    if !request && !data.starts_with(b"HTTP/1.") {
        return;
    }
    let mut lines = data.split(|c| *c == b'\n').scan(0, |at, line| {
        let start = *at;
        *at += line.len() + 1;
        Some((start, line.strip_suffix(b"\r").unwrap_or(line)))
    });
    let Some((_, first)) = lines.next() else {
        return;
    };
    let mut parts = first.split(|c| *c == b' ');
    let (one, two) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    // "GET " can start any text protocol, so require the version as well.
    if request && !parts.next().is_some_and(|v| v.starts_with(b"HTTP/1.")) {
        return;
    }
    out.summary.protocol = Protocol::Http;
    out.layer("HTTP", &b, b.len());
    let text = |bytes: &[u8]| {
        let mut t = String::new();
        push_escaped(&mut t, &bytes[..bytes.len().min(200)]);
        t
    };
    if request {
        let path = two.split(|c| *c == b'?').next().unwrap_or_default();
        out.field(&b, 0, one.len(), "Method", || text(one));
        out.field(&b, one.len() + 1, path.len(), "Path", || text(path));
        if path.len() < two.len() {
            out.field(
                &b,
                one.len() + 1 + path.len(),
                two.len() - path.len(),
                "Query",
                || format!("{} bytes, not shown", two.len() - path.len() - 1),
            );
        }
    } else {
        out.field(&b, one.len() + 1, two.len(), "Status", || text(two));
    }
    for (start, line) in lines.take(100) {
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|c| *c == b':') else {
            continue;
        };
        let (key, value) = (&line[..colon], line[colon + 1..].trim_ascii());
        let label = match key.to_ascii_lowercase().as_slice() {
            b"host" => "Host",
            b"content-type" => "Content type",
            b"content-length" => "Content length",
            b"server" => "Server",
            _ => continue,
        };
        out.field(&b, start, line.len(), label, || text(value));
        if label == "Host" && request {
            out.summary.server_name = Some(text(value));
        }
    }
}
