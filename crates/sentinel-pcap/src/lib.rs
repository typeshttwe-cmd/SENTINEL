//! Offline analysis of capture files.
//!
//! [`Capture::open`] reads a file once, keeping bounded statistics and sparse
//! checkpoints. Packets are read again from the file when they are shown, so
//! memory use does not follow file size. The file is only ever opened for
//! reading.

mod filter;
mod reader;
mod stats;

use std::{
    fs::File,
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

use sentinel_protocols::{
    Layer, LinkType, ParseStatus, Protocol, dissect, summarize, tcp_flag_names,
};
use serde::Serialize;
use ts_rs::TS;

pub use filter::{FlowKey, Matcher, PacketFilter, Side};
pub use reader::{Format, PcapError, Reader, Record};
pub use stats::{Conversation, ProtocolCount, SizeCount, TimePoint};

/// Distance between checkpoints, and so the most packets read to reach one.
const CHECKPOINT_EVERY: u64 = 2000;
/// Matching packets returned at once.
const PAGE: usize = 200;
/// Packets examined for one page. A rare match needs several requests, which
/// keeps each of them short.
const SCAN_LIMIT: u64 = 500_000;
/// Bytes read between progress reports, which also allow cancelling.
const PROGRESS_EVERY: u64 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Pcap(#[from] PcapError),
    #[error("the analysis was cancelled")]
    Cancelled,
    #[error("the file changed since it was opened; open it again")]
    Changed,
    #[error("packet {0} does not exist")]
    NoPacket(u64),
    #[error("{0}")]
    Invalid(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Pcap(e.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Everything learned from one pass over a file.
#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct Analysis {
    pub file_name: String,
    #[ts(type = "number")]
    pub file_size: u64,
    pub format: String,
    pub link_types: Vec<String>,
    #[ts(type = "number")]
    pub packets: u64,
    /// Sum of original packet lengths, including bytes that were not captured.
    #[ts(type = "number")]
    pub bytes: u64,
    /// Packets of which only the start was captured.
    #[ts(type = "number")]
    pub cut_packets: u64,
    #[ts(type = "number")]
    pub malformed: u64,
    /// Earliest and latest packet time in Unix milliseconds.
    pub first_ms: Option<f64>,
    pub last_ms: Option<f64>,
    pub protocols: Vec<ProtocolCount>,
    pub sizes: Vec<SizeCount>,
    pub timeline: Vec<TimePoint>,
    pub timeline_bucket_ms: f64,
    /// The largest conversations by bytes.
    pub conversations: Vec<Conversation>,
    #[ts(type = "number")]
    pub conversation_count: u64,
    /// Packets of conversations that began after the tracking limit.
    #[ts(type = "number")]
    pub untracked_packets: u64,
    /// Why reading stopped early. Everything before that point is included.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, TS)]
#[ts(export)]
pub struct Progress {
    #[ts(type = "number")]
    pub bytes_read: u64,
    #[ts(type = "number")]
    pub file_size: u64,
    #[ts(type = "number")]
    pub packets: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct PacketRow {
    /// Position in the file, starting at 1.
    #[ts(type = "number")]
    pub number: u64,
    pub time_ms: Option<f64>,
    pub source: Option<String>,
    pub source_port: Option<u16>,
    pub destination: Option<String>,
    pub destination_port: Option<u16>,
    pub protocol: Protocol,
    pub length: u32,
    pub tcp_flags: Option<String>,
    pub server_name: Option<String>,
    pub status: ParseStatus,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct PacketPage {
    pub rows: Vec<PacketRow>,
    /// Pass as `after` to continue. `None` at the end of the file.
    #[ts(type = "number | null")]
    pub next: Option<u64>,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct PacketDetail {
    pub row: PacketRow,
    pub captured_len: u32,
    pub link_type: String,
    pub layers: Vec<Layer>,
    pub problem: Option<String>,
    /// Captured bytes as hexadecimal digits, limited to the first 64 KiB.
    pub hex: String,
}

const MAX_HEX: usize = 64 * 1024;

pub struct Capture {
    path: PathBuf,
    identity: (u64, Option<SystemTime>),
    checkpoints: Vec<reader::Checkpoint>,
    pub analysis: Analysis,
}

fn identity(file: &File) -> std::io::Result<(u64, Option<SystemTime>)> {
    let m = file.metadata()?;
    Ok((m.len(), m.modified().ok()))
}

fn millis(ns: i64) -> f64 {
    ns as f64 / 1e6
}

fn row(number: u64, r: &Record, s: sentinel_protocols::Summary) -> PacketRow {
    PacketRow {
        number,
        time_ms: r.time_ns.map(millis),
        source: s.source.map(|a| a.to_string()),
        source_port: s.source_port,
        destination: s.destination.map(|a| a.to_string()),
        destination_port: s.destination_port,
        protocol: s.protocol,
        length: r.original_len,
        tcp_flags: s.tcp_flags.map(tcp_flag_names),
        server_name: s.server_name,
        status: s.status,
    }
}

impl Capture {
    /// Reads the whole file once. `progress` returns `false` to cancel.
    ///
    /// Damage in the middle of a file is not an error: the result covers
    /// everything before it and says what happened.
    pub fn open(path: &Path, mut progress: impl FnMut(Progress) -> bool) -> Result<Self> {
        let file = File::open(path)?;
        let identity = identity(&file)?;
        let mut reader = Reader::new(BufReader::with_capacity(1 << 18, file))?;
        let mut stats = stats::Stats::default();
        let mut checkpoints = vec![];
        let mut data = vec![];
        let mut reported = 0;
        let problem = loop {
            if stats.packets.is_multiple_of(CHECKPOINT_EVERY) {
                checkpoints.push(reader.checkpoint());
            }
            match reader.next(&mut data) {
                Ok(Some(r)) => {
                    let summary = summarize(r.link, &data, r.original_len);
                    stats.add(&r, data.len() as u32, &summary);
                }
                Ok(None) => break None,
                Err(PcapError::Io(e)) => return Err(e.into()),
                Err(e) => {
                    let n = stats.packets;
                    break Some(format!("Reading stopped after packet {n}: {e}."));
                }
            }
            if reader.position() - reported >= PROGRESS_EVERY {
                reported = reader.position();
                let now = Progress {
                    bytes_read: reported,
                    file_size: identity.0,
                    packets: stats.packets,
                };
                if !progress(now) {
                    return Err(Error::Cancelled);
                }
            }
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let format = match reader.format() {
            Format::Pcap => "PCAP",
            Format::Pcapng => "PCAPNG",
        };
        Ok(Self {
            path: path.to_owned(),
            identity,
            checkpoints,
            analysis: stats.finish(name.into_owned(), identity.0, format.into(), problem),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the file positioned before packet `after + 1`.
    fn reader_after(&self, after: u64) -> Result<Reader<BufReader<File>>> {
        let file = File::open(&self.path)?;
        if identity(&file)? != self.identity {
            return Err(Error::Changed);
        }
        let index = usize::try_from(after / CHECKPOINT_EVERY).unwrap_or(usize::MAX);
        let checkpoint = self
            .checkpoints
            .get(index)
            .ok_or(Error::NoPacket(after + 1))?;
        let mut reader = Reader::resume(BufReader::with_capacity(1 << 16, file), checkpoint)?;
        let mut data = vec![];
        for _ in 0..after % CHECKPOINT_EVERY {
            reader.next(&mut data)?.ok_or(Error::NoPacket(after + 1))?;
        }
        Ok(reader)
    }

    /// Returns matching packets after the given packet number.
    pub fn page(&self, filter: &Matcher, after: u64) -> Result<PacketPage> {
        // The count excludes anything behind a damaged spot.
        let total = self.analysis.packets;
        let mut rows = vec![];
        if after >= total {
            return Ok(PacketPage { rows, next: None });
        }
        let mut reader = self.reader_after(after)?;
        let mut data = vec![];
        let mut number = after;
        while number < total && rows.len() < PAGE && number - after < SCAN_LIMIT {
            let Some(r) = reader.next(&mut data)? else {
                break;
            };
            number += 1;
            let s = summarize(r.link, &data, r.original_len);
            if filter.matches(&s, r.original_len) {
                rows.push(row(number, &r, s));
            }
        }
        Ok(PacketPage {
            rows,
            next: (number < total).then_some(number),
        })
    }

    pub fn packet(&self, number: u64) -> Result<PacketDetail> {
        if number == 0 || number > self.analysis.packets {
            return Err(Error::NoPacket(number));
        }
        let mut data = vec![];
        let r = self
            .reader_after(number - 1)?
            .next(&mut data)?
            .ok_or(Error::NoPacket(number))?;
        let d = dissect(r.link, &data, r.original_len);
        let mut hex = String::with_capacity(data.len().min(MAX_HEX) * 2);
        for b in data.iter().take(MAX_HEX) {
            for digit in [b >> 4, b & 15] {
                hex.push(char::from(b"0123456789abcdef"[usize::from(digit)]));
            }
        }
        Ok(PacketDetail {
            row: row(number, &r, d.summary),
            captured_len: data.len() as u32,
            link_type: r.link.name(),
            layers: d.layers,
            problem: d.problem,
            hex,
        })
    }

    /// Writes matching packets to a new PCAP file and returns their number.
    ///
    /// The result appears under `to` only once it is complete.
    pub fn export(&self, filter: &Matcher, to: &Path) -> Result<u64> {
        let same = |p: &Path| p.canonicalize().ok();
        if to.exists() && same(to) == same(&self.path) {
            return Err(Error::Invalid(
                "the export cannot replace the file being analysed".into(),
            ));
        }
        let mut partial = to.as_os_str().to_owned();
        partial.push(".part");
        let partial = PathBuf::from(partial);
        let result = self
            .write_matches(filter, &partial)
            .and_then(|n| Ok(std::fs::rename(&partial, to).map(|()| n)?));
        if result.is_err() {
            let _ = std::fs::remove_file(&partial);
        }
        result
    }

    fn write_matches(&self, filter: &Matcher, to: &Path) -> Result<u64> {
        let mut out = BufWriter::new(File::create(to)?);
        let mut link: Option<LinkType> = None;
        let mut count = 0;
        let mut reader = self.reader_after(0)?;
        let mut data = vec![];
        for _ in 0..self.analysis.packets {
            let Some(r) = reader.next(&mut data)? else {
                break;
            };
            if !filter.matches(&summarize(r.link, &data, r.original_len), r.original_len) {
                continue;
            }
            match link {
                None => {
                    // Nanosecond PCAP 2.4, little-endian, with tcpdump's limit.
                    out.write_all(&0xa1b2_3c4d_u32.to_le_bytes())?;
                    out.write_all(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
                    out.write_all(&(1u32 << 20).to_le_bytes())?;
                    out.write_all(&r.link.0.to_le_bytes())?;
                    link = Some(r.link);
                }
                Some(l) if l != r.link => {
                    return Err(Error::Invalid(
                        "the selection mixes link types, which one PCAP file cannot hold; narrow the filter"
                            .into(),
                    ));
                }
                Some(_) => {}
            }
            let time = r.time_ns.unwrap_or(0);
            let seconds = u32::try_from(time.div_euclid(1_000_000_000)).map_err(|_| {
                Error::Invalid("a packet time is outside the range PCAP can store".into())
            })?;
            let nanos = time.rem_euclid(1_000_000_000) as u32;
            for v in [seconds, nanos, data.len() as u32, r.original_len] {
                out.write_all(&v.to_le_bytes())?;
            }
            out.write_all(&data)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::Invalid("no packet matches the filter".into()));
        }
        out.flush()?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::tests::{enhanced, interface, section};

    /// Ethernet, IPv4 and UDP from host `n % 10` to 10.0.0.200.
    fn udp(n: u64) -> Vec<u8> {
        let mut p = vec![2; 12];
        p.extend([8, 0, 0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0]);
        p.extend([10, 0, 0, (n % 10) as u8, 10, 0, 0, 200]);
        p.extend([0x10, 0, 0x20, 0, 0, 12, 0, 0, 1, 2, 3, 4]);
        p
    }

    fn file(count: u64) -> (tempfile::TempDir, PathBuf) {
        let mut f = section();
        f.extend(interface(1, &[]));
        for n in 0..count {
            f.extend(enhanced(0, n * 1000, &udp(n), 46));
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.pcapng");
        std::fs::write(&path, f).unwrap();
        (dir, path)
    }

    fn filter(address: &str) -> Matcher {
        PacketFilter {
            address: address.into(),
            ..Default::default()
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn analyses_pages_and_details_agree() {
        let (_dir, path) = file(5000);
        let c = Capture::open(&path, |_| true).unwrap();
        let a = &c.analysis;
        assert_eq!(
            (a.packets, a.bytes, a.problem.as_ref()),
            (5000, 230_000, None)
        );
        assert_eq!(a.conversation_count, 10);
        assert_eq!(a.conversations[0].packets_a, 500);

        let mut seen = vec![];
        let mut after = 0;
        loop {
            let page = c.page(&filter("10.0.0.3"), after).unwrap();
            seen.extend(page.rows);
            match page.next {
                Some(n) => after = n,
                None => break,
            }
        }
        assert_eq!(seen.len(), 500);
        assert!(seen.iter().all(|r| r.number % 10 == 4));
        for r in [&seen[0], &seen[250], &seen[499]] {
            assert_eq!(&c.packet(r.number).unwrap().row, r);
        }
        assert!(matches!(c.packet(5001), Err(Error::NoPacket(_))));
        assert!(matches!(c.packet(0), Err(Error::NoPacket(_))));
    }

    #[test]
    fn export_contains_only_matches_and_leaves_the_original_alone() {
        let (dir, path) = file(100);
        let before = std::fs::read(&path).unwrap();
        let c = Capture::open(&path, |_| true).unwrap();
        let to = dir.path().join("out.pcap");
        assert_eq!(c.export(&filter("10.0.0.3"), &to).unwrap(), 10);
        let e = Capture::open(&to, |_| true).unwrap();
        assert_eq!(
            (e.analysis.packets, e.analysis.format.as_str()),
            (10, "PCAP")
        );
        let (first, original) = (e.packet(1).unwrap(), c.packet(4).unwrap());
        assert_eq!(first.hex, original.hex);
        assert_eq!(first.row.time_ms, original.row.time_ms);

        assert!(matches!(
            c.export(&filter(""), &path),
            Err(Error::Invalid(_))
        ));
        assert!(c.export(&filter("9.9.9.9"), &to).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // The failed export kept the earlier result and left nothing behind.
        assert!(Capture::open(&to, |_| true).is_ok());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_damaged_file_yields_what_came_before() {
        let (_dir, path) = file(50);
        let mut data = std::fs::read(&path).unwrap();
        data.truncate(data.len() - 30);
        std::fs::write(&path, data).unwrap();
        let c = Capture::open(&path, |_| true).unwrap();
        assert_eq!(c.analysis.packets, 49);
        assert!(c.analysis.problem.as_ref().unwrap().contains("packet 49"));
        assert_eq!(c.page(&filter(""), 0).unwrap().rows.len(), 49);
        assert_eq!(
            c.export(&filter(""), &path.with_extension("out")).unwrap(),
            49
        );
    }

    #[test]
    fn a_changed_file_is_noticed() {
        let (_dir, path) = file(10);
        let c = Capture::open(&path, |_| true).unwrap();
        std::fs::write(&path, b"something else").unwrap();
        assert!(matches!(c.packet(1), Err(Error::Changed)));
    }

    #[test]
    fn analysis_can_be_cancelled() {
        let (_dir, path) = file(PROGRESS_EVERY / 64);
        assert!(matches!(
            Capture::open(&path, |_| false),
            Err(Error::Cancelled)
        ));
    }
}
