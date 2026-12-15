//! Streaming reader for PCAP and PCAPNG.
//!
//! One packet is held in memory at a time. Every length in the file is checked
//! before anything is allocated for it.

use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

use sentinel_protocols::LinkType;

/// Larger than any packet real capture tools write (tcpdump uses 262,144).
const MAX_PACKET: u32 = 1 << 20;
const MAX_INTERFACES: usize = 4096;
/// Options are only read up to this size; longer blocks are refused.
const MAX_METADATA: u32 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum PcapError {
    #[error("the file could not be read: {0}")]
    Io(#[from] io::Error),
    #[error("this is not a PCAP or PCAPNG file")]
    NotACapture,
    #[error("the file ends in the middle of a record")]
    UnexpectedEnd,
    #[error("the file is damaged: {0}")]
    Corrupt(&'static str),
}

pub type Result<T> = std::result::Result<T, PcapError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pcap,
    Pcapng,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// Nanoseconds since the Unix epoch. Simple PCAPNG packets have no time.
    pub time_ns: Option<i64>,
    pub original_len: u32,
    pub link: LinkType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Interface {
    link: LinkType,
    snap_len: u32,
    /// Timestamp units per second.
    units: u64,
    offset_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Pcap { nanos: bool, link: LinkType },
    Pcapng { interfaces: Arc<Vec<Interface>> },
}

/// A position between two records at which reading can resume.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    position: u64,
    big_endian: bool,
    state: State,
}

pub struct Reader<R> {
    input: R,
    position: u64,
    big_endian: bool,
    state: State,
}

/// Fills `buf`. Returns `false` on a clean end before the first byte.
fn fill(input: &mut impl Read, buf: &mut [u8]) -> Result<bool> {
    let mut done = 0;
    while done < buf.len() {
        match input.read(&mut buf[done..]) {
            Ok(0) if done == 0 => return Ok(false),
            Ok(0) => return Err(PcapError::UnexpectedEnd),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

impl<R: Read + Seek> Reader<R> {
    /// Reads the file header. `input` must be at the start of the file.
    pub fn new(mut input: R) -> Result<Self> {
        let mut magic = [0; 4];
        match fill(&mut input, &mut magic) {
            Ok(true) => {}
            Ok(false) | Err(PcapError::UnexpectedEnd) => return Err(PcapError::NotACapture),
            Err(e) => return Err(e),
        }
        let (big_endian, nanos) = match magic {
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                // The section header is an ordinary block; read it as one.
                input.seek(SeekFrom::Start(0))?;
                return Ok(Self {
                    input,
                    position: 0,
                    big_endian: false,
                    state: State::Pcapng {
                        interfaces: Arc::default(),
                    },
                });
            }
            _ => return Err(PcapError::NotACapture),
        };
        let mut reader = Self {
            input,
            position: 4,
            big_endian,
            state: State::Pcap {
                nanos,
                link: LinkType::NULL,
            },
        };
        let header: [u8; 20] = reader.array()?.ok_or(PcapError::UnexpectedEnd)?;
        if reader.u16(&header, 0) != 2 {
            return Err(PcapError::Corrupt("unknown PCAP version"));
        }
        // The upper bits of this field carry checksum information.
        let link = LinkType(reader.u32(&header, 16) & 0x0fff_ffff);
        reader.state = State::Pcap { nanos, link };
        Ok(reader)
    }

    pub fn resume(mut input: R, at: &Checkpoint) -> Result<Self> {
        input.seek(SeekFrom::Start(at.position))?;
        Ok(Self {
            input,
            position: at.position,
            big_endian: at.big_endian,
            state: at.state.clone(),
        })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            position: self.position,
            big_endian: self.big_endian,
            state: self.state.clone(),
        }
    }

    pub fn format(&self) -> Format {
        match self.state {
            State::Pcap { .. } => Format::Pcap,
            State::Pcapng { .. } => Format::Pcapng,
        }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// Reads the next packet into `data`. Returns `None` at the end.
    pub fn next(&mut self, data: &mut Vec<u8>) -> Result<Option<Record>> {
        match self.state.clone() {
            State::Pcap { nanos, link } => self.next_pcap(data, nanos, link),
            State::Pcapng { .. } => self.next_pcapng(data),
        }
    }

    fn next_pcap(
        &mut self,
        data: &mut Vec<u8>,
        nanos: bool,
        link: LinkType,
    ) -> Result<Option<Record>> {
        let Some(h) = self.array::<16>()? else {
            return Ok(None);
        };
        let (seconds, fraction) = (self.u32(&h, 0), self.u32(&h, 4));
        let (captured, original_len) = (self.u32(&h, 8), self.u32(&h, 12));
        self.body(data, captured)?;
        let fraction = i64::from(fraction) * if nanos { 1 } else { 1000 };
        Ok(Some(Record {
            time_ns: Some(i64::from(seconds) * 1_000_000_000 + fraction),
            original_len: original_len.max(captured),
            link,
        }))
    }

    fn next_pcapng(&mut self, data: &mut Vec<u8>) -> Result<Option<Record>> {
        loop {
            let Some(head) = self.array::<8>()? else {
                return Ok(None);
            };
            if head[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                self.section(&head)?;
                continue;
            }
            let (kind, total) = (self.u32(&head, 0), self.u32(&head, 4));
            if total < 12 || !total.is_multiple_of(4) {
                return Err(PcapError::Corrupt("a block has an impossible length"));
            }
            let body = total - 12;
            let found = match kind {
                1 => {
                    self.interface(data, body)?;
                    None
                }
                3 => Some(self.simple_packet(data, body)?),
                6 => Some(self.enhanced_packet(data, body)?),
                _ => {
                    self.skip(body.into())?;
                    None
                }
            };
            let end: [u8; 4] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
            if self.u32(&end, 0) != total {
                return Err(PcapError::Corrupt("the two lengths of a block differ"));
            }
            if found.is_some() {
                return Ok(found);
            }
        }
    }

    /// Starts a new section, which may change the byte order and forgets all
    /// interfaces.
    fn section(&mut self, head: &[u8; 8]) -> Result<()> {
        let order: [u8; 4] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
        self.big_endian = match order {
            [0x1a, 0x2b, 0x3c, 0x4d] => true,
            [0x4d, 0x3c, 0x2b, 0x1a] => false,
            _ => return Err(PcapError::Corrupt("unknown byte order")),
        };
        let total = self.u32(head, 4);
        if total < 28 || !total.is_multiple_of(4) {
            return Err(PcapError::Corrupt(
                "a section header has an impossible length",
            ));
        }
        let version: [u8; 4] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
        if self.u16(&version, 0) != 1 {
            return Err(PcapError::Corrupt("unknown PCAPNG version"));
        }
        self.skip(u64::from(total) - 20)?;
        let end: [u8; 4] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
        if self.u32(&end, 0) != total {
            return Err(PcapError::Corrupt("the two lengths of a block differ"));
        }
        self.state = State::Pcapng {
            interfaces: Arc::default(),
        };
        Ok(())
    }

    fn interface(&mut self, data: &mut Vec<u8>, body: u32) -> Result<()> {
        if !(8..=MAX_METADATA).contains(&body) {
            return Err(PcapError::Corrupt(
                "an interface block has an impossible length",
            ));
        }
        self.body(data, body)?;
        let mut new = Interface {
            link: LinkType(self.u16(data, 0).into()),
            snap_len: self.u32(data, 4),
            units: 1_000_000,
            offset_s: 0,
        };
        let mut at = 8;
        while at + 4 <= data.len() {
            let (code, len) = (self.u16(data, at), usize::from(self.u16(data, at + 2)));
            at += 4;
            let Some(value) = data.get(at..at + len) else {
                return Err(PcapError::Corrupt("an option is longer than its block"));
            };
            match (code, value) {
                (0, _) => break,
                // Resolution: a power of ten, or of two if the top bit is set.
                (9, [r]) => {
                    let (base, power) = if r & 0x80 == 0 {
                        (10, *r)
                    } else {
                        (2, r & 0x7f)
                    };
                    new.units = u64::checked_pow(base, power.into())
                        .ok_or(PcapError::Corrupt("unusable timestamp resolution"))?;
                }
                (14, v) => {
                    if let Ok(v) = <[u8; 8]>::try_from(v) {
                        new.offset_s = if self.big_endian {
                            i64::from_be_bytes(v)
                        } else {
                            i64::from_le_bytes(v)
                        };
                    }
                }
                _ => {}
            }
            at += len.next_multiple_of(4);
        }
        if let State::Pcapng { interfaces } = &mut self.state {
            if interfaces.len() >= MAX_INTERFACES {
                return Err(PcapError::Corrupt("too many interfaces"));
            }
            Arc::make_mut(interfaces).push(new);
        }
        Ok(())
    }

    fn find_interface(&self, index: u32) -> Result<Interface> {
        match &self.state {
            State::Pcapng { interfaces } => interfaces.get(index as usize).copied(),
            State::Pcap { .. } => None,
        }
        .ok_or(PcapError::Corrupt("a packet names an unknown interface"))
    }

    fn enhanced_packet(&mut self, data: &mut Vec<u8>, body: u32) -> Result<Record> {
        const SHORT: PcapError = PcapError::Corrupt("a packet is longer than its block");
        if body < 20 {
            return Err(SHORT);
        }
        let h: [u8; 20] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
        let interface = self.find_interface(self.u32(&h, 0))?;
        let ticks = u64::from(self.u32(&h, 4)) << 32 | u64::from(self.u32(&h, 8));
        let (captured, original) = (self.u32(&h, 12), self.u32(&h, 16));
        let rest = (body - 20).checked_sub(captured).ok_or(SHORT)?;
        self.body(data, captured)?;
        self.skip(rest.into())?;
        let units = i128::from(interface.units);
        let ns = i128::from(ticks) * 1_000_000_000 / units
            + i128::from(interface.offset_s) * 1_000_000_000;
        Ok(Record {
            // A time beyond the year 2262 is nonsense rather than fatal.
            time_ns: i64::try_from(ns).ok(),
            original_len: original.max(captured),
            link: interface.link,
        })
    }

    fn simple_packet(&mut self, data: &mut Vec<u8>, body: u32) -> Result<Record> {
        let h: [u8; 4] = self.array()?.ok_or(PcapError::UnexpectedEnd)?;
        let interface = self.find_interface(0)?;
        let original_len = self.u32(&h, 0);
        let room = body
            .checked_sub(4)
            .ok_or(PcapError::Corrupt("a packet is longer than its block"))?;
        let limit = match interface.snap_len {
            0 => u32::MAX,
            n => n,
        };
        // The block only states the original length; the rest is padding.
        let captured = original_len.min(limit).min(room);
        self.body(data, captured)?;
        self.skip(u64::from(room - captured))?;
        Ok(Record {
            time_ns: None,
            original_len,
            link: interface.link,
        })
    }

    fn body(&mut self, data: &mut Vec<u8>, len: u32) -> Result<()> {
        if len > MAX_PACKET {
            return Err(PcapError::Corrupt("a packet is larger than 1 MiB"));
        }
        data.resize(len as usize, 0);
        if len > 0 && !fill(&mut self.input, data)? {
            return Err(PcapError::UnexpectedEnd);
        }
        self.position += u64::from(len);
        Ok(())
    }

    fn skip(&mut self, len: u64) -> Result<()> {
        // Reading instead of seeking notices a file that ends too early.
        let done = io::copy(&mut self.input.by_ref().take(len), &mut io::sink())?;
        self.position += done;
        if done < len {
            return Err(PcapError::UnexpectedEnd);
        }
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<Option<[u8; N]>> {
        let mut buf = [0; N];
        let found = fill(&mut self.input, &mut buf)?;
        if found {
            self.position += N as u64;
        }
        Ok(found.then_some(buf))
    }

    // Callers pass buffers whose length they have already checked.
    fn u16(&self, b: &[u8], at: usize) -> u16 {
        let v = [b[at], b[at + 1]];
        if self.big_endian {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        }
    }

    fn u32(&self, b: &[u8], at: usize) -> u32 {
        let v = [b[at], b[at + 1], b[at + 2], b[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    /// PCAPNG block in little-endian order.
    pub fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let total = (body.len().next_multiple_of(4) + 12) as u32;
        let mut b = kind.to_le_bytes().to_vec();
        b.extend(total.to_le_bytes());
        b.extend(body);
        b.resize(total as usize - 4, 0);
        b.extend(total.to_le_bytes());
        b
    }

    pub fn section() -> Vec<u8> {
        let mut body = 0x1a2b_3c4d_u32.to_le_bytes().to_vec();
        body.extend([1, 0, 0, 0]);
        body.extend([0xff; 8]);
        block(0x0a0d_0d0a, &body)
    }

    pub fn interface(link: u16, options: &[u8]) -> Vec<u8> {
        let mut body = link.to_le_bytes().to_vec();
        body.extend([0, 0, 0, 0, 4, 0]);
        body.extend(options);
        block(1, &body)
    }

    pub fn enhanced(interface: u32, ticks: u64, data: &[u8], original: u32) -> Vec<u8> {
        let mut body = interface.to_le_bytes().to_vec();
        body.extend(((ticks >> 32) as u32).to_le_bytes());
        body.extend((ticks as u32).to_le_bytes());
        body.extend((data.len() as u32).to_le_bytes());
        body.extend(original.to_le_bytes());
        body.extend(data);
        block(6, &body)
    }

    fn read_all(file: &[u8]) -> (Vec<(Record, Vec<u8>)>, Option<PcapError>) {
        let mut out = vec![];
        let mut reader = match Reader::new(Cursor::new(file)) {
            Ok(r) => r,
            Err(e) => return (out, Some(e)),
        };
        let mut data = vec![];
        loop {
            match reader.next(&mut data) {
                Ok(Some(r)) => out.push((r, data.clone())),
                Ok(None) => return (out, None),
                Err(e) => return (out, Some(e)),
            }
        }
    }

    fn classic(big: bool, nanos: bool) -> Vec<u8> {
        let magic: u32 = if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 };
        let w = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let version = if big { [0, 2, 0, 4] } else { [2, 0, 4, 0] };
        let mut f = w(magic).to_vec();
        f.extend(version);
        for v in [0, 0, 65535, 1, 10, 5, 3, 100] {
            f.extend(w(v));
        }
        f.extend([1, 2, 3]);
        f
    }

    #[test]
    fn reads_all_four_pcap_variants() {
        for (big, nanos, ns) in [
            (false, false, 10_000_005_000),
            (true, false, 10_000_005_000),
            (false, true, 10_000_000_005),
            (true, true, 10_000_000_005),
        ] {
            let (list, e) = read_all(&classic(big, nanos));
            assert!(e.is_none(), "{e:?}");
            assert_eq!(list.len(), 1);
            let (r, data) = &list[0];
            assert_eq!(r.time_ns, Some(ns));
            assert_eq!((r.original_len, r.link), (100, LinkType::ETHERNET));
            assert_eq!(data, &[1, 2, 3]);
        }
    }

    #[test]
    fn reads_pcapng_with_resolution_offset_and_unknown_blocks() {
        let mut f = section();
        // if_tsresol = nanoseconds, if_tsoffset = 1 second.
        f.extend(interface(
            1,
            &[9, 0, 1, 0, 9, 0, 0, 0, 14, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        ));
        f.extend(interface(101, &[]));
        f.extend(block(0x0bad, &[0; 40]));
        f.extend(enhanced(0, 7, &[9; 5], 5));
        f.extend(enhanced(1, 3, &[8; 4], 40));
        let (list, e) = read_all(&f);
        assert!(e.is_none(), "{e:?}");
        assert_eq!(list[0].0.time_ns, Some(1_000_000_007));
        assert_eq!(list[0].1, [9; 5]);
        assert_eq!(list[1].0.time_ns, Some(3_000));
        assert_eq!(
            (list[1].0.link, list[1].0.original_len),
            (LinkType::RAW, 40)
        );
    }

    #[test]
    fn a_new_section_forgets_interfaces() {
        let mut f = section();
        f.extend(interface(1, &[]));
        f.extend(section());
        f.extend(enhanced(0, 0, &[1], 1));
        assert!(matches!(read_all(&f), (l, Some(PcapError::Corrupt(_))) if l.is_empty()));
    }

    #[test]
    fn keeps_packets_before_damage() {
        let mut f = section();
        f.extend(interface(1, &[]));
        f.extend(enhanced(0, 0, &[1; 8], 8));
        let good = f.len();
        f.extend(enhanced(0, 0, &[1; 8], 8));
        let (list, e) = read_all(&f[..good + 20]);
        assert_eq!(list.len(), 1);
        assert!(matches!(e, Some(PcapError::UnexpectedEnd)));
        f[good + 4] = 0xff;
        let (list, e) = read_all(&f);
        assert_eq!(list.len(), 1);
        assert!(matches!(e, Some(PcapError::Corrupt(_))));
    }

    #[test]
    fn huge_lengths_are_refused_without_allocating() {
        let mut f = classic(false, false);
        f[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(read_all(&f), (_, Some(PcapError::Corrupt(_)))));
    }

    #[test]
    fn other_files_are_recognised() {
        for f in [&b""[..], b"PK", b"hello world, this is text"] {
            assert!(matches!(read_all(f), (_, Some(PcapError::NotACapture))));
        }
    }

    #[test]
    fn resumes_from_a_checkpoint() {
        let mut f = section();
        f.extend(interface(1, &[]));
        for i in 0..4 {
            f.extend(enhanced(0, i, &[i as u8; 3], 3));
        }
        let mut r = Reader::new(Cursor::new(&f)).unwrap();
        let mut data = vec![];
        r.next(&mut data).unwrap();
        r.next(&mut data).unwrap();
        let c = r.checkpoint();
        assert_eq!(r.position(), c.position);
        let mut again = Reader::resume(Cursor::new(&f), &c).unwrap();
        again.next(&mut data).unwrap();
        assert_eq!(data, [2; 3]);
    }

    #[test]
    fn random_damage_never_panics() {
        let mut ng = section();
        ng.extend(interface(1, &[9, 0, 1, 0, 9, 0, 0, 0]));
        ng.extend(enhanced(0, 1, &[1; 30], 30));
        ng.extend(block(3, &[4, 0, 0, 0, 1, 2, 3, 4]));
        let files = [ng, classic(false, false), classic(true, true)];
        let mut state = 88_172_645_463_325_252_u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        for _ in 0..50_000 {
            let mut f = files[random() % files.len()].clone();
            for _ in 0..=random() % 4 {
                let at = random() % f.len();
                f[at] = random() as u8;
            }
            f.truncate(random() % (f.len() + 1));
            read_all(&f);
        }
    }
}
