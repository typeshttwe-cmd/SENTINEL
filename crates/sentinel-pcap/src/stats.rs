//! Statistics with a fixed upper size, whatever the capture contains.

use std::collections::{BTreeMap, HashMap};

use sentinel_protocols::{LinkType, ParseStatus, Protocol, Summary};
use serde::Serialize;
use ts_rs::TS;

use crate::{Analysis, FlowKey, Record, millis};

const MAX_FLOWS: usize = 100_000;
const SHOWN_FLOWS: usize = 500;
const MAX_BUCKETS: usize = 512;
const FIRST_BUCKET_NS: i64 = 1_000_000;
const MAX_LINK_TYPES: usize = 16;

/// Upper limits of the size classes; the last class is open.
const SIZES: [u32; 6] = [64, 128, 256, 512, 1024, 1518];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ProtocolCount {
    pub protocol: Protocol,
    #[ts(type = "number")]
    pub packets: u64,
    #[ts(type = "number")]
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct SizeCount {
    pub label: String,
    #[ts(type = "number")]
    pub packets: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct TimePoint {
    pub at_ms: f64,
    #[ts(type = "number")]
    pub packets: u64,
    #[ts(type = "number")]
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct Conversation {
    pub key: FlowKey,
    pub protocol: Protocol,
    pub server_name: Option<String>,
    /// Sent by side A, which sent the first packet seen.
    #[ts(type = "number")]
    pub packets_a: u64,
    #[ts(type = "number")]
    pub bytes_a: u64,
    #[ts(type = "number")]
    pub packets_b: u64,
    #[ts(type = "number")]
    pub bytes_b: u64,
    pub first_ms: Option<f64>,
    pub duration_ms: Option<f64>,
}

#[derive(Default)]
struct Flow {
    protocol: Protocol,
    server_name: Option<String>,
    /// Packets and bytes from A and from B.
    sent: [(u64, u64); 2],
    times: Option<(i64, i64)>,
}

#[derive(Default)]
pub struct Stats {
    pub packets: u64,
    bytes: u64,
    cut: u64,
    malformed: u64,
    links: Vec<LinkType>,
    protocols: BTreeMap<Protocol, (u64, u64)>,
    sizes: [u64; SIZES.len() + 1],
    times: Option<(i64, i64)>,
    timeline: Timeline,
    flows: HashMap<FlowKey, Flow>,
    untracked: u64,
}

fn widen(range: &mut Option<(i64, i64)>, t: i64) {
    *range = Some(range.map_or((t, t), |(a, b)| (a.min(t), b.max(t))));
}

impl Stats {
    pub fn add(&mut self, r: &Record, captured: u32, s: &Summary) {
        let len = u64::from(r.original_len);
        self.packets += 1;
        self.bytes += len;
        self.cut += u64::from(captured < r.original_len);
        self.malformed += u64::from(s.status == ParseStatus::Malformed);
        if !self.links.contains(&r.link) && self.links.len() < MAX_LINK_TYPES {
            self.links.push(r.link);
        }
        let p = self.protocols.entry(s.protocol).or_default();
        *p = (p.0 + 1, p.1 + len);
        let class = SIZES.iter().position(|max| r.original_len <= *max);
        self.sizes[class.unwrap_or(SIZES.len())] += 1;
        if let Some(t) = r.time_ns {
            widen(&mut self.times, t);
            self.timeline.add(t, len);
        }
        if let Some(key) = FlowKey::of(s) {
            self.add_flow(key, r, len, s);
        }
    }

    fn add_flow(&mut self, key: FlowKey, r: &Record, len: u64, s: &Summary) {
        let reversed = key.reversed();
        let (key, side) = if self.flows.contains_key(&reversed) && key != reversed {
            (reversed, 1)
        } else {
            (key, 0)
        };
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&key) {
            self.untracked += 1;
            return;
        }
        let flow = self.flows.entry(key).or_default();
        // TCP < UDP < DNS and so on: the most specific protocol seen wins.
        flow.protocol = flow.protocol.max(s.protocol);
        if flow.server_name.is_none() {
            flow.server_name.clone_from(&s.server_name);
        }
        flow.sent[side].0 += 1;
        flow.sent[side].1 += len;
        if let Some(t) = r.time_ns {
            widen(&mut flow.times, t);
        }
    }

    pub fn finish(
        self,
        file_name: String,
        file_size: u64,
        format: String,
        problem: Option<String>,
    ) -> Analysis {
        let conversation_count = self.flows.len() as u64;
        let mut flows: Vec<_> = self.flows.into_iter().collect();
        flows.sort_by_key(|(_, f)| std::cmp::Reverse(f.sent[0].1 + f.sent[1].1));
        flows.truncate(SHOWN_FLOWS);
        let mut protocols: Vec<_> = self
            .protocols
            .into_iter()
            .map(|(protocol, (packets, bytes))| ProtocolCount {
                protocol,
                packets,
                bytes,
            })
            .collect();
        protocols.sort_by_key(|p| std::cmp::Reverse(p.bytes));
        let sizes = self
            .sizes
            .iter()
            .enumerate()
            .map(|(i, packets)| SizeCount {
                label: match (i.checked_sub(1).map(|j| SIZES[j] + 1), SIZES.get(i)) {
                    (None, Some(max)) => format!("up to {max}"),
                    (Some(min), Some(max)) => format!("{min}–{max}"),
                    (min, None) => format!("{} and more", min.unwrap_or(0)),
                },
                packets: *packets,
            })
            .collect();
        Analysis {
            file_name,
            file_size,
            format,
            link_types: self.links.iter().map(|l| l.name()).collect(),
            packets: self.packets,
            bytes: self.bytes,
            cut_packets: self.cut,
            malformed: self.malformed,
            first_ms: self.times.map(|t| millis(t.0)),
            last_ms: self.times.map(|t| millis(t.1)),
            protocols,
            sizes,
            timeline_bucket_ms: millis(self.timeline.width),
            timeline: self.timeline.points(),
            conversations: flows
                .into_iter()
                .map(|(key, f)| Conversation {
                    key,
                    protocol: f.protocol,
                    server_name: f.server_name,
                    packets_a: f.sent[0].0,
                    bytes_a: f.sent[0].1,
                    packets_b: f.sent[1].0,
                    bytes_b: f.sent[1].1,
                    first_ms: f.times.map(|t| millis(t.0)),
                    duration_ms: f.times.map(|t| millis(t.1.saturating_sub(t.0))),
                })
                .collect(),
            conversation_count,
            untracked_packets: self.untracked,
            problem,
        }
    }
}

/// Counts per time bucket. When the buckets no longer fit, their width doubles
/// and neighbours merge, so any time span uses the same memory.
struct Timeline {
    width: i64,
    /// Keyed by bucket number, which may be negative.
    buckets: BTreeMap<i64, (u64, u64)>,
}

impl Default for Timeline {
    fn default() -> Self {
        Self {
            width: FIRST_BUCKET_NS,
            buckets: BTreeMap::new(),
        }
    }
}

impl Timeline {
    fn add(&mut self, t: i64, bytes: u64) {
        let b = self.buckets.entry(t.div_euclid(self.width)).or_default();
        *b = (b.0 + 1, b.1 + bytes);
        while self.span() > MAX_BUCKETS as i128 {
            self.width = self.width.saturating_mul(2);
            let old = std::mem::take(&mut self.buckets);
            for (k, (packets, bytes)) in old {
                let b = self.buckets.entry(k.div_euclid(2)).or_default();
                *b = (b.0 + packets, b.1 + bytes);
            }
        }
    }

    fn span(&self) -> i128 {
        match (
            self.buckets.first_key_value(),
            self.buckets.last_key_value(),
        ) {
            (Some((a, _)), Some((b, _))) => i128::from(*b) - i128::from(*a) + 1,
            _ => 0,
        }
    }

    /// All buckets including empty ones: in a capture, silence is a fact.
    fn points(&self) -> Vec<TimePoint> {
        let (Some((first, _)), Some((last, _))) = (
            self.buckets.first_key_value(),
            self.buckets.last_key_value(),
        ) else {
            return vec![];
        };
        (*first..=*last)
            .map(|k| {
                let (packets, bytes) = self.buckets.get(&k).copied().unwrap_or_default();
                TimePoint {
                    at_ms: millis(k.saturating_mul(self.width)),
                    packets,
                    bytes,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_protocols::Transport;

    #[test]
    fn timeline_stays_bounded_and_keeps_every_packet() {
        let mut t = Timeline::default();
        let day = 86_400_000_000_000;
        for i in 0..10_000 {
            t.add(i * day / 100, 10);
        }
        t.add(i64::MIN, 1);
        t.add(i64::MAX, 1);
        let points = t.points();
        assert!(points.len() <= MAX_BUCKETS);
        assert_eq!(points.iter().map(|p| p.packets).sum::<u64>(), 10_002);
    }

    fn packet(from: u16, to: u16, protocol: Protocol) -> Summary {
        Summary {
            source: Some([10, 0, 0, u8::from(from > to)].into()),
            destination: Some([10, 0, 0, u8::from(to > from)].into()),
            source_port: Some(from),
            destination_port: Some(to),
            transport: Some(Transport::Tcp),
            protocol,
            ..Default::default()
        }
    }

    #[test]
    fn both_directions_form_one_conversation() {
        let mut s = Stats::default();
        let r = |t| Record {
            time_ns: Some(t),
            original_len: 100,
            link: LinkType::ETHERNET,
        };
        s.add(&r(1_000_000), 60, &packet(5000, 443, Protocol::Tcp));
        s.add(&r(3_000_000), 100, &packet(443, 5000, Protocol::Tls));
        s.add(&r(2_000_000), 100, &packet(5000, 443, Protocol::Tcp));
        let a = s.finish("x".into(), 0, "PCAP".into(), None);
        assert_eq!((a.conversation_count, a.cut_packets), (1, 1));
        let c = &a.conversations[0];
        assert_eq!((c.packets_a, c.packets_b, c.key.a_port), (2, 1, 5000));
        assert_eq!((c.protocol, c.duration_ms), (Protocol::Tls, Some(2.0)));
        assert_eq!(a.sizes.iter().map(|s| s.packets).sum::<u64>(), 3);
        assert_eq!(a.sizes[1].label, "65–128");
        assert_eq!(a.sizes[6].label, "1519 and more");
    }
}
