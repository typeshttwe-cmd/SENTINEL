use crate::{Field, Layer, Summary};

/// Why a parser stopped before the end of the packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// Not enough bytes for the named part.
    Short(&'static str),
    Invalid(&'static str),
    Unsupported(String),
}

pub type Parse<T = ()> = Result<T, Stop>;

/// A slice that knows its position in the packet. All access is checked.
#[derive(Debug, Clone, Copy)]
pub struct Bytes<'a> {
    data: &'a [u8],
    start: usize,
}

impl<'a> Bytes<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, start: 0 }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn start(&self) -> usize {
        self.start
    }

    pub fn all(&self) -> &'a [u8] {
        self.data
    }

    pub fn get(&self, at: usize, len: usize, what: &'static str) -> Parse<&'a [u8]> {
        at.checked_add(len)
            .and_then(|end| self.data.get(at..end))
            .ok_or(Stop::Short(what))
    }

    pub fn array<const N: usize>(&self, at: usize, what: &'static str) -> Parse<[u8; N]> {
        self.get(at, N, what)?
            .try_into()
            .map_err(|_| Stop::Short(what))
    }

    pub fn u8(&self, at: usize, what: &'static str) -> Parse<u8> {
        Ok(self.array::<1>(at, what)?[0])
    }

    pub fn u16(&self, at: usize, what: &'static str) -> Parse<u16> {
        Ok(u16::from_be_bytes(self.array(at, what)?))
    }

    pub fn u32(&self, at: usize, what: &'static str) -> Parse<u32> {
        Ok(u32::from_be_bytes(self.array(at, what)?))
    }

    /// Everything from `at` on; empty if `at` is past the end.
    pub fn from(&self, at: usize) -> Self {
        let at = at.min(self.data.len());
        Self {
            data: &self.data[at..],
            start: self.start + at,
        }
    }

    /// The first `len` bytes, or fewer if there are not as many.
    pub fn up_to(&self, len: usize) -> Self {
        Self {
            data: &self.data[..len.min(self.data.len())],
            start: self.start,
        }
    }
}

/// Collects results. Text is only produced when `detailed` is set.
pub struct Out {
    pub summary: Summary,
    pub layers: Vec<Layer>,
    detailed: bool,
}

impl Out {
    pub fn new(detailed: bool) -> Self {
        Self {
            summary: Summary::default(),
            layers: vec![],
            detailed,
        }
    }

    /// Starts a layer covering the first `len` bytes of `at`.
    pub fn layer(&mut self, name: &str, at: &Bytes, len: usize) {
        if self.detailed {
            self.layers.push(Layer {
                name: name.to_owned(),
                start: at.start() as u32,
                len: len.min(at.len()) as u32,
                fields: vec![],
            });
        }
    }

    /// Adds a field to the current layer. `start` is relative to `at`.
    pub fn field<V: ToString>(
        &mut self,
        at: &Bytes,
        start: usize,
        len: usize,
        name: &str,
        value: impl FnOnce() -> V,
    ) {
        if !self.detailed {
            return;
        }
        if let Some(layer) = self.layers.last_mut() {
            layer.fields.push(Field {
                name: name.to_owned(),
                value: value().to_string(),
                start: (at.start() + start) as u32,
                len: len as u32,
            });
        }
    }
}
