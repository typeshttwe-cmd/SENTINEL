use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::Error;

/// A 48-bit IEEE 802 MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Builds an address from a slice, returning `None` unless it is exactly six bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    /// Group bit set: multicast or broadcast, never a single device.
    pub fn is_group(self) -> bool {
        self.0[0] & 1 == 1
    }

    /// Locally administered bit set. Such addresses are assigned by software
    /// (privacy randomisation, virtual machines), so no vendor can be derived.
    pub fn is_locally_administered(self) -> bool {
        self.0[0] & 2 == 2
    }

    /// Whether this can identify one device.
    pub fn is_unicast_device(self) -> bool {
        !self.is_zero() && !self.is_group()
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl FromStr for MacAddr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let invalid = || Error::InvalidInput(format!("'{s}' is not a MAC address"));
        let mut out = [0u8; 6];
        let mut parts = s.split([':', '-']);
        for byte in &mut out {
            let part = parts.next().ok_or_else(invalid)?;
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| invalid())?;
        }
        if parts.next().is_some() {
            return Err(invalid());
        }
        Ok(Self(out))
    }
}

impl From<MacAddr> for String {
    fn from(m: MacAddr) -> Self {
        m.to_string()
    }
}

impl TryFrom<String> for MacAddr {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_both_separators() {
        let m: MacAddr = "00-1A-2b-3c-4D-5e".parse().unwrap();
        assert_eq!(m.to_string(), "00:1a:2b:3c:4d:5e");
        assert_eq!(m.to_string().parse::<MacAddr>().unwrap(), m);
    }

    #[test]
    fn rejects_malformed_text() {
        for s in [
            "",
            "00:11:22:33:44",
            "00:11:22:33:44:55:66",
            "0:1:2:3:4:5",
            "+1:11:22:33:44:55",
            "zz:11:22:33:44:55",
        ] {
            assert!(s.parse::<MacAddr>().is_err(), "{s}");
        }
    }

    #[test]
    fn classifies_address_bits() {
        assert!(MacAddr([0xff; 6]).is_group());
        assert!(MacAddr([1, 0, 0x5e, 0, 0, 1]).is_group());
        assert!(MacAddr([0xda, 1, 2, 3, 4, 5]).is_locally_administered());
        assert!(!MacAddr([0; 6]).is_unicast_device());
        assert!(MacAddr([0x00, 0x1a, 2, 3, 4, 5]).is_unicast_device());
    }
}
