use std::{collections::HashMap, io::Read};

use sentinel_core::MacAddr;

#[derive(Debug, thiserror::Error)]
pub enum OuiError {
    #[error("the file is not valid CSV: {0}")]
    Csv(#[from] csv::Error),
    #[error(
        "the file has no 'Assignment' and 'Organization Name' columns; use oui.csv, mam.csv or oui36.csv from the IEEE"
    )]
    MissingColumns,
    #[error("the file contains no usable entries")]
    Empty,
}

/// Vendor prefixes from the IEEE registration authority's CSV files.
///
/// SENTINEL does not bundle or download this data: the user imports it.
#[derive(Debug, Default, Clone)]
pub struct OuiDatabase {
    /// Keyed by (prefix length in bits, prefix value).
    entries: HashMap<(u8, u64), String>,
}

impl OuiDatabase {
    /// Reads an IEEE CSV file. Rows with an unusable assignment are skipped.
    pub fn read(source: impl Read) -> Result<Self, OuiError> {
        let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(source);
        let headers = reader.byte_headers()?.clone();
        let column = |name: &[u8]| headers.iter().position(|h| h.trim_ascii() == name);
        let (Some(prefix), Some(vendor)) = (column(b"Assignment"), column(b"Organization Name"))
        else {
            return Err(OuiError::MissingColumns);
        };
        let mut entries = HashMap::new();
        for row in reader.byte_records() {
            let row = row?;
            let text = |i: usize| row.get(i).map(|f| String::from_utf8_lossy(f.trim_ascii()));
            let (Some(p), Some(v)) = (text(prefix), text(vendor)) else {
                continue;
            };
            // 24-, 28- and 36-bit assignments are 6, 7 and 9 hex digits.
            if !matches!(p.len(), 6 | 7 | 9) || v.is_empty() {
                continue;
            }
            if let Ok(value) = u64::from_str_radix(&p, 16) {
                entries.insert((p.len() as u8 * 4, value), v.into_owned());
            }
        }
        if entries.is_empty() {
            return Err(OuiError::Empty);
        }
        Ok(Self { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Finds the registered owner of the longest matching prefix.
    ///
    /// Returns `None` for locally administered addresses, whose prefix does
    /// not belong to a manufacturer.
    pub fn lookup(&self, mac: MacAddr) -> Option<&str> {
        if mac.is_locally_administered() || !mac.is_unicast_device() {
            return None;
        }
        let value = mac.0.iter().fold(0u64, |v, b| v << 8 | u64::from(*b));
        [36u8, 28, 24]
            .iter()
            .find_map(|bits| self.entries.get(&(*bits, value >> (48 - bits))))
            .map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "Registry,Assignment,Organization Name,Organization Address\n\
        MA-L,00AABB,\"Example, Inc.\",Somewhere\n\
        MA-M,00AABBC,Smaller Block,Somewhere\n\
        MA-L,xyz,Broken,Somewhere\n\
        MA-L,02AABB,Local,Somewhere\n";

    #[test]
    fn longest_prefix_wins() {
        let db = OuiDatabase::read(CSV.as_bytes()).unwrap();
        assert_eq!(db.len(), 3);
        assert_eq!(
            db.lookup("00:aa:bb:00:00:01".parse().unwrap()),
            Some("Example, Inc.")
        );
        assert_eq!(
            db.lookup("00:aa:bb:c0:00:01".parse().unwrap()),
            Some("Smaller Block")
        );
        assert_eq!(db.lookup("00:aa:bc:00:00:01".parse().unwrap()), None);
    }

    #[test]
    fn randomised_addresses_never_get_a_vendor() {
        let db = OuiDatabase::read(CSV.as_bytes()).unwrap();
        assert_eq!(db.lookup("02:aa:bb:00:00:01".parse().unwrap()), None);
    }

    #[test]
    fn rejects_other_files() {
        assert!(matches!(
            OuiDatabase::read("a,b\n1,2\n".as_bytes()),
            Err(OuiError::MissingColumns)
        ));
        assert!(matches!(
            OuiDatabase::read("Assignment,Organization Name\n".as_bytes()),
            Err(OuiError::Empty)
        ));
    }
}
