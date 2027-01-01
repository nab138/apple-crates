use crate::error::Error;
use crate::source::{ReadAt, read_exact_at};

const MAGIC: &[u8; 4] = b"AEA1";
const MAX_AUTH_DATA: usize = 16 * 1024 * 1024;

/// The archive's prologue: its profile and the authentication data stored in the clear.
///
/// Everything a caller needs to obtain the archive's key is here, without a key.
#[derive(Clone, Debug)]
pub struct Header {
    /// The word as stored: the profile in the low 24 bits, the scrypt strength above it.
    pub profile_word: u32,
    /// The key/value records in file order. Values are bytes, not text.
    pub auth_data: Vec<(String, Vec<u8>)>,
    pub(crate) auth_data_bytes: Vec<u8>,
}

impl Header {
    /// Reads the prologue: `AEA1`, a u32 profile word, a u32 size and that many bytes of records.
    pub fn read<S: ReadAt + ?Sized>(source: &S) -> Result<Header, Error> {
        let mut prologue = [0u8; 12];
        read_exact_at(source, 0, &mut prologue)?;
        if &prologue[..4] != MAGIC {
            return Err(Error::NotAEA);
        }
        let profile_word = u32::from_le_bytes([prologue[4], prologue[5], prologue[6], prologue[7]]);
        let size = u32::from_le_bytes([prologue[8], prologue[9], prologue[10], prologue[11]]);
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size > MAX_AUTH_DATA {
            return Err(Error::Malformed(
                "the authentication data is implausibly large",
            ));
        }
        let mut auth_data_bytes = vec![0u8; size];
        read_exact_at(source, 12, &mut auth_data_bytes)?;
        let auth_data = parse_records(&auth_data_bytes);
        Ok(Header {
            profile_word,
            auth_data,
            auth_data_bytes,
        })
    }

    /// The profile number: 1 is the symmetric-key, unsigned profile of every IPSW `.dmg.aea`.
    pub fn profile(&self) -> u32 {
        self.profile_word & 0x00ff_ffff
    }

    /// The value of the record called `name`.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.auth_data
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_slice())
    }

    /// `com.apple.wkms.url`: the key service the archive was made for.
    pub fn wkms_url(&self) -> Option<&str> {
        self.get("com.apple.wkms.url")
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// `com.apple.wkms.fcs-key-url`: where the one-time private key is served.
    pub fn fcs_key_url(&self) -> Option<&str> {
        self.get("com.apple.wkms.fcs-key-url")
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// The offset of the 32-byte main salt, where the encrypted part starts.
    pub(crate) fn body_offset(&self) -> u64 {
        12 + self.auth_data_bytes.len() as u64
    }
}

// Each record is a u32 length that counts its own four bytes, then a NUL-separated key and value.
// A record that doesn't fit ends the list: that's a damaged prologue, and the HMAC over the raw
// bytes will say so when the archive is opened.
fn parse_records(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut records: Vec<(String, Vec<u8>)> = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= bytes.len() {
        let length = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if length <= 4 || length > bytes.len() - offset {
            break;
        }
        let record = &bytes[offset + 4..offset + length];
        if let Some(separator) = record.iter().position(|&byte| byte == 0) {
            records.push((
                String::from_utf8_lossy(&record[..separator]).into_owned(),
                record[separator + 1..].to_vec(),
            ));
        }
        offset += length;
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn prologue(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (key, value) in records {
            let length = 4 + key.len() + 1 + value.len();
            body.extend((length as u32).to_le_bytes());
            body.extend(key.as_bytes());
            body.push(0);
            body.extend(*value);
        }
        let mut out = b"AEA1".to_vec();
        out.extend(1u32.to_le_bytes());
        out.extend((body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn reads_records() {
        let bytes = prologue(&[("com.apple.wkms.url", b"https://example.test"), ("x", b"")]);
        let header = Header::read(&bytes).expect("a valid prologue");
        assert_eq!(header.profile(), 1);
        assert_eq!(header.wkms_url(), Some("https://example.test"));
        assert_eq!(header.get("x"), Some(&b""[..]));
        assert_eq!(header.get("y"), None);
    }

    #[test]
    fn rejects_other_files() {
        assert!(matches!(
            Header::read(&b"PK\x03\x04 and more bytes"[..]),
            Err(Error::NotAEA)
        ));
        assert!(matches!(Header::read(&b"AEA1"[..]), Err(Error::Truncated)));
    }
}
