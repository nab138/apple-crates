/// The attestation-log leaf format (big-endian, length-prefixed), found inside `ChangeLogNodeV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ATLeaf {
    pub version: u8,
    /// An `ATLogDataType` value; kept raw since the log may add types.
    pub data_type: u8,
    pub description: Vec<u8>,
    pub hash: Vec<u8>,
    pub expiry_ms: u64,
    pub extensions: Vec<ATLeafExtension>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ATLeafExtension {
    pub kind: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum ATLeafError {
    #[error("The attestation leaf is truncated at its {0}")]
    Truncated(&'static str),
}

struct Cursor<'lt> {
    bytes: &'lt [u8],
}

impl<'lt> Cursor<'lt> {
    fn take(&mut self, length: usize, field: &'static str) -> Result<&'lt [u8], ATLeafError> {
        match self.bytes.split_at_checked(length) {
            Some((head, tail)) => {
                self.bytes = tail;
                Ok(head)
            }
            None => Err(ATLeafError::Truncated(field)),
        }
    }

    fn u8(&mut self, field: &'static str) -> Result<u8, ATLeafError> {
        Ok(self.take(1, field)?[0])
    }

    fn u16(&mut self, field: &'static str) -> Result<u16, ATLeafError> {
        let bytes: [u8; 2] = self
            .take(2, field)?
            .try_into()
            .map_err(|_| ATLeafError::Truncated(field))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u64(&mut self, field: &'static str) -> Result<u64, ATLeafError> {
        let bytes: [u8; 8] = self
            .take(8, field)?
            .try_into()
            .map_err(|_| ATLeafError::Truncated(field))?;
        Ok(u64::from_be_bytes(bytes))
    }
}

impl ATLeaf {
    /// Parses a leaf mutation.
    pub fn from_bytes(bytes: &[u8]) -> Result<ATLeaf, ATLeafError> {
        let mut cursor = Cursor { bytes };

        let version = cursor.u8("version")?;
        let data_type = cursor.u8("type")?;
        let description_length = cursor.u8("description size")?;
        let description = cursor
            .take(description_length.into(), "description")?
            .to_vec();
        let hash_length = cursor.u8("hash size")?;
        let hash = cursor.take(hash_length.into(), "hash")?.to_vec();
        let expiry_ms = cursor.u64("expiry")?;
        let extensions_length = cursor.u16("extensions size")?;
        let mut extensions_cursor = Cursor {
            bytes: cursor.take(extensions_length.into(), "extensions")?,
        };

        let mut extensions: Vec<ATLeafExtension> = Vec::new();
        while !extensions_cursor.bytes.is_empty() {
            let kind = extensions_cursor.u8("extension type")?;
            let length = extensions_cursor.u16("extension size")?;
            let data = extensions_cursor
                .take(length.into(), "extension data")?
                .to_vec();
            extensions.push(ATLeafExtension { kind, data });
        }

        Ok(ATLeaf {
            version,
            data_type,
            description,
            hash,
            expiry_ms,
            extensions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_leaf() {
        let mut bytes: Vec<u8> = vec![1, 1, 2, b'h', b'i', 3, 9, 9, 9];
        bytes.extend_from_slice(&1_000u64.to_be_bytes());
        bytes.extend_from_slice(&[0, 6, 2, 0, 3, 7, 8, 9]);

        let leaf = ATLeaf::from_bytes(&bytes).unwrap();

        assert_eq!(leaf.description, b"hi");
        assert_eq!(leaf.hash, [9, 9, 9]);
        assert_eq!(leaf.expiry_ms, 1_000);
        assert_eq!(
            leaf.extensions,
            [ATLeafExtension {
                kind: 2,
                data: vec![7, 8, 9]
            }]
        );
    }

    #[test]
    fn rejects_every_truncation() {
        let mut bytes: Vec<u8> = vec![1, 1, 0, 1, 9];
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&[0, 0]);
        assert!(ATLeaf::from_bytes(&bytes).is_ok());

        for length in 0..bytes.len() {
            assert!(
                ATLeaf::from_bytes(&bytes[..length]).is_err(),
                "{length} bytes"
            );
        }
    }
}
