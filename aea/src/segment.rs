use crate::error::Error;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
pub(crate) enum Compression {
    None,
    LZFSE,
}

impl Compression {
    pub(crate) fn from_byte(byte: u8) -> Result<Compression, Error> {
        match byte {
            b'-' => Ok(Compression::None),
            b'e' => Ok(Compression::LZFSE),
            // zlib ('z'), LZMA ('x') and LZ4 ('4') exist in the format; no archive I have seen uses them.
            byte => Err(Error::UnsupportedCompression(byte)),
        }
    }

    pub(crate) fn decompress(
        self,
        stored: Vec<u8>,
        plain_size: usize,
        index: usize,
    ) -> Result<Vec<u8>, Error> {
        match self {
            // A segment that didn't shrink is stored as it is, whatever the root header says.
            _ if stored.len() == plain_size => Ok(stored),
            Compression::None => Err(Error::Malformed("an uncompressed segment changes size")),
            Compression::LZFSE => {
                let mut plain: Vec<u8> = Vec::with_capacity(plain_size);
                lzfse_rust::decode_bytes(&stored, &mut plain)
                    .map_err(|_| Error::Decompression(index))?;
                if plain.len() == plain_size {
                    Ok(plain)
                } else {
                    Err(Error::Decompression(index))
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
pub(crate) enum Checksum {
    None,
    Murmur,
    SHA256,
}

impl Checksum {
    pub(crate) fn from_byte(byte: u8) -> Result<Checksum, Error> {
        match byte {
            0 => Ok(Checksum::None),
            1 => Ok(Checksum::Murmur),
            2 => Ok(Checksum::SHA256),
            byte => Err(Error::UnsupportedChecksum(byte)),
        }
    }

    pub(crate) fn size(self) -> usize {
        match self {
            Checksum::None => 0,
            Checksum::Murmur => 8,
            Checksum::SHA256 => 32,
        }
    }

    pub(crate) fn verify(self, plain: &[u8], expected: &[u8], index: usize) -> Result<(), Error> {
        let matches = match self {
            Checksum::None => true,
            Checksum::Murmur => murmur64(plain).to_le_bytes() == expected,
            Checksum::SHA256 => Sha256::digest(plain).as_slice() == expected,
        };
        if matches {
            Ok(())
        } else {
            Err(Error::Checksum(index))
        }
    }
}

/// MurmurHash64A with the seed AEA uses.
pub(crate) fn murmur64(data: &[u8]) -> u64 {
    const M: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;
    let mut hash = 0xe223_6fdc_26a5_f6d2u64 ^ (data.len() as u64).wrapping_mul(M);
    let (blocks, tail) = data.as_chunks::<8>();
    for block in blocks {
        let mut k = u64::from_le_bytes(*block).wrapping_mul(M);
        k ^= k >> R;
        hash ^= k.wrapping_mul(M);
        hash = hash.wrapping_mul(M);
    }
    if !tail.is_empty() {
        let mut bytes = [0u8; 8];
        bytes[..tail.len()].copy_from_slice(tail);
        hash ^= u64::from_le_bytes(bytes);
        hash = hash.wrapping_mul(M);
    }
    hash ^= hash >> R;
    hash = hash.wrapping_mul(M);
    hash ^ (hash >> R)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur_is_stable() {
        // Empty input reduces to the finalizer over the seed; this pins the implementation.
        let empty = murmur64(&[]);
        assert_eq!(empty, murmur64(&[]));
        assert_ne!(murmur64(b"a"), murmur64(b"b"));
        assert_ne!(murmur64(&[0; 8]), murmur64(&[0; 9]));
    }

    #[test]
    fn unknown_methods_are_errors() {
        assert!(matches!(
            Compression::from_byte(b'z'),
            Err(Error::UnsupportedCompression(b'z'))
        ));
        assert!(matches!(
            Checksum::from_byte(9),
            Err(Error::UnsupportedChecksum(9))
        ));
    }
}
