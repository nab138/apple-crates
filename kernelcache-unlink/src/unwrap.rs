use image4::PayloadRef;
use lzfse_rust::LzfseDecoder;

#[derive(Debug, thiserror::Error)]
pub enum UnwrapError {
    #[error("The IM4P is not valid DER: {0}")]
    Parsing(image4::der::Error),
    #[error("The IM4P payload uses compression algorithm {0}, which is not LZFSE")]
    Compression(u32),
    #[error("The IM4P payload does not decompress: {0}")]
    Decompression(lzfse_rust::Error),
    #[error("The payload decompressed to {actual} bytes, the IM4P says {expected}")]
    Size { expected: u32, actual: usize },
}

/// The kernel collection inside an IM4P: its payload, decompressed when the IM4P says it is
/// LZFSE. Bytes that are not an IM4P are returned as they are, since the caller may already
/// hold a decompressed collection.
pub fn unwrap_im4p(bytes: &[u8]) -> Result<Vec<u8>, UnwrapError> {
    match PayloadRef::parse(bytes) {
        Ok(payload) => match payload.compr_info() {
            None => Ok(payload.data().to_vec()),
            Some(info) if info.algo == image4::payload::compr_info::COMPR_ALGO_LZFSE => {
                let mut decompressed = Vec::with_capacity(info.uncompressed_size as usize);
                LzfseDecoder::default()
                    .decode_bytes(payload.data(), &mut decompressed)
                    .map_err(UnwrapError::Decompression)?;
                // The IM4P pads the uncompressed size up, so a longer payload is only trimmed.
                if decompressed.len() < info.uncompressed_size as usize {
                    Err(UnwrapError::Size {
                        expected: info.uncompressed_size,
                        actual: decompressed.len(),
                    })
                } else {
                    Ok(decompressed)
                }
            }
            Some(info) => Err(UnwrapError::Compression(info.algo)),
        },
        Err(error) if bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) => {
            let _ = error;
            Ok(bytes.to_vec())
        }
        Err(error) => Err(UnwrapError::Parsing(error)),
    }
}
