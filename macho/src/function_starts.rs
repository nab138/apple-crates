use crate::bytes::{read_uleb128, write_uleb128};
use crate::error::Result;

/// The addresses `LC_FUNCTION_STARTS` lists: ULEB128 deltas from `base`, ended by a zero.
pub fn read_function_starts(data: &[u8], base: u64) -> Result<Vec<u64>> {
    let mut starts = Vec::new();
    let mut position = 0;
    let mut address = base;
    while position < data.len() {
        let delta = read_uleb128(data, &mut position)?;
        if delta == 0 {
            break;
        }
        address = address.wrapping_add(delta);
        starts.push(address);
    }
    Ok(starts)
}

/// `addresses` as deltas from `base`, with the terminating zero, padded with zeros to a
/// multiple of `alignment` bytes.
pub fn write_function_starts(addresses: &[u64], base: u64, alignment: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut last = base;
    addresses.iter().for_each(|address| {
        write_uleb128(&mut out, address.wrapping_sub(last));
        last = *address;
    });
    out.push(0);
    out.resize(out.len().next_multiple_of(alignment.max(1)), 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_starts_round_trip() {
        let addresses = vec![0x4010, 0x4080, 0x10_0000];
        let encoded = write_function_starts(&addresses, 0x4000, 8);
        assert_eq!(encoded.len() % 8, 0);
        assert_eq!(read_function_starts(&encoded, 0x4000).unwrap(), addresses);
    }

    #[test]
    fn truncated_starts_are_malformed() {
        assert!(read_function_starts(&[0x80], 0).is_err());
    }
}
