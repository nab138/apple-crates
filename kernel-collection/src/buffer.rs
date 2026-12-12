// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp (the cache buffer).
// Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use byteorder::{ByteOrder, LittleEndian};

/// `value` rounded up to a multiple of `1 << power`.
pub fn align(value: u64, power: u32) -> u64 {
    let mask = (1u64 << power) - 1;
    (value + mask) & !mask
}

/// The whole collection as laid out in memory, indexed by offset from the base address.
pub struct Buffer {
    pub bytes: Vec<u8>,
}

impl Buffer {
    pub fn u32(&self, offset: usize) -> u32 {
        LittleEndian::read_u32(&self.bytes[offset..])
    }

    pub fn u64(&self, offset: usize) -> u64 {
        LittleEndian::read_u64(&self.bytes[offset..])
    }

    pub fn set_u32(&mut self, offset: usize, value: u32) {
        LittleEndian::write_u32(&mut self.bytes[offset..], value);
    }

    pub fn set_u64(&mut self, offset: usize, value: u64) {
        LittleEndian::write_u64(&mut self.bytes[offset..], value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_rounds_up() {
        assert_eq!(align(0, 14), 0);
        assert_eq!(align(1, 14), 0x4000);
        assert_eq!(align(0x4000, 14), 0x4000);
        assert_eq!(align(0x4001, 14), 0x8000);
        assert_eq!(align(5, 0), 5);
    }
}
