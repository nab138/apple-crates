// APFS Fletcher-64. Every on-disk object (obj_phys) carries an 8-byte checksum at its head, computed
// over the rest of the object. This matches `apfsprogs`' routine: fold little-endian 32-bit words,
// then derive the two check words. Data blocks (file extents) are NOT checksummed — only metadata
// objects are — so an in-place file-data overwrite needs none of this. It is here for the one case
// where a metadata object is touched, and because verifying object checksums while reading catches a
// corrupt image early.

const MOD: u64 = 0xFFFF_FFFF;

/// Fletcher-64 over `data`, which is the object's bytes *after* its 8-byte checksum field.
pub fn fletcher64(data: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    // Trailing bytes that do not fill a 32-bit word are ignored; APFS objects are 4-byte aligned.
    for word in data.chunks_exact(4) {
        let value = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as u64;
        sum1 = (sum1 + value) % MOD;
        sum2 = (sum2 + sum1) % MOD;
    }
    let check1 = MOD - ((sum1 + sum2) % MOD);
    let check2 = MOD - ((sum1 + check1) % MOD);
    (check2 << 32) | check1
}

/// Whether `block`'s stored checksum matches its contents.
pub fn verify_object(block: &[u8]) -> bool {
    block.len() >= 8 && {
        let stored = u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]);
        stored == fletcher64(&block[8..])
    }
}

/// Recompute and write `block`'s checksum after its contents changed. A no-op on a buffer too short
/// to hold the 8-byte field.
pub fn seal_object(block: &mut [u8]) {
    if block.len() >= 8 {
        let checksum = fletcher64(&block[8..]);
        block[0..8].copy_from_slice(&checksum.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_verify_round_trips() {
        let mut block = vec![0u8; 4096];
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = (i * 7 + 3) as u8;
        }
        assert!(
            !verify_object(&block),
            "an arbitrary buffer should not already verify"
        );
        seal_object(&mut block);
        assert!(verify_object(&block));
    }

    #[test]
    fn checksum_is_sensitive_to_every_region() {
        let mut block = vec![0u8; 512];
        seal_object(&mut block);
        assert!(verify_object(&block));
        // Flip a byte in the body: the stored checksum must no longer match.
        block[200] ^= 0x01;
        assert!(!verify_object(&block));
        // Reseal fixes it again.
        seal_object(&mut block);
        assert!(verify_object(&block));
    }

    #[test]
    fn checksum_covers_the_tail_word() {
        let mut a = vec![0u8; 64];
        seal_object(&mut a);
        let mut b = a.clone();
        b[63] ^= 0xFF;
        assert!(!verify_object(&b));
    }
}
