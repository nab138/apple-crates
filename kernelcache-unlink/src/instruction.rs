// Derived from vphone-cli's KDKInstruction.swift, ARM64Inst.swift and ARM64Encoder.swift (MIT,
// Lakr233): the raw predicates of the pinned arm64-cgo scanner, and the few encoders the export
// needs.

pub(crate) fn rd(word: u32) -> u32 {
    word & 0x1f
}

pub(crate) fn rn(word: u32) -> u32 {
    (word >> 5) & 0x1f
}

pub(crate) fn rm(word: u32) -> u32 {
    (word >> 16) & 0x1f
}

pub(crate) fn is_adrp(word: u32) -> bool {
    word & 0x9f00_0000 == 0x9000_0000
}

pub(crate) fn is_bl(word: u32) -> bool {
    word >> 26 == 0b100101
}

/// B or BL: bit 31 is the link bit and stays free.
pub(crate) fn is_b_or_bl(word: u32) -> bool {
    word & 0x7c00_0000 == 0x1400_0000
}

fn sign(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

pub(crate) fn adrp(word: u32, pc: u64) -> u64 {
    let immediate = u64::from((word >> 29) & 3) | u64::from((word >> 5) & 0x7ffff) << 2;
    (pc & !0xfff).wrapping_add((sign(immediate, 21) << 12) as u64)
}

pub(crate) fn branch(word: u32, pc: u64) -> Option<u64> {
    let delta = if is_b_or_bl(word) {
        sign(u64::from(word & 0x03ff_ffff) << 2, 28)
    } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        sign(u64::from((word >> 5) & 0x7ffff) << 2, 21)
    } else if word & 0x7e00_0000 == 0x3600_0000 {
        sign(u64::from((word >> 5) & 0x3fff) << 2, 16)
    } else {
        return None;
    };
    Some(pc.wrapping_add(delta as u64))
}

pub(crate) fn ret(word: u32) -> bool {
    word & 0xffff_fc1f == 0xd65f_0000 || word == 0xd65f_0bff || word == 0xd65f_0fff
}

pub(crate) fn brk(word: u32) -> bool {
    word & 0xffe0_001f == 0xd420_0000
}

pub(crate) fn br(word: u32) -> bool {
    word & 0xffff_fc1f == 0xd61f_0000
}

pub(crate) fn blr(word: u32) -> bool {
    word & 0xffff_fc1f == 0xd63f_0000
}

pub(crate) fn b(word: u32) -> bool {
    word & 0xfc00_0000 == 0x1400_0000
}

pub(crate) fn auth_jump(word: u32) -> bool {
    word & 0xfeff_f000 == 0xd61f_0000 && !br(word)
}

pub(crate) fn auth_call(word: u32) -> bool {
    word & 0xfeff_f000 == 0xd63f_0000 && !blr(word)
}

pub(crate) fn linear(word: u32) -> bool {
    branch(word, 0).is_none() && !blr(word) && !br(word) && word & 0xffff_fc1f != 0xd65f_0000
}

pub(crate) fn add(word: u32) -> bool {
    word & 0xff00_0000 == 0x9100_0000 || word & 0xff20_0000 == 0x8b00_0000
}

pub(crate) fn store(word: u32) -> bool {
    word & 0xffc0_0000 == 0xf800_0000 || word & 0xffc0_0000 == 0xf900_0000
}

pub(crate) fn store_pair(word: u32) -> bool {
    word & 0xfe00_0000 == 0xa800_0000 && word & 0x0040_0000 == 0
}

pub(crate) fn writes(word: u32, register: u32) -> bool {
    let rt = rd(word);
    let base = rn(word);
    let rt2 = (word >> 10) & 31;
    if word & 0x0a00_0000 == 0x0800_0000 {
        let simd = word & 0x0400_0000 != 0;
        if word & 0x3a00_0000 == 0x2800_0000 {
            let load = word & 0x0040_0000 != 0;
            let mode = (word >> 23) & 3;
            ((mode == 1 || mode == 3) && base == register)
                || (load && !simd && (rt == register || rt2 == register))
        } else if word & 0x3b00_0000 == 0x1800_0000 {
            !simd && rt == register
        } else if word & 0x3b00_0000 == 0x3900_0000 {
            !simd && (word >> 22) & 3 != 0 && rt == register
        } else if word & 0x3b20_0000 == 0x3800_0000 {
            let mode = (word >> 10) & 3;
            ((mode == 1 || mode == 3) && base == register)
                || (!simd && (word >> 22) & 3 != 0 && rt == register)
        } else if word & 0x3b20_0c00 == 0x3820_0800 {
            !simd && (word >> 22) & 3 != 0 && rt == register
        } else {
            rt == register || rm(word) == register
        }
    } else if word & 0x0e00_0000 == 0x0e00_0000 {
        if word & 0x5f20_fc00 == 0x1e20_0000 {
            rt == register
        } else if word & 0xbfe0_8400 == 0x0e00_0400 {
            let immediate = (word >> 11) & 15;
            word & 0x2000_0000 == 0 && (immediate == 5 || immediate == 7) && rt == register
        } else {
            false
        }
    } else {
        rt == register
    }
}

/// ADRP `rd` at `pc` addressing the page of `target`, if it is within ±4 GiB.
pub(crate) fn encode_adrp(rd: u32, pc: u64, target: u64) -> Option<u32> {
    let page_delta = (target & !0xfff).wrapping_sub(pc & !0xfff) as i64;
    let immediate = page_delta >> 12;
    if (-(1 << 20)..(1 << 20)).contains(&immediate) {
        let immediate = (immediate as i32 as u32) & 0x1f_ffff;
        Some(
            (1 << 31)
                | ((immediate & 3) << 29)
                | (0b10000 << 24)
                | (((immediate >> 2) & 0x7ffff) << 5)
                | (rd & 0x1f),
        )
    } else {
        None
    }
}

pub(crate) fn encode_add_immediate(rd: u32, rn: u32, immediate: u32) -> Option<u32> {
    (immediate < 4096).then_some(
        (1 << 31) | (0b0010001 << 24) | (immediate << 10) | ((rn & 0x1f) << 5) | (rd & 0x1f),
    )
}

/// LDR Xt, [Xn, #offset]; register 31 is SP, the offset is scaled by eight.
pub(crate) fn encode_ldr_x(rt: u32, rn: u32, offset: u32) -> Option<u32> {
    (rt < 32 && rn < 32 && offset.is_multiple_of(8) && offset / 8 < 4096)
        .then_some(0xf940_0000 | ((offset / 8) << 10) | (rn << 5) | rt)
}

pub(crate) fn encode_braa(rn: u32, rm: u32) -> Option<u32> {
    (rn < 31 && rm < 32).then_some(0xd71f_0800 | (rn << 5) | rm)
}

fn encode_branch_immediate(base: u32, delta: i64) -> Option<u32> {
    let immediate = delta >> 2;
    (delta & 3 == 0 && (-(1 << 25)..(1 << 25)).contains(&immediate))
        .then_some(base | ((immediate as i32 as u32) & 0x03ff_ffff))
}

pub(crate) fn encode_b(delta: i64) -> Option<u32> {
    encode_branch_immediate(0x1400_0000, delta)
}

pub(crate) fn encode_bl(delta: i64) -> Option<u32> {
    encode_branch_immediate(0x9400_0000, delta)
}

/// Scale of the unsigned imm12 load/store family, including SIMD Q loads, and of ADD immediate.
fn page_offset_scale(word: u32) -> Option<u32> {
    if word & 0x3b00_0000 == 0x3900_0000 {
        let size = word >> 30;
        if size == 0 && word & 0x0480_0000 == 0x0480_0000 {
            Some(16)
        } else {
            Some(1 << size)
        }
    } else if word & 0xffc0_0000 == 0x9100_0000 {
        Some(1)
    } else {
        None
    }
}

pub(crate) fn decode_page_offset(word: u32) -> Option<u32> {
    page_offset_scale(word).map(|scale| ((word >> 10) & 0xfff) * scale)
}

/// The same truncation of low alignment bits as the cache export's OFF12 fixup.
pub(crate) fn retarget_page_offset(word: u32, offset: u32) -> Option<u32> {
    page_offset_scale(word)
        .filter(|_| offset < 4096)
        .map(|scale| (word & 0xffc0_03ff) | ((offset / scale) << 10))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branches_round_trip() {
        let word = encode_bl(0x1000).unwrap();
        assert!(is_bl(word));
        assert_eq!(branch(word, 0x4000), Some(0x5000));
        assert_eq!(branch(encode_b(-8).unwrap(), 0x4000), Some(0x3ff8));
        assert_eq!(encode_b(2), None);
        assert_eq!(encode_b(1 << 27), None);
    }

    #[test]
    fn adrp_round_trips_at_high_kernel_addresses() {
        let pc = 0xffff_fe00_0700_4120;
        let target = 0xffff_fe00_0712_3456;
        let word = encode_adrp(5, pc, target).unwrap();
        assert!(is_adrp(word));
        assert_eq!(rd(word), 5);
        assert_eq!(adrp(word, pc), target & !0xfff);
    }

    #[test]
    fn braa_matches_clang() {
        assert_eq!(encode_braa(16, 17), Some(0xd71f_0a11));
        assert_eq!(encode_braa(0, 1), Some(0xd71f_0801));
        assert_eq!(encode_braa(30, 31), Some(0xd71f_0bdf));
        assert_eq!(encode_braa(31, 0), None);
    }

    #[test]
    fn auth_stub_words_match_the_reference_encoding() {
        // adrp x17, #0; add x17, x17, #0x10; ldr x16, [x17]; braa x16, x17
        assert_eq!(encode_adrp(17, 0x1000, 0x1010), Some(0x9000_0011));
        assert_eq!(encode_add_immediate(17, 17, 0x10), Some(0x9100_4231));
        assert_eq!(encode_ldr_x(16, 17, 0), Some(0xf940_0230));
    }

    #[test]
    fn page_offsets_scale_with_the_access_size() {
        // ldr x0, [x1, #0x18]
        let load = 0xf940_0c20;
        assert_eq!(decode_page_offset(load), Some(0x18));
        assert_eq!(retarget_page_offset(load, 0x28), Some(0xf940_1420));
        // add x0, x1, #0x18
        assert_eq!(decode_page_offset(0x9100_6020), Some(0x18));
        assert_eq!(decode_page_offset(0xd503_201f), None);
    }

    #[test]
    fn returns_and_calls_are_not_linear() {
        assert!(ret(0xd65f_03c0));
        assert!(!linear(0xd65f_03c0));
        assert!(!linear(encode_bl(8).unwrap()));
        assert!(linear(0x9100_6020));
        assert!(blr(0xd63f_0100));
        assert!(auth_call(0xd73f_0800));
    }
}
