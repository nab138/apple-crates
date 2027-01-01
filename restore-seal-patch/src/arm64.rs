// Just enough arm64 decoding to re-find apfs_sealvolume's hash-type field the way vphone-cli does:
// recognise ADRP, ADD (immediate), and 64-bit LDP/STP. This is a byte-exact port of the decoding
// vphone's RestoreRamDiskSealPatcher relies on (VPhonePatchKit's ARM64Disassembler, MIT), reduced to
// the four instruction forms the locator pattern uses. Each decoder returns None for anything else,
// so a misread never produces a false positive.

/// ADRP Xd, <page>: the page address it forms, given the instruction's own address.
pub(crate) struct Adrp {
    pub rd: u8,
    pub page: u64,
}

/// ADD Xd, Xn, #imm (immediate form).
pub(crate) struct AddImm {
    pub rd: u8,
    pub rn: u8,
    pub imm: u64,
}

/// A 64-bit LDP/STP: whether it loads, and its base register.
pub(crate) struct PairMem {
    pub is_load: bool,
    pub base: u8,
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

pub(crate) fn adrp(word: u32, address: u64) -> Option<Adrp> {
    if word & 0x9F00_0000 != 0x9000_0000 {
        return None;
    }
    let immlo = u64::from((word >> 29) & 0x3);
    let immhi = u64::from((word >> 5) & 0x7FFFF);
    let pages = sign_extend((immhi << 2) | immlo, 21);
    let page = (address & !0xFFF).wrapping_add((pages << 12) as u64);
    Some(Adrp {
        rd: (word & 0x1F) as u8,
        page,
    })
}

pub(crate) fn add_imm(word: u32) -> Option<AddImm> {
    if word & 0xFF80_0000 != 0x9100_0000 {
        return None;
    }
    let imm12 = u64::from((word >> 10) & 0xFFF);
    let imm = if (word >> 22) & 1 == 1 {
        imm12 << 12
    } else {
        imm12
    };
    Some(AddImm {
        rd: (word & 0x1F) as u8,
        rn: ((word >> 5) & 0x1F) as u8,
        imm,
    })
}

pub(crate) fn pair_mem(word: u32) -> Option<PairMem> {
    // opc=10 (64-bit GP when V=0, 128-bit SIMD Q when V=1), bits[29:27]=101, bit[25]=0,
    // bits[24:23] in {01, 10, 11} (post-index, signed offset, pre-index; excludes LDNP/STNP).
    if word & 0xFA00_0000 != 0xA800_0000 || (word >> 23) & 0x3 == 0 {
        return None;
    }
    Some(PairMem {
        is_load: (word >> 22) & 1 == 1,
        base: ((word >> 5) & 0x1F) as u8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_adrp_x8() {
        // adrp x8, +0x3000 at pc 0  ->  pages = 3
        let word = 0x9000_0000 | (3u32 << 29) | 8;
        let decoded = adrp(word, 0).unwrap();
        assert_eq!(decoded.rd, 8);
        assert_eq!(decoded.page, 0x3000);
    }

    #[test]
    fn adrp_resolves_against_its_address() {
        let word = 0x9000_0000 | (3u32 << 29) | 8;
        // At pc 0x8000 the page base is (0x8000 & !0xFFF) + 0x3000 = 0xB000.
        assert_eq!(adrp(word, 0x8000).unwrap().page, 0xB000);
    }

    #[test]
    fn decodes_add_immediate() {
        let word = 0x9100_0000 | (0x24u32 << 10) | (8 << 5) | 8; // add x8, x8, #0x24
        let decoded = add_imm(word).unwrap();
        assert_eq!((decoded.rd, decoded.rn, decoded.imm), (8, 8, 0x24));
    }

    #[test]
    fn decodes_ldp_and_stp_base() {
        let ldp = 0xA800_0000 | (0b010 << 23) | (1 << 22) | (8 << 5); // ldp .., [x8]
        let decoded = pair_mem(ldp).unwrap();
        assert!(decoded.is_load);
        assert_eq!(decoded.base, 8);

        let stp = 0xA800_0000 | (0b010 << 23) | (20 << 5); // stp .., [x20]
        let decoded = pair_mem(stp).unwrap();
        assert!(!decoded.is_load);
        assert_eq!(decoded.base, 20);

        let ldp_q = pair_mem(0xAD40_0100).unwrap(); // ldp q, q, [x8]
        assert!(ldp_q.is_load);
        assert_eq!(ldp_q.base, 8);

        let stp_q = pair_mem(0xAD00_0280).unwrap(); // stp q, q, [x20]
        assert!(!stp_q.is_load);
        assert_eq!(stp_q.base, 20);
    }

    #[test]
    fn rejects_unrelated_words() {
        assert!(adrp(0xD503_201F, 0).is_none()); // nop
        assert!(add_imm(0xD503_201F).is_none());
        assert!(pair_mem(0xD503_201F).is_none());
        assert!(pair_mem(0xA840_0100).is_none()); // ldnp
    }
}
