// Ports VPhonePatchKit/ARM64/ARM64Inst.swift: raw UInt32 decoding for the hot pattern scanners.
//
// These read fields and test opcodes straight off a little-endian instruction word, so the kernel
// patchers can scan megabytes of __TEXT_EXEC without paying a disassembler's per-instruction cost.
// Every mask/value is the ISA encoding; when a decoded `Instruction` is in hand, prefer its typed
// operands. These are the single source of truth for the opcode masks.

/// Rd / Rt — destination (or transfer) register, bits [4:0].
pub fn rd(word: u32) -> u32 {
    word & 0x1F
}

/// Rn — first source / base register, bits [9:5].
pub fn rn(word: u32) -> u32 {
    (word >> 5) & 0x1F
}

/// Rm — second source register, bits [20:16].
pub fn rm(word: u32) -> u32 {
    (word >> 16) & 0x1F
}

/// MOVZ/MOVN/MOVK 16-bit immediate, bits [20:5].
pub fn mov_imm16(word: u32) -> u32 {
    (word >> 5) & 0xFFFF
}

/// Unsigned 12-bit immediate of an ADD/SUB (immediate), bits [21:10].
pub fn add_sub_imm12(word: u32) -> u32 {
    (word >> 10) & 0xFFF
}

/// ADRP (any Rd): op=1, [28:24]=10000.
pub fn is_adrp(word: u32) -> bool {
    (word & 0x9F00_0000) == 0x9000_0000
}

/// LDR Xt, [Xn, #imm] — 64-bit unsigned-offset load, [31:22]=1111100101.
pub fn is_ldr_imm64(word: u32) -> bool {
    (word & 0xFFC0_0000) == 0xF940_0000
}

/// CMP Xn, Xm ≡ SUBS XZR, Xn, Xm (64-bit, shift=0, imm6=0); Rn/Rm free.
pub fn is_cmp_reg64(word: u32) -> bool {
    (word & 0xFFE0_FC1F) == 0xEB00_001F
}

/// SUB Wd, Wn, #imm — 32-bit SUB (immediate), shift=0; [31:22]=0101000100.
pub fn is_sub_imm32(word: u32) -> bool {
    (word & 0xFFC0_0000) == 0x5100_0000
}

/// MOVZ Wd, #imm16 (32-bit, no shift): [31:21]=01010010100.
pub fn is_movz_w(word: u32) -> bool {
    (word & 0xFFE0_0000) == 0x5280_0000
}

/// ORR Wd, Wn, #imm — 32-bit logical-immediate ORR (the other way to materialise a small
/// constant). Rn is free: a caller that means WZR checks `rn(word) == 31` itself. The immediate
/// is not decoded; logical immediates have several legal spellings, so callers confirm the value.
pub fn is_orr_imm_w(word: u32) -> bool {
    (word & 0xFFC0_0000) == 0x3200_0000
}

/// AND Wd, Wn, Wm — 32-bit shifted-register AND (imm6=0; shift type free, harmless at amount 0).
pub fn is_and_reg_w(word: u32) -> bool {
    (word & 0xFF20_FC00) == 0x0A00_0000
}

/// LSR Wd, Wn, #7 ≡ UBFM Wd, Wn, #7, #31 (immr=7, imms=0x1F).
pub fn is_lsr_imm7_w(word: u32) -> bool {
    (word & 0xFFFF_FC00) == 0x5307_7C00
}

/// BL — branch with link, [31:26]=100101.
pub fn is_bl(word: u32) -> bool {
    word >> 26 == 0b10_0101
}

/// B or BL — unconditional branch (immediate), [30:26]=00101. Bit 31 (the link bit) is free.
pub fn is_b_or_bl(word: u32) -> bool {
    (word & 0x7C00_0000) == 0x1400_0000
}

/// B.EQ — conditional branch, [31:24]=0x54, bit4=0, cond=0000.
pub fn is_beq(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x5400_0000
}

/// CBZ Wn (sf=0): top byte 0x34.
pub fn is_cbz_w(word: u32) -> bool {
    (word & 0xFF00_0000) == 0x3400_0000
}

/// CBNZ Wn (sf=0): top byte 0x35.
pub fn is_cbnz_w(word: u32) -> bool {
    (word & 0xFF00_0000) == 0x3500_0000
}

/// CBZ or CBNZ Wn.
pub fn is_cbz_or_cbnz_w(word: u32) -> bool {
    is_cbz_w(word) || is_cbnz_w(word)
}

/// CBZ Xn (sf=1): top byte 0xB4.
pub fn is_cbz_x(word: u32) -> bool {
    (word & 0xFF00_0000) == 0xB400_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_accessors_and_opcode_predicates() {
        // adrp x8, .. ; add x0, x8, #0x20 ; movz w8, #0xa ; bl .. ; cbnz w0, ..
        assert!(is_adrp(0xB000_0008));
        assert_eq!(rd(0xB000_0008), 8);
        assert!(is_movz_w(0x5280_0148));
        assert_eq!(mov_imm16(0x5280_0148), 0xA);
        assert_eq!(add_sub_imm12(0x9100_8100), 0x20);
        assert!(is_bl(0x9400_0001) && is_b_or_bl(0x9400_0001) && is_b_or_bl(0x1400_0001));
        assert!(!is_bl(0x1400_0001));
        assert!(is_cbnz_w(0x3500_0000) && is_cbz_or_cbnz_w(0x3400_0000));
        assert!(is_cbz_x(0xB400_0042) && !is_cbz_w(0xB400_0042));
        assert!(is_cmp_reg64(0xEB00_001F) && is_ldr_imm64(0xF940_0000));
    }
}
