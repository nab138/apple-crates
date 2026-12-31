// Ports VPhonePatchKit/ARM64/ARM64Encoder.swift and ARM64EncoderCSSC.swift: the closed set of
// instructions the patchers assemble. This is not a general assembler; add an encoder when a
// patcher needs the instruction, not before. Every field layout is the ARM64 ISA encoding and is
// pinned against keystone upstream, so each `Some([..])` is byte-exact. Each returns four
// little-endian bytes, or `None` when an operand or range is out of bounds (upstream's `Data?`).

use super::encode_u32;

/// ARM64 condition codes, `cond` in bits [15:12] of the conditional family. Only the 14 invertible
/// conditions exist here; AL and NV are each other's inverse and are rejected by CSET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Condition {
    Eq = 0b0000,
    Ne = 0b0001,
    Hs = 0b0010,
    Lo = 0b0011,
    Mi = 0b0100,
    Pl = 0b0101,
    Vs = 0b0110,
    Vc = 0b0111,
    Hi = 0b1000,
    Ls = 0b1001,
    Ge = 0b1010,
    Lt = 0b1011,
    Gt = 0b1100,
    Le = 0b1101,
}

impl Condition {
    pub fn raw(self) -> u32 {
        self as u32
    }

    /// The code the raw field holds, or `None` for AL/NV and anything out of range.
    pub fn from_raw(value: u32) -> Option<Condition> {
        Some(match value {
            0b0000 => Condition::Eq,
            0b0001 => Condition::Ne,
            0b0010 => Condition::Hs,
            0b0011 => Condition::Lo,
            0b0100 => Condition::Mi,
            0b0101 => Condition::Pl,
            0b0110 => Condition::Vs,
            0b0111 => Condition::Vc,
            0b1000 => Condition::Hi,
            0b1001 => Condition::Ls,
            0b1010 => Condition::Ge,
            0b1011 => Condition::Lt,
            0b1100 => Condition::Gt,
            0b1101 => Condition::Le,
            _ => return None,
        })
    }

    /// The condition true exactly when this one is false: AArch64 orders the codes in
    /// complementary pairs, so flipping bit 0 inverts the test.
    pub fn inverted(self) -> Condition {
        // Flipping bit 0 stays inside 0b0000..=0b1101 for every case here.
        Condition::from_raw(self.raw() ^ 1).expect("an invertible condition has an invertible pair")
    }
}

fn reg_ok(reg: u32) -> bool {
    reg < 32
}

/// BR Xn; XZR is not a branch target.
pub fn br(rn: u32) -> Option<[u8; 4]> {
    (rn < 31).then(|| encode_u32(0xD61F_0000 | (rn << 5)))
}

/// LDR Xt, label: signed, word-aligned PC-relative literal within ±1 MiB.
pub fn ldr_x_literal(rt: u32, pc: i64, target: i64) -> Option<[u8; 4]> {
    if !reg_ok(rt) {
        return None;
    }
    let delta = target - pc;
    (delta & 3 == 0 && (-(1 << 20)..(1 << 20)).contains(&delta))
        .then(|| encode_u32(0x5800_0000 | ((((delta >> 2) as u32) & 0x7FFFF) << 5) | rt))
}

/// B (unconditional branch); range ±128 MiB.
pub fn b(pc: i64, target: i64) -> Option<[u8; 4]> {
    branch_imm26(0x1400_0000, pc, target)
}

/// BL (branch with link); range ±128 MiB.
pub fn bl(pc: i64, target: i64) -> Option<[u8; 4]> {
    branch_imm26(0x9400_0000, pc, target)
}

fn branch_imm26(base: u32, pc: i64, target: i64) -> Option<[u8; 4]> {
    let delta = target - pc;
    if delta & 0x3 != 0 {
        return None;
    }
    let imm26 = delta >> 2;
    ((-(1 << 25)..(1 << 25)).contains(&imm26))
        .then(|| encode_u32(base | ((imm26 as u32) & 0x03FF_FFFF)))
}

/// B.cond; the immediate is a signed 19-bit instruction offset (±1 MiB).
pub fn b_cond(pc: i64, target: i64, condition: Condition) -> Option<[u8; 4]> {
    let delta = target - pc;
    if delta & 0x3 != 0 {
        return None;
    }
    let imm19 = delta >> 2;
    ((-(1 << 18)..(1 << 18)).contains(&imm19))
        .then(|| encode_u32(0x5400_0000 | (((imm19 as u32) & 0x7FFFF) << 5) | condition.raw()))
}

/// CBZ/CBNZ for a general register; signed 19-bit instruction offset (±1 MiB).
pub fn compare_branch(
    nonzero: bool,
    register: u32,
    pc: i64,
    target: i64,
    width64: bool,
) -> Option<[u8; 4]> {
    if !reg_ok(register) {
        return None;
    }
    let delta = target - pc;
    if delta & 0x3 != 0 {
        return None;
    }
    let imm19 = delta >> 2;
    if !(-(1 << 18)..(1 << 18)).contains(&imm19) {
        return None;
    }
    let mut insn: u32 = if width64 { 0xB400_0000 } else { 0x3400_0000 };
    if nonzero {
        insn |= 1 << 24;
    }
    insn |= ((imm19 as u32) & 0x7FFFF) << 5;
    insn |= register;
    Some(encode_u32(insn))
}

/// TBZ/TBNZ; target 4-byte aligned, within the signed 14-bit range (±32 KiB).
pub fn test_bit_branch(
    nonzero: bool,
    register: u32,
    bit: u32,
    pc: i64,
    target: i64,
) -> Option<[u8; 4]> {
    if !reg_ok(register) || bit >= 64 {
        return None;
    }
    let delta = target - pc;
    if delta & 0x3 != 0 {
        return None;
    }
    let imm14 = delta >> 2;
    if !(-(1 << 13)..(1 << 13)).contains(&imm14) {
        return None;
    }
    let mut insn: u32 = if nonzero { 0x3700_0000 } else { 0x3600_0000 };
    insn |= (bit & 0x20) << 26;
    insn |= (bit & 0x1F) << 19;
    insn |= ((imm14 as u32) & 0x3FFF) << 5;
    insn |= register & 0x1F;
    Some(encode_u32(insn))
}

/// BRAA Xn, Xm (Xm == 31 means SP). Keystone has no PAC mnemonics; checked against Apple clang.
pub fn braa(rn: u32, rm: u32) -> Option<[u8; 4]> {
    (rn < 31 && reg_ok(rm)).then(|| encode_u32(0xD71F_0800 | (rn << 5) | rm))
}

/// ADRP Xd, page(target), relative to `pc`.
pub fn adrp(rd: u32, pc: u64, target: u64) -> Option<[u8; 4]> {
    let page_delta = (target & !0xFFF).wrapping_sub(pc & !0xFFF) as i64;
    let imm = page_delta >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&imm) {
        return None;
    }
    let imm21 = (imm as u32) & 0x1F_FFFF;
    let immlo = imm21 & 0x3;
    let immhi = (imm21 >> 2) & 0x7FFFF;
    Some(encode_u32(
        (1 << 31) | (immlo << 29) | (0b1_0000 << 24) | (immhi << 5) | (rd & 0x1F),
    ))
}

/// ADD Xd, Xn, #imm12 (64-bit, no shift).
pub fn add_imm12(rd: u32, rn: u32, imm12: u32) -> Option<[u8; 4]> {
    // Base 0x9100_0000: sf=1, [28:24]=10001 (ADD immediate), shift=00.
    (imm12 < 4096).then(|| {
        encode_u32(
            (1 << 31) | (0b001_0001 << 24) | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F),
        )
    })
}

/// SUB Xd, Xn, #imm12; register 31 is SP, flags unchanged.
pub fn sub_imm12(rd: u32, rn: u32, imm12: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && imm12 < 4096)
        .then(|| encode_u32(0xD100_0000 | (imm12 << 10) | (rn << 5) | rd))
}

/// MOVZ Wd, #imm16, LSL #shift (shift 0 or 16).
pub fn movz_w(rd: u32, imm16: u16, shift: u32) -> Option<[u8; 4]> {
    let hw = shift / 16;
    (hw <= 1).then(|| {
        encode_u32((0b0_1010_0101 << 23) | (hw << 21) | (u32::from(imm16) << 5) | (rd & 0x1F))
    })
}

/// MOVK Wd, #imm16, LSL #shift — replace one 16-bit lane.
pub fn movk_w(rd: u32, imm16: u16, shift: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && (shift == 0 || shift == 16))
        .then(|| encode_u32(0x7280_0000 | ((shift / 16) << 21) | (u32::from(imm16) << 5) | rd))
}

/// MOVZ Xd, #imm16, LSL #shift (shift 0/16/32/48).
pub fn movz_x(rd: u32, imm16: u16, shift: u32) -> Option<[u8; 4]> {
    let hw = shift / 16;
    (shift.is_multiple_of(16) && hw <= 3).then(|| {
        encode_u32((0b1_1010_0101 << 23) | (hw << 21) | (u32::from(imm16) << 5) | (rd & 0x1F))
    })
}

/// MOVK Xd, #imm16, LSL #shift (64-bit) — replace one lane, keep the others.
pub fn movk_x(rd: u32, imm16: u16, shift: u32) -> Option<[u8; 4]> {
    if !shift.is_multiple_of(16) {
        return None;
    }
    let hw = shift / 16;
    (hw <= 3).then(|| {
        encode_u32((0b1_1110_0101 << 23) | (hw << 21) | (u32::from(imm16) << 5) | (rd & 0x1F))
    })
}

/// MOV Xd, Xm (ORR Xd, XZR, Xm); `rm == 31` is `mov xd, xzr`. Always encodable.
pub fn mov_x(rd: u32, rm: u32) -> [u8; 4] {
    encode_u32(0xAA00_03E0 | ((rm & 0x1F) << 16) | (rd & 0x1F))
}

/// CSET Wd, cond — 1 when `condition` holds, else 0 (CSINC Wd, WZR, WZR, inv(cond)).
pub fn cset_w(rd: u32, condition: Condition) -> Option<[u8; 4]> {
    if !reg_ok(rd) {
        return None;
    }
    let mut insn: u32 = 0b000_1101_0100 << 21;
    insn |= 31 << 16; // Rm = WZR
    insn |= condition.inverted().raw() << 12;
    insn |= 0b01 << 10; // CSINC
    insn |= 31 << 5; // Rn = WZR
    insn |= rd;
    Some(encode_u32(insn))
}

/// CMP Xn, Xm (SUBS XZR, Xn, Xm); register 31 is XZR.
pub fn cmp_x(rn: u32, rm: u32) -> Option<[u8; 4]> {
    (reg_ok(rn) && reg_ok(rm)).then(|| encode_u32(0xEB00_001F | (rm << 16) | (rn << 5)))
}

/// CMP Wn, #imm12; register 31 is WSP.
pub fn cmp_w_imm(rn: u32, imm12: u32) -> Option<[u8; 4]> {
    (reg_ok(rn) && imm12 < 4096).then(|| encode_u32(0x7100_001F | (imm12 << 10) | (rn << 5)))
}

/// CCMP Wn, #imm5, #nzcv, cond; register 31 is WZR.
pub fn ccmp_w_imm(rn: u32, imm5: u32, nzcv: u32, condition: Condition) -> Option<[u8; 4]> {
    (reg_ok(rn) && imm5 < 32 && nzcv < 16).then(|| {
        encode_u32(0x7A40_0800 | (imm5 << 16) | (condition.raw() << 12) | (rn << 5) | nzcv)
    })
}

/// MADD/MSUB X-register form; register 31 is XZR.
pub fn madd_sub_x(subtract: bool, rd: u32, rn: u32, rm: u32, ra: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm) && reg_ok(ra)).then(|| {
        encode_u32(
            (if subtract { 0x9B00_8000 } else { 0x9B00_0000 })
                | (rm << 16)
                | (ra << 10)
                | (rn << 5)
                | rd,
        )
    })
}

/// Shifted ADD/SUB X-register form; register 31 is XZR.
pub fn add_sub_x_shifted(subtract: bool, rd: u32, rn: u32, rm: u32, shift: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm) && shift < 64).then(|| {
        encode_u32(
            (if subtract { 0xCB00_0000 } else { 0x8B00_0000 })
                | (rm << 16)
                | (shift << 10)
                | (rn << 5)
                | rd,
        )
    })
}

/// UXTX ADD/SUB form; Rd/Rn 31 are SP and Rm 31 is XZR.
pub fn add_sub_x_extended(
    subtract: bool,
    rd: u32,
    rn: u32,
    rm: u32,
    shift: u32,
) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm) && shift <= 4).then(|| {
        encode_u32(
            (if subtract { 0xCB20_6000 } else { 0x8B20_6000 })
                | (rm << 16)
                | (shift << 10)
                | (rn << 5)
                | rd,
        )
    })
}

/// LDR Wt, [Xn, #offset], unsigned scaled offset (multiple of 4, 0..=16380); rn 31 is SP.
pub fn ldr_w_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    if !reg_ok(rt) || !reg_ok(rn) || !offset.is_multiple_of(4) {
        return None;
    }
    let imm12 = offset / 4;
    (imm12 < 4096).then(|| encode_u32(0xB940_0000 | (imm12 << 10) | (rn << 5) | rt))
}

/// LDRB Wt, [Xn|SP, #offset], unsigned byte offset.
pub fn ldrb_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    (reg_ok(rt) && reg_ok(rn) && offset < 4096)
        .then(|| encode_u32(0x3940_0000 | (offset << 10) | (rn << 5) | rt))
}

/// STRB Wt, [Xn|SP, #offset], unsigned byte offset.
pub fn strb_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    (reg_ok(rt) && reg_ok(rn) && offset < 4096)
        .then(|| encode_u32(0x3900_0000 | (offset << 10) | (rn << 5) | rt))
}

/// LDR Xt, [Xn, #offset]; rn 31 is SP, scaled by eight.
pub fn ldr_x_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    (reg_ok(rt) && reg_ok(rn) && offset.is_multiple_of(8) && offset / 8 < 4096)
        .then(|| encode_u32(0xF940_0000 | ((offset / 8) << 10) | (rn << 5) | rt))
}

/// STR Wt, [Xn, #offset]; rn 31 is SP, scaled by four.
pub fn str_w_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    (reg_ok(rt) && reg_ok(rn) && offset.is_multiple_of(4) && offset / 4 < 4096)
        .then(|| encode_u32(0xB900_0000 | ((offset / 4) << 10) | (rn << 5) | rt))
}

/// STR Xt, [Xn, #offset]; rn 31 is SP, scaled by eight (multiple of 8, 0..=32760).
pub fn str_x_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    if !reg_ok(rt) || !reg_ok(rn) || !offset.is_multiple_of(8) {
        return None;
    }
    let imm12 = offset / 8;
    (imm12 < 4096).then(|| encode_u32(0xF900_0000 | (imm12 << 10) | (rn << 5) | rt))
}

/// STP Xt1, Xt2, [Xn, #offset], signed scaled offset, no writeback (multiple of 8, -512..=504).
pub fn stp_x(rt1: u32, rt2: u32, rn: u32, offset: i32) -> Option<[u8; 4]> {
    if !reg_ok(rt1) || !reg_ok(rt2) || !reg_ok(rn) || offset % 8 != 0 {
        return None;
    }
    let imm7 = offset / 8;
    if !(-64..=63).contains(&imm7) {
        return None;
    }
    let mut insn: u32 = 0b10 << 30;
    insn |= 0b101 << 27;
    insn |= 0b010 << 23;
    insn |= ((imm7 as u32) & 0x7F) << 15;
    insn |= rt2 << 10;
    insn |= rn << 5;
    insn |= rt1;
    Some(encode_u32(insn))
}

/// FCVTZS Xd, Dn: signed double-to-64-bit conversion toward zero.
pub fn fcvtzs_x_from_d(rd: u32, rn: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn)).then(|| encode_u32(0x9E78_0000 | (rn << 5) | rd))
}

/// FCVT Dd, Sn.
pub fn fcvt_d_from_s(rd: u32, rn: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn)).then(|| encode_u32(0x1E22_C000 | (rn << 5) | rd))
}

/// FADD/FSUB Dd, Dn, Dm.
pub fn fadd_sub_d(subtract: bool, rd: u32, rn: u32, rm: u32) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm)).then(|| {
        encode_u32((if subtract { 0x1E60_3800 } else { 0x1E60_2800 }) | (rm << 16) | (rn << 5) | rd)
    })
}

// MARK: - CSSC fallback (ARM64EncoderCSSC.swift): baseline A64, no CSSC emitted.

/// SBFX/UBFX Xd, Xn, #lsb, #width.
pub fn bitfield_extract(rd: u32, rn: u32, lsb: u32, width: u32, signed: bool) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && width > 0 && lsb < 64 && width <= 64 - lsb).then(|| {
        encode_u32(
            (if signed { 0x9340_0000 } else { 0xD340_0000 })
                | (lsb << 16)
                | ((lsb + width - 1) << 10)
                | (rn << 5)
                | rd,
        )
    })
}

/// AND Xd/Wd, Xn, Xm (register).
pub fn and_register(rd: u32, rn: u32, rm: u32, width64: bool) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm)).then(|| {
        encode_u32((if width64 { 0x8A00_0000 } else { 0x0A00_0000 }) | (rm << 16) | (rn << 5) | rd)
    })
}

/// CMP Xn/Wn, Xm (SUBS ZR, Xn, Xm).
pub fn compare_register(rn: u32, rm: u32, width64: bool) -> Option<[u8; 4]> {
    (reg_ok(rn) && reg_ok(rm)).then(|| {
        encode_u32((if width64 { 0xEB00_001F } else { 0x6B00_001F }) | (rm << 16) | (rn << 5))
    })
}

/// CSEL Xd, Xn, Xm, cond.
pub fn conditional_select(rd: u32, rn: u32, rm: u32, condition: Condition) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn) && reg_ok(rm))
        .then(|| encode_u32(0x9A80_0000 | (rm << 16) | (condition.raw() << 12) | (rn << 5) | rd))
}

/// RBIT Xd/Wd, Xn.
pub fn reverse_bits(rd: u32, rn: u32, width64: bool) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn))
        .then(|| encode_u32((if width64 { 0xDAC0_0000 } else { 0x5AC0_0000 }) | (rn << 5) | rd))
}

/// CLZ Xd/Wd, Xn.
pub fn count_leading_zeros(rd: u32, rn: u32, width64: bool) -> Option<[u8; 4]> {
    (reg_ok(rd) && reg_ok(rn))
        .then(|| encode_u32((if width64 { 0xDAC0_1000 } else { 0x5AC0_1000 }) | (rn << 5) | rd))
}

/// MRS Xt, NZCV (read status).
pub fn read_status(rt: u32) -> Option<[u8; 4]> {
    (rt < 31).then(|| encode_u32(0xD53B_4200 | rt))
}

/// MSR NZCV, Xt (write status).
pub fn write_status(rt: u32) -> Option<[u8; 4]> {
    (rt < 31).then(|| encode_u32(0xD51B_4200 | rt))
}

/// MSR SPSel, #{0,1} — select the interrupt (1) or thread (0) stack pointer. Always encodable.
pub fn select_stack_pointer(interrupt_stack: bool) -> [u8; 4] {
    encode_u32(if interrupt_stack {
        0xD500_41BF
    } else {
        0xD500_40BF
    })
}

// MARK: - Decode helpers

/// The target of a B/BL at `pc`, or `None` when the word is neither.
pub fn decode_branch_target(insn: u32, pc: u64) -> Option<u64> {
    let op = insn >> 26;
    if op != 0b00_0101 && op != 0b10_0101 {
        return None;
    }
    let imm26 = insn & 0x03FF_FFFF;
    // Sign-extend 26-bit to 32-bit, then scale by 4.
    let signed = ((imm26 << 6) as i32) >> 6;
    Some((pc as i64 + i64::from(signed) * 4) as u64)
}

/// The scale of the unsigned imm12 load/store family (SIMD Q loads included), or `None`.
fn page_offset_scale(instruction: u32) -> Option<u32> {
    if instruction & 0x3B00_0000 == 0x3900_0000 {
        let size = instruction >> 30;
        if size == 0 && instruction & 0x0480_0000 == 0x0480_0000 {
            return Some(16);
        }
        return Some(1 << size);
    }
    if instruction & 0xFFC0_0000 == 0x9100_0000 {
        return Some(1);
    }
    None
}

/// The byte offset an `adrp`-paired load/store/add carries in its imm12.
pub fn decode_page_offset(instruction: u32) -> Option<u32> {
    page_offset_scale(instruction).map(|scale| ((instruction >> 10) & 0xFFF) * scale)
}

/// Rewrite an imm12 load/store/add to carry `offset`, keeping its opcode (the cache export's
/// OFF12 fixup truncation).
pub fn retarget_page_offset(instruction: u32, offset: u32) -> Option<[u8; 4]> {
    if offset >= 4096 {
        return None;
    }
    page_offset_scale(instruction)
        .map(|scale| encode_u32((instruction & 0xFFC0_03FF) | ((offset / scale) << 10)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Words below are keystone/clang reference encodings, same as upstream's ARM64EncoderTests.
    #[test]
    fn fixed_and_move_encoders_match_the_isa() {
        assert_eq!(mov_x(0, 20), 0xAA14_03E0u32.to_le_bytes());
        assert_eq!(movz_w(0, 1, 0), Some(0x5280_0020u32.to_le_bytes()));
        assert_eq!(movz_x(0, 1, 0), Some(0xD280_0020u32.to_le_bytes()));
        assert_eq!(br(1), Some(0xD61F_0020u32.to_le_bytes()));
        assert_eq!(braa(1, 2), Some(0xD71F_0822u32.to_le_bytes()));
        assert_eq!(movz_w(0, 0, 32), None); // hw out of range for a W register
    }

    #[test]
    fn branch_encoders_cover_range_and_alignment() {
        assert_eq!(b(0x100, 0x110), Some(0x1400_0004u32.to_le_bytes()));
        assert_eq!(bl(0x100, 0x110), Some(0x9400_0004u32.to_le_bytes()));
        assert_eq!(b(0x100, 0x111), None); // unaligned
        assert_eq!(b(0, 1 << 28), None); // out of ±128 MiB
        assert_eq!(
            b_cond(0x100, 0x110, Condition::Eq),
            Some(0x5400_0080u32.to_le_bytes())
        );
        assert_eq!(
            compare_branch(false, 0, 0x100, 0x108, true),
            Some(0xB400_0040u32.to_le_bytes())
        );
        assert_eq!(decode_branch_target(0x1400_0004, 0x100), Some(0x110));
        assert_eq!(decode_branch_target(0x9400_0004, 0x100), Some(0x110));
        assert_eq!(decode_branch_target(NOP_WORD, 0x100), None);
    }

    const NOP_WORD: u32 = 0xD503_201F;

    #[test]
    fn adrp_add_and_page_offset_round_trip() {
        // adrp x0, page(0x4000) from pc 0; add x0, x0, #0x20; ldr x1, [x0, #0x40]
        let adrp = adrp(0, 0, 0x4000).unwrap();
        assert_eq!(u32::from_le_bytes(adrp) & 0x9F00_001F, 0x9000_0000);
        assert_eq!(add_imm12(0, 0, 0x20), Some(0x9100_8000u32.to_le_bytes()));
        let ldr = 0xF940_2001; // ldr x1, [x0, #0x40]
        assert_eq!(decode_page_offset(ldr), Some(0x40));
        let re = retarget_page_offset(ldr, 0x48).unwrap();
        assert_eq!(decode_page_offset(u32::from_le_bytes(re)), Some(0x48));
    }

    #[test]
    fn cset_inverts_the_condition() {
        // cset w0, eq -> csinc w0, wzr, wzr, ne
        assert_eq!(cset_w(0, Condition::Eq), Some(0x1A9F_17E0u32.to_le_bytes()));
        assert_eq!(Condition::Eq.inverted(), Condition::Ne);
        assert_eq!(Condition::from_raw(0b1110), None);
    }
}
