// Ports FirmwarePatcher/Kernel/VPhoneCSSCCode.swift: the user-mode CSSC emulation shellcode.
//
// `Builder` is the label/fixup assembler the kernel CSSC handler payload is built with, and
// `emulator` is the one shared baseline-A64 emulator that decodes and evaluates a scalar CSSC word
// (`bool emulate(uint32_t word, const uint64_t regs[31], uint64_t *result)`). Both assemble through
// `arm64::encoder`'s CSSC fallback encoders, so no CSSC instruction is ever emitted. The position of
// every internal branch is a local offset inside the cave, so the bytes are the same wherever the
// cave lands; the handler in `cssc.rs` resolves the two absolute labels (`return`, `original`)
// against its cave base.

use std::collections::HashMap;

use crate::arm64;
use crate::arm64::encoder::{
    self, Condition, add_imm12, add_sub_x_shifted, and_register, bitfield_extract, compare_branch,
    compare_register, conditional_select, count_leading_zeros, cset_w, ldr_x_unsigned, mov_x,
    movk_x, movz_x, reverse_bits, str_x_unsigned, sub_imm12, test_bit_branch,
};
use crate::component::PatchError;

/// One pending branch: the data offset of its placeholder, the label it targets, and, for a
/// compare/test-bit branch, the register (and bit) it tests and whether it branches on non-zero.
struct Fixup {
    offset: usize,
    label: String,
    register: Option<u32>,
    bit: Option<u32>,
    nonzero: bool,
}

/// A label/fixup assembler for the CSSC cave, ported from `VPhoneCSSCCode.Builder`. Branches are
/// emitted as placeholder NOPs and resolved by [`Builder::finish`]; an unencodable instruction sets
/// `valid = false`, so `finish` reports the failure instead of emitting wrong bytes.
pub(crate) struct Builder {
    pub data: Vec<u8>,
    /// Label → position. A position may be negative when the handler stores an absolute target as
    /// `target - base` for a size-measuring pass with `base` past the target.
    pub labels: HashMap<String, i64>,
    fixups: Vec<Fixup>,
    valid: bool,
}

impl Builder {
    pub fn new() -> Builder {
        Builder {
            data: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
            valid: true,
        }
    }

    /// Append an encoder's four bytes, or mark the build invalid when the encoder returned `None`
    /// (upstream's `guard let bytes else { valid = false; return }`).
    pub fn emit(&mut self, bytes: Option<[u8; 4]>) {
        match bytes {
            Some(bytes) => self.data.extend_from_slice(&bytes),
            None => self.valid = false,
        }
    }

    /// Append a fixed instruction word.
    pub fn emit_word(&mut self, word: u32) {
        self.data.extend_from_slice(&arm64::encode_u32(word));
    }

    pub fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.data.len() as i64);
    }

    pub fn set_label(&mut self, name: &str, position: i64) {
        self.labels.insert(name.to_string(), position);
    }

    /// Emit a placeholder for a branch to `name`: an unconditional `b` when `register` is `None`, a
    /// `cbz`/`cbnz` when only `register` is set, a `tbz`/`tbnz` when `bit` is set too.
    pub fn branch(&mut self, name: &str, register: Option<u32>, bit: Option<u32>, nonzero: bool) {
        self.fixups.push(Fixup {
            offset: self.data.len(),
            label: name.to_string(),
            register,
            bit,
            nonzero,
        });
        self.emit_word(arm64::constants::NOP);
    }

    /// `cset w13, eq` then `cbnz x13, name`: branch when the previous compare was equal.
    pub fn equal(&mut self, name: &str) {
        self.emit(cset_w(13, Condition::Eq));
        self.branch(name, Some(13), None, true);
    }

    /// Materialise a 32-bit constant into `register` (movz, plus movk for the high half).
    pub fn constant(&mut self, register: u32, value: u32) {
        self.emit(movz_x(register, value as u16, 0));
        if value >> 16 != 0 {
            self.emit(movk_x(register, (value >> 16) as u16, 16));
        }
    }

    /// Resolve every branch placeholder and return the assembled bytes, or an error when a branch
    /// is out of range or an instruction did not encode.
    pub fn finish(mut self) -> Result<Vec<u8>, PatchError> {
        if !self.valid {
            return Err(format_err("unencodable CSSC fallback"));
        }
        for fixup in &self.fixups {
            let target = *self
                .labels
                .get(&fixup.label)
                .ok_or_else(|| format_err("missing CSSC label"))?;
            let bytes = match (fixup.register, fixup.bit) {
                (Some(register), Some(bit)) => {
                    test_bit_branch(fixup.nonzero, register, bit, fixup.offset as i64, target)
                }
                (Some(register), None) => {
                    compare_branch(fixup.nonzero, register, fixup.offset as i64, target, true)
                }
                (None, _) => encoder::b(fixup.offset as i64, target),
            };
            let bytes = bytes.ok_or_else(|| format_err("CSSC branch out of range"))?;
            self.data[fixup.offset..fixup.offset + 4].copy_from_slice(&bytes);
        }
        Ok(self.data)
    }
}

/// `bool emulate(uint32_t word, const uint64_t regs[31], uint64_t *result)` — decode a scalar CSSC
/// word and write its result, leaving `*result` untouched for words it does not recognise. Only
/// caller-saved GPRs are used; no FP/SIMD, allocation, memory patching or privileged instructions.
pub(crate) fn emulator() -> Result<Vec<u8>, PatchError> {
    let mut c = Builder::new();
    c.emit(bitfield_extract(14, 0, 31, 1, false));
    // Rn; encoded register 31 is ZR, never SP or an out-of-bounds load.
    c.emit(bitfield_extract(3, 0, 5, 5, false));
    load_register(&mut c, 4, 3, "a");
    c.branch("a64", Some(14), None, true);
    c.emit(bitfield_extract(4, 4, 0, 32, false));
    c.label("a64");
    c.constant(12, 0x7FFF_FC00);
    c.emit(and_register(3, 0, 12, false));
    for (word, label) in [
        (0x5AC0_2000u32, "abs"),
        (0x5AC0_1C00, "cnt"),
        (0x5AC0_1800, "ctz"),
    ] {
        c.constant(12, word);
        c.emit(compare_register(3, 12, true));
        c.equal(label);
    }
    c.constant(12, 0x7FE0_FC00);
    c.emit(and_register(3, 0, 12, false));
    for kind in 0..4u32 {
        c.constant(12, 0x1AC0_6000 + kind * 0x400);
        c.emit(compare_register(3, 12, true));
        c.equal(&format!("reg{kind}"));
    }
    c.constant(12, 0x7FFC_0000);
    c.emit(and_register(3, 0, 12, false));
    for kind in 0..4u32 {
        c.constant(12, 0x11C0_0000 + kind * 0x40000);
        c.emit(compare_register(3, 12, true));
        c.equal(&format!("imm{kind}"));
    }
    c.constant(0, 0);
    c.emit_word(arm64::constants::RET);

    for kind in 0..4u32 {
        c.label(&format!("reg{kind}"));
        c.constant(15, kind);
        c.branch("register", None, None, false);
        c.label(&format!("imm{kind}"));
        c.constant(15, kind);
        c.emit(bitfield_extract(5, 0, 10, 8, kind & 1 == 0));
        c.branch("minmax", None, None, false);
    }
    c.label("register");
    c.emit(bitfield_extract(3, 0, 16, 5, false));
    load_register(&mut c, 5, 3, "b");
    c.label("minmax");
    c.branch("wide", Some(14), None, true);
    c.emit(bitfield_extract(4, 4, 0, 32, false));
    c.emit(bitfield_extract(5, 5, 0, 32, false));
    c.branch("wide", Some(15), Some(0), true);
    c.emit(bitfield_extract(4, 4, 0, 32, true));
    c.emit(bitfield_extract(5, 5, 0, 32, true));
    c.label("wide");
    c.emit(compare_register(4, 5, true));
    c.branch("unsigned", Some(15), Some(0), true);
    c.branch("signedMin", Some(15), Some(1), true);
    c.emit(conditional_select(4, 4, 5, Condition::Ge));
    c.branch("done", None, None, false);
    c.label("signedMin");
    c.emit(conditional_select(4, 4, 5, Condition::Lt));
    c.branch("done", None, None, false);
    c.label("unsigned");
    c.branch("unsignedMin", Some(15), Some(1), true);
    c.emit(conditional_select(4, 4, 5, Condition::Hs));
    c.branch("done", None, None, false);
    c.label("unsignedMin");
    c.emit(conditional_select(4, 4, 5, Condition::Lo));
    c.branch("done", None, None, false);

    c.label("abs");
    c.branch("abs64", Some(14), None, true);
    c.emit(bitfield_extract(4, 4, 0, 32, true));
    c.label("abs64");
    c.emit(add_sub_x_shifted(true, 5, 31, 4, 0));
    c.emit(compare_register(4, 31, true));
    c.emit(conditional_select(4, 4, 5, Condition::Ge));
    c.branch("done", None, None, false);

    c.label("ctz");
    c.branch("ctz64", Some(14), None, true);
    c.emit(reverse_bits(4, 4, false));
    c.emit(count_leading_zeros(4, 4, false));
    c.branch("done", None, None, false);
    c.label("ctz64");
    c.emit(reverse_bits(4, 4, true));
    c.emit(count_leading_zeros(4, 4, true));
    c.branch("done", None, None, false);

    c.label("cnt");
    c.constant(5, 0);
    c.label("bits");
    c.branch("counted", Some(4), None, false);
    c.emit(sub_imm12(6, 4, 1));
    c.emit(and_register(4, 4, 6, true));
    c.emit(add_imm12(5, 5, 1));
    c.branch("bits", None, None, false);
    c.label("counted");
    c.emit(Some(mov_x(4, 5)));
    c.label("done");
    c.branch("result64", Some(14), None, true);
    c.emit(bitfield_extract(4, 4, 0, 32, false));
    c.label("result64");
    c.emit(str_x_unsigned(4, 2, 0));
    c.constant(0, 1);
    c.emit_word(arm64::constants::RET);
    c.finish()
}

/// Load `regs[index]` into `destination`, or zero when the index is the zero register (31).
fn load_register(c: &mut Builder, destination: u32, index: u32, name: &str) {
    c.emit(encoder::cmp_w_imm(index, 31));
    c.equal(&format!("zero{name}"));
    c.emit(add_sub_x_shifted(false, 6, 1, index, 3));
    c.emit(ldr_x_unsigned(destination, 6, 0));
    c.branch(&format!("loaded{name}"), None, None, false);
    c.label(&format!("zero{name}"));
    c.constant(destination, 0);
    c.label(&format!("loaded{name}"));
}

fn format_err(message: &str) -> PatchError {
    PatchError::Format {
        component: "kernelcache",
        source: crate::binary::FormatError::new(message),
    }
}
