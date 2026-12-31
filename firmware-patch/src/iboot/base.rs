// Ports FirmwarePatcher/IBoot/IBootPatcher.swift (the shared iBoot-family machinery) and
// IBoot/BasePatches/*.swift (the leaf base patches).
//
// `IBootBase` is the shared state and helpers the iBSS/iBEC/LLB patchers extend: the mode, the
// custom boot-args template, the chunked whole-image disassembly the shape searches walk, and the
// `mov w8` encoders. The leaf base patches (serial labels, image4 callback, boot-args, bootx
// precondition, rootfs/panic bypass, display scale) are methods on `IBootBase` below; `run` drives
// them on the schedule the mode selects, emitting each site through `Records`. `iboot::patch`
// builds an `IBootBase`, runs it, then adds the custom-firmware patches.

use crate::arm64::{self, Disassembler, Instruction, OperandType, constants, encoder, inst};
use crate::binary::{self, Buffer, BufferError};
use crate::component::Records;
use std::collections::HashSet;

/// Which iBoot-family image is being patched; the raw name is its component (`"ibss"` …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ibss,
    Ibec,
    Llb,
}

impl Mode {
    /// The component name the records carry, matching upstream's `Mode.rawValue`.
    pub fn component(self) -> &'static str {
        match self {
            Mode::Ibss => "ibss",
            Mode::Ibec => "ibec",
            Mode::Llb => "llb",
        }
    }
}

/// The default custom boot-args string, upstream's `IBootPatcher.bootArgs`.
pub const BOOT_ARGS: &str = "serial=3 -v debug=0x2014e %s";

/// Chunked-disassembly window and overlap, upstream's `chunkSize` / `chunkOverlap`.
const CHUNK_SIZE: usize = 0x2000;
const CHUNK_OVERLAP: usize = 0x100;

/// Shared state and helpers for the iBoot-family patchers. Build one with [`IBootBase::new`], read
/// `mode`, `extra_boot_args` and `display_scale`, and call [`run`](Self::run) to apply the base
/// patches; a leaf patch writes through [`crate::component::Records`].
pub struct IBootBase {
    /// Which image this is; also the component the records carry.
    pub mode: Mode,
    /// Extra boot-args token(s) inserted before the trailing `%s` (e.g. `if_attach_nx=0x3` on an
    /// iOS 18 base). Empty by default, so a 26.x base keeps the stock boot-args.
    pub extra_boot_args: String,
    /// The `/chosen/display-scale` LLB writes when the guest is not the phone the boot video
    /// describes; `None` leaves LLB's own value.
    pub display_scale: Option<u16>,
    /// Expose LLB/iBEC's linear VRAM framebuffer via apple-gfx-mmio's EfiDisplay registers.
    pub efi_display: bool,
    /// The disassembler the chunked searches use; `None` only when Capstone could not open, in
    /// which case the searches see no instructions (upstream's `cs_disasm` returning 0).
    disasm: Option<Disassembler>,
}

impl IBootBase {
    /// A base for `mode`, with the stock boot-args and no display-scale override.
    pub fn new(mode: Mode) -> IBootBase {
        IBootBase {
            mode,
            extra_boot_args: String::new(),
            display_scale: None,
            efi_display: false,
            disasm: Disassembler::new().ok(),
        }
    }

    /// The component name the records carry (`mode.component()`).
    pub fn component(&self) -> &'static str {
        self.mode.component()
    }

    /// Disassemble the whole image in overlapping `0x2000`-byte windows (overlap `0x100`), each
    /// window's instructions addressed by their file offset. The shape searches scan these
    /// windows; the overlap lets a pattern that straddles a window boundary be found whole.
    pub fn chunked_disasm(&self, buffer: &Buffer) -> Vec<Vec<Instruction>> {
        let disasm = match self.disasm.as_ref() {
            Some(disasm) => disasm,
            None => return Vec::new(),
        };
        let size = buffer.original.len();
        let mut chunks = Vec::new();
        let mut off = 0;
        while off < size {
            let end = (off + CHUNK_SIZE).min(size);
            let window = &buffer.original[off..end];
            chunks.push(disasm.disassemble(window, off as u64, 0));
            off += CHUNK_SIZE - CHUNK_OVERLAP;
        }
        chunks
    }

    /// Encode `mov w8, #imm16` (MOVZ W8) as four little-endian bytes.
    pub fn encoded_mov_w8(imm16: u16) -> [u8; 4] {
        arm64::encode_u32(0x5280_0000 | ((imm16 as u32) << 5) | 8)
    }

    /// Encode `movk w8, #imm16, lsl #16` (MOVK W8, LSL #16) as four little-endian bytes.
    pub fn encoded_movk_w8_lsl16(imm16: u16) -> [u8; 4] {
        arm64::encode_u32(0x72A0_0000 | ((imm16 as u32) << 5) | 8)
    }

    /// Disassemble the single instruction at `offset` of `data`, addressed by its file offset.
    fn decode_one(&self, data: &[u8], offset: usize) -> Option<Instruction> {
        let disasm = self.disasm.as_ref()?;
        let window = data.get(offset..offset.checked_add(4)?)?;
        disasm.disassemble_one(window, offset as u64)
    }

    /// Disassemble `count` instructions from `start` of `data`, each addressed by its file offset.
    fn decode_range(&self, data: &[u8], start: usize, count: usize) -> Vec<Instruction> {
        let disasm = match self.disasm.as_ref() {
            Some(disasm) => disasm,
            None => return Vec::new(),
        };
        let end = match start.checked_add(count.saturating_mul(4)) {
            Some(end) => end,
            None => return Vec::new(),
        };
        match data.get(start..end) {
            Some(window) => disasm.disassemble(window, start as u64, count),
            None => Vec::new(),
        }
    }

    // MARK: - Schedule

    /// Run the base patches on the schedule the mode selects: serial labels and the image4
    /// callback for every image; plus boot-args and the bootx precondition for iBEC; plus
    /// boot-args, the rootfs/panic bypass and (for an iPad guest) the display scale for LLB.
    pub fn run(&self, buffer: &mut Buffer, records: &mut Records) -> Result<(), BufferError> {
        self.patch_serial_labels(buffer, records)?;
        self.patch_image4_callback(buffer, records)?;
        match self.mode {
            Mode::Ibss => {}
            Mode::Ibec => {
                self.patch_boot_args(buffer, records)?;
                self.patch_bootx_precondition(buffer, records)?;
                if self.efi_display {
                    super::efi_display::patch(self, buffer, records)?;
                }
            }
            Mode::Llb => {
                self.patch_boot_args(buffer, records)?;
                self.patch_rootfs_bypass(buffer, records)?;
                self.patch_panic_bypass(buffer, records)?;
                if let Some(scale) = self.display_scale {
                    self.patch_display_scale(scale, buffer, records)?;
                }
                if self.efi_display {
                    super::efi_display::patch(self, buffer, records)?;
                }
            }
        }
        Ok(())
    }

    // MARK: - 1. Serial labels (IBootPatchSerialLabels.swift)

    /// Write the mode label into the first two long `====…` banner runs.
    fn patch_serial_labels(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let label: &[u8] = match self.mode {
            Mode::Ibss => b"Loaded iBSS",
            Mode::Ibec => b"Loaded iBEC",
            Mode::Llb => b"Loaded LLB",
        };

        // Every run of '=' at least 20 bytes long, by its start offset.
        let raw = &buffer.original;
        let mut runs = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'=' {
                let start = i;
                while i < raw.len() && raw[i] == b'=' {
                    i += 1;
                }
                if i - start >= 20 {
                    runs.push(start);
                }
            } else {
                i += 1;
            }
        }

        // Fewer than two banner runs: the label is already present, or the image is not shaped
        // like this. Either way there is nothing to write (upstream prints and returns).
        if runs.len() < 2 {
            return Ok(());
        }

        let id = format!("{}-cfw-serial_label", self.component());
        for &start in runs.iter().take(2) {
            records.emit_string(buffer, start + 1, label, &id, "serial label")?;
        }
        Ok(())
    }

    // MARK: - 2. image4_validate_property_callback (IBootPatchImage4Callback.swift)

    /// NOP the `b.ne` and zero the `mov x0, x22` of the image4 property-validation callback.
    fn patch_image4_callback(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        // `(address, has_neg1)` — a candidate with a `movn w22`/`mov w22, #-1` in its preamble is
        // the error-return path, which upstream prefers.
        let mut candidates: Vec<(usize, bool)> = Vec::new();
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 2 {
                continue;
            }
            for i in 0..insns.len() - 1 {
                let a = &insns[i];
                let b = &insns[i + 1];
                // b.ne, then `mov x0, x22` (ORR X0, XZR, X22 — matched by its exact word).
                if a.mnemonic != "b.ne" {
                    continue;
                }
                if buffer.original_u32(b.address as usize) != Some(MOV_X0_X22) {
                    continue;
                }
                let lookback = i.saturating_sub(8);
                if !insns[lookback..i].iter().any(|insn| insn.mnemonic == "cmp") {
                    continue;
                }
                let far = i.saturating_sub(64);
                let has_neg1 = insns[far..i].iter().any(|insn| {
                    (insn.mnemonic == "movn" && insn.operand_string.starts_with("w22,"))
                        || (insn.mnemonic == "mov"
                            && insn.operand_string.contains("w22")
                            && (insn.operand_string.contains("#-1")
                                || insn.operand_string.contains("#0xffffffff")))
                });
                candidates.push((a.address as usize, has_neg1));
            }
        }

        let off = match candidates.iter().find(|(_, neg1)| *neg1) {
            Some((address, _)) => *address,
            None => match candidates.last() {
                Some((address, _)) => *address,
                None => return Ok(()),
            },
        };

        let component = self.component();
        records.emit(
            buffer,
            off,
            &nop(),
            None,
            &format!("{component}-boot-image4_callback.bne"),
            "image4 callback: b.ne \u{2192} nop",
        )?;
        records.emit(
            buffer,
            off + 4,
            &mov_x0_0(),
            None,
            &format!("{component}-boot-image4_callback.mov"),
            "image4 callback: mov x0,x22 \u{2192} mov x0,#0",
        )?;
        Ok(())
    }

    // MARK: - 3. Boot-args (iBEC / LLB) (IBootPatchBootArgs.swift)

    /// The effective boot-args string, with any `extra_boot_args` inserted before `%s`.
    fn effective_boot_args(&self) -> String {
        if self.extra_boot_args.is_empty() {
            BOOT_ARGS.to_string()
        } else {
            format!("serial=3 -v debug=0x2014e {} %s", self.extra_boot_args)
        }
    }

    /// Redirect the ADRP+ADD x2 that loads the boot-args format string to a custom string written
    /// into a free NUL slot.
    fn patch_boot_args(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let new_args = self.effective_boot_args();
        let new_args = new_args.as_bytes();

        let fmt_off = match self.find_boot_args_fmt(buffer) {
            Some(off) => off,
            None => return Ok(()),
        };
        let (adrp_off, add_off) = match self.find_boot_args_adrp(buffer, fmt_off) {
            Some(pair) => pair,
            None => return Ok(()),
        };
        let new_off = match self.find_string_slot(buffer, new_args.len(), 0x14000) {
            Some(off) => off,
            None => return Ok(()),
        };

        let component = self.component();
        records.emit_string(
            buffer,
            new_off,
            new_args,
            &format!("{component}-boot-boot_args.string"),
            "boot-args string",
        )?;

        let new_adrp = match encoder::adrp(2, adrp_off as u64, new_off as u64) {
            Some(bytes) => bytes,
            None => return Ok(()),
        };
        records.emit(
            buffer,
            adrp_off,
            &new_adrp,
            None,
            &format!("{component}-boot-boot_args.adrp"),
            "boot-args: adrp x2 \u{2192} new string page",
        )?;

        let imm12 = (new_off & 0xFFF) as u32;
        let new_add = match encoder::add_imm12(2, 2, imm12) {
            Some(bytes) => bytes,
            None => return Ok(()),
        };
        records.emit(
            buffer,
            add_off,
            &new_add,
            None,
            &format!("{component}-boot-boot_args.add"),
            "boot-args: add x2 \u{2192} new string offset",
        )?;
        Ok(())
    }

    /// The standalone `"%s"` format string near `"rd=md0"` or `"BootArgs"`, isolated by NULs.
    fn find_boot_args_fmt(&self, buffer: &Buffer) -> Option<usize> {
        let raw = &buffer.original;
        let anchor = binary::find(raw, b"rd=md0", 0..raw.len())
            .or_else(|| binary::find(raw, b"BootArgs", 0..raw.len()))?;
        let search_end = anchor + 0x40;

        let mut off = anchor;
        while off < search_end {
            let found = binary::find(raw, b"%s", off..search_end.min(raw.len()))?;
            // Isolated `\0%s\0`: a format string, not a substring of a longer one.
            if found > 0 && raw[found - 1] == 0 && found + 2 < raw.len() && raw[found + 2] == 0 {
                return Some(found);
            }
            off = found + 1;
        }
        None
    }

    /// The ADRP+ADD x2 pair that materialises the format string at `fmt_off`.
    fn find_boot_args_adrp(&self, buffer: &Buffer, fmt_off: usize) -> Option<(usize, usize)> {
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 2 {
                continue;
            }
            for i in 0..insns.len() - 1 {
                let a = &insns[i];
                let b = &insns[i + 1];
                if a.mnemonic != "adrp" || b.mnemonic != "add" {
                    continue;
                }
                let adrp_word = buffer.original_u32(a.address as usize)?;
                let add_word = buffer.original_u32(b.address as usize)?;
                // ADRP x2, and ADRP Rd == ADD Rn.
                if inst::rd(adrp_word) != 2 || inst::rn(add_word) != inst::rd(adrp_word) {
                    continue;
                }
                let page = a.detail.as_ref()?.operands.get(1)?.imm;
                let add_imm = b.detail.as_ref()?.operands.get(2)?.imm;
                if (page + add_imm) as usize == fmt_off {
                    return Some((a.address as usize, b.address as usize));
                }
            }
        }
        None
    }

    /// A NUL run at least 64 bytes long, 16-byte-aligned write offset, with room for `length`.
    fn find_string_slot(
        &self,
        buffer: &Buffer,
        length: usize,
        search_start: usize,
    ) -> Option<usize> {
        let raw = &buffer.original;
        let mut off = search_start;
        while off < raw.len() {
            if raw[off] == 0 {
                let run_start = off;
                while off < raw.len() && raw[off] == 0 {
                    off += 1;
                }
                if off - run_start >= 64 {
                    let write_off = (run_start + 8 + 15) & !15;
                    if write_off + length <= off {
                        return Some(write_off);
                    }
                }
            } else {
                off += 1;
            }
        }
        None
    }

    // MARK: - 4. Rootfs bypass (LLB) (IBootPatchRootfsBypass.swift)

    fn patch_rootfs_bypass(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let sig_check =
            self.patch_cbz_before_error(buffer, records, 0x3B7, "rootfs: skip sig check (0x3B7)")?;
        self.patch_bhs_after_cmp_0x400(buffer, records)?;
        let sig_verify =
            self.patch_cbz_before_error(buffer, records, 0x3C2, "rootfs: skip sig verify (0x3C2)")?;
        let null_check = self.patch_null_check_0x78(buffer, records)?;
        let size_verify = self.patch_cbz_before_error(
            buffer,
            records,
            0x110,
            "rootfs: skip size verify (0x110)",
        )?;

        // The error codes are iBoot's __LINE__ numbers, so another release moves them; whatever
        // the literals missed is found again by the shape of the two functions.
        if !sig_check || !sig_verify {
            self.patch_rootfs_gates_by_shape(buffer, records, !sig_check, !sig_verify)?;
        }
        if !null_check || !size_verify {
            self.patch_size_verify_by_shape(buffer, records, !null_check, !size_verify)?;
        }
        Ok(())
    }

    /// Find the unique `mov w8, #error_code` and turn the cbz/cbnz four bytes before it into an
    /// unconditional branch to the same target.
    fn patch_cbz_before_error(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
        error_code: u16,
        description: &str,
    ) -> Result<bool, BufferError> {
        let pattern = IBootBase::encoded_mov_w8(error_code);
        let locs = binary::find_all(&buffer.original, &pattern, None);
        if locs.len() != 1 {
            return Ok(false);
        }
        let err_off = locs[0];
        if err_off < 4 {
            return Ok(false);
        }
        let cbz_off = err_off - 4;
        let insn = match self.decode_one(&buffer.original, cbz_off) {
            Some(insn) => insn,
            None => return Ok(false),
        };
        if insn.mnemonic != "cbz" && insn.mnemonic != "cbnz" {
            return Ok(false);
        }
        let target = match insn.detail.as_ref().and_then(|d| d.operands.get(1)) {
            Some(operand) => operand.imm as usize,
            None => return Ok(false),
        };
        let branch = match encoder::b(cbz_off as i64, target as i64) {
            Some(bytes) => bytes,
            None => return Ok(false),
        };
        let id = format!("{}-boot-rootfs.cbz_0x{:x}", self.component(), error_code);
        records.emit(buffer, cbz_off, &branch, None, &id, description)?;
        Ok(true)
    }

    /// NOP the `b.hs` of the unique `cmp x8, #0x400 ; b.hs` rootfs size gate.
    fn patch_bhs_after_cmp_0x400(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let sites = self.bhs_after_cmp_0x400_sites(buffer);
        if sites.len() != 1 {
            return Ok(());
        }
        records.emit(
            buffer,
            sites[0],
            &nop(),
            None,
            &format!("{}-boot-rootfs.bhs_0x400", self.component()),
            "rootfs: NOP b.hs size check (0x400)",
        )
    }

    /// Every `b.hs` that follows a `cmp x8, #0x400`.
    fn bhs_after_cmp_0x400_sites(&self, buffer: &Buffer) -> Vec<usize> {
        let mut sites = Vec::new();
        for insns in self.chunked_disasm(buffer) {
            for insn in &insns {
                if insn.mnemonic != "cmp" {
                    continue;
                }
                if buffer.original_u32(insn.address as usize) != Some(CMP_X8_0X400) {
                    continue;
                }
                let bhs_off = insn.address as usize + 4;
                // b.hs == B.cond with condition HS (0b0010).
                if let Some(word) = buffer.original_u32(bhs_off)
                    && word & 0xFF00_001F == 0x5400_0002
                    && !sites.contains(&bhs_off)
                {
                    sites.push(bhs_off);
                }
            }
        }
        sites
    }

    /// Find `ldr xR, [xN, #0x78] ; cbz xR` before the unique `mov w8, #0x110` and NOP the cbz.
    fn patch_null_check_0x78(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<bool, BufferError> {
        let pattern = IBootBase::encoded_mov_w8(0x110);
        let locs = binary::find_all(&buffer.original, &pattern, None);
        if locs.len() != 1 {
            return Ok(false);
        }
        let err_off = locs[0];
        if err_off < 4 {
            return Ok(false);
        }
        let scan_start = err_off.saturating_sub(0x300);
        let mut scan = err_off - 4;
        loop {
            let ldr = self.decode_one(&buffer.original, scan);
            let cbz_word = buffer.original_u32(scan + 4);
            let cbz = self.decode_one(&buffer.original, scan + 4);
            let ldr_0x78 = ldr.as_ref().is_some_and(|insn| {
                insn.mnemonic == "ldr"
                    && insn
                        .detail
                        .as_ref()
                        .is_some_and(|d| d.operands.iter().any(|op| op.mem.disp == 0x78))
            });
            let cbz_x = cbz.as_ref().is_some_and(|insn| insn.mnemonic == "cbz")
                && cbz_word.is_some_and(inst::is_cbz_x);
            if ldr_0x78 && cbz_x {
                records.emit(
                    buffer,
                    scan + 4,
                    &nop(),
                    None,
                    &format!("{}-boot-rootfs.null_check_0x78", self.component()),
                    "rootfs: NOP cbz x8 null check (#0x78)",
                )?;
                return Ok(true);
            }
            if scan < scan_start + 4 {
                break;
            }
            scan -= 4;
        }
        Ok(false)
    }

    /// The rootfs function: the range from its `pacibsp` to the next, holding the unique
    /// `cmp x8, #0x400 ; b.hs` size gate, or (for 27 LLBs) `ldr xN, [xM, #0x3c8] ; cbz xN`.
    fn rootfs_function(&self, buffer: &Buffer) -> Option<(usize, usize)> {
        let sites = self.bhs_after_cmp_0x400_sites(buffer);
        if sites.len() == 1 {
            return self.function_range(buffer, sites[0]);
        }
        let load = self.rootfs_image_load_site(buffer)?;
        self.function_range(buffer, load)
    }

    /// The unique `ldr xN, [xM, #0x3c8] ; cbz xN` that opens the rootfs function on 27 LLBs.
    fn rootfs_image_load_site(&self, buffer: &Buffer) -> Option<usize> {
        let mut sites = Vec::new();
        for insns in self.chunked_disasm(buffer) {
            for pair in insns.windows(2) {
                let (ldr, cbz) = (&pair[0], &pair[1]);
                if ldr.mnemonic != "ldr" || cbz.mnemonic != "cbz" {
                    continue;
                }
                let (Some(ldr_detail), Some(cbz_detail)) =
                    (ldr.detail.as_ref(), cbz.detail.as_ref())
                else {
                    continue;
                };
                let (ops, null_ops) = (&ldr_detail.operands, &cbz_detail.operands);
                if ops.len() == 2
                    && ops[0].op_type == OperandType::Register
                    && ops[1].op_type == OperandType::Memory
                    && ops[1].mem.disp == 0x3C8
                    && null_ops.len() == 2
                    && null_ops[0].op_type == OperandType::Register
                    && null_ops[0].reg == ops[0].reg
                {
                    let addr = ldr.address as usize;
                    if !sites.contains(&addr) {
                        sites.push(addr);
                    }
                }
            }
        }
        (sites.len() == 1).then(|| sites[0])
    }

    /// From the `pacibsp` at or before `offset` to the next `pacibsp` after it.
    fn function_range(&self, buffer: &Buffer, offset: usize) -> Option<(usize, usize)> {
        let raw = &buffer.original;
        let mut start = offset & !3;
        while buffer.original_u32(start) != Some(constants::PACIBSP) {
            if start < 4 {
                return None;
            }
            start -= 4;
        }
        let mut end = start + 4;
        while end + 4 <= raw.len() && buffer.original_u32(end) != Some(constants::PACIBSP) {
            end += 4;
        }
        Some((start, end))
    }

    /// `cbz w0, <ok> ; mov w8, #<line>` gates in a range (optionally also followed by `b`).
    fn verification_gates(
        &self,
        buffer: &Buffer,
        range: (usize, usize),
        then_branch: bool,
    ) -> Vec<(usize, usize)> {
        let insns = self.decode_range(&buffer.original, range.0, (range.1 - range.0) / 4);
        let mut gates = Vec::new();
        for index in 0..insns.len() {
            if index + 2 >= insns.len() {
                break;
            }
            let insn = &insns[index];
            let next = &insns[index + 1];
            let cbz_word = match buffer.original_u32(insn.address as usize) {
                Some(word) => word,
                None => continue,
            };
            let mov_word = match buffer.original_u32(next.address as usize) {
                Some(word) => word,
                None => continue,
            };
            // cbz w0, then movz w8, #imm.
            if insn.mnemonic != "cbz" || !inst::is_cbz_w(cbz_word) || inst::rd(cbz_word) != 0 {
                continue;
            }
            if next.mnemonic != "mov" || !inst::is_movz_w(mov_word) || inst::rd(mov_word) != 8 {
                continue;
            }
            if then_branch && insns[index + 2].mnemonic != "b" {
                continue;
            }
            let target = match insn.detail.as_ref().and_then(|d| d.operands.get(1)) {
                Some(operand) => operand.imm as usize,
                None => continue,
            };
            gates.push((insn.address as usize, target));
        }
        gates
    }

    fn emit_gate_branch(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
        gate: (usize, usize),
        id: &str,
        description: &str,
    ) -> Result<(), BufferError> {
        if let Some(branch) = encoder::b(gate.0 as i64, gate.1 as i64) {
            records.emit(buffer, gate.0, &branch, None, id, description)?;
        }
        Ok(())
    }

    /// The signature check and verification are the last two gates of the rootfs function.
    fn patch_rootfs_gates_by_shape(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
        sig_check: bool,
        sig_verify: bool,
    ) -> Result<(), BufferError> {
        let range = match self.rootfs_function(buffer) {
            Some(range) => range,
            None => return Ok(()),
        };
        let gates = self.verification_gates(buffer, range, false);
        if gates.len() < 2 {
            return Ok(());
        }
        let component = self.component();
        if sig_check {
            self.emit_gate_branch(
                buffer,
                records,
                gates[gates.len() - 2],
                &format!("{component}-boot-rootfs.cbz_0x3b7"),
                "rootfs: skip sig check (by shape)",
            )?;
        }
        if sig_verify {
            self.emit_gate_branch(
                buffer,
                records,
                gates[gates.len() - 1],
                &format!("{component}-boot-rootfs.cbz_0x3c2"),
                "rootfs: skip sig verify (by shape)",
            )?;
        }
        Ok(())
    }

    /// The size verification is in the caller of the function laid out right after the rootfs
    /// function, which also loads `[xN, #0x78]` and tests it for null.
    fn patch_size_verify_by_shape(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
        null_check: bool,
        size_verify: bool,
    ) -> Result<(), BufferError> {
        let rootfs = match self.rootfs_function(buffer) {
            Some(range) => range,
            None => return Ok(()),
        };
        let raw_len = buffer.original.len();

        // Callers: a `bl` whose target is the function that starts at `rootfs.end`.
        let mut callers: Vec<usize> = Vec::new();
        let mut off = 0;
        while off + 4 <= raw_len {
            if let Some(word) = buffer.original_u32(off)
                && word >> 26 == 0x25
            {
                let imm26 = ((word & 0x03FF_FFFF) << 6) as i32 >> 6;
                let target = off as i64 + i64::from(imm26) * 4;
                if target == rootfs.1 as i64
                    && let Some(range) = self.function_range(buffer, off)
                    && !callers.contains(&range.0)
                {
                    callers.push(range.0);
                }
            }
            off += 4;
        }
        callers.sort_unstable();

        let mut found: Vec<(usize, (usize, usize))> = Vec::new();
        for start in callers {
            let range = match self.function_range(buffer, start) {
                Some(range) => range,
                None => continue,
            };
            let insns = self.decode_range(&buffer.original, range.0, (range.1 - range.0) / 4);
            let mut null_site = None;
            for index in 0..insns.len() {
                if index + 1 >= insns.len() {
                    break;
                }
                let insn = &insns[index];
                let next = &insns[index + 1];
                let ldr_reg = match insn.detail.as_ref() {
                    Some(detail) if insn.mnemonic == "ldr" => detail
                        .operands
                        .iter()
                        .find(|op| op.mem.disp == 0x78)
                        .and_then(|_| detail.operands.first())
                        .map(|op| op.reg),
                    _ => None,
                };
                let cbz_reg = next
                    .detail
                    .as_ref()
                    .filter(|_| next.mnemonic == "cbz")
                    .and_then(|detail| detail.operands.first())
                    .map(|op| op.reg);
                if let (Some(ldr_reg), Some(cbz_reg)) = (ldr_reg, cbz_reg)
                    && ldr_reg == cbz_reg
                {
                    null_site = Some(next.address as usize);
                    break;
                }
            }
            if let Some(null_site) = null_site
                && let Some(gate) = self.verification_gates(buffer, range, true).last().copied()
            {
                found.push((null_site, gate));
            }
        }

        if found.len() != 1 {
            return Ok(());
        }
        let component = self.component();
        if null_check {
            records.emit(
                buffer,
                found[0].0,
                &nop(),
                None,
                &format!("{component}-boot-rootfs.null_check_0x78"),
                "rootfs: NOP cbz null check (#0x78, by shape)",
            )?;
        }
        if size_verify {
            self.emit_gate_branch(
                buffer,
                records,
                found[0].1,
                &format!("{component}-boot-rootfs.cbz_0x110"),
                "rootfs: skip size verify (by shape)",
            )?;
        }
        Ok(())
    }

    // MARK: - 5. Panic bypass (LLB) (IBootPatchPanicBypass.swift)

    /// Find `mov w8, #0x328 ; movk w8, #0x40, lsl #16 ; … ; bl X ; cbnz w0` and NOP the cbnz.
    fn patch_panic_bypass(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let mov328 = IBootBase::encoded_mov_w8(0x328);
        let movk40 = u32::from_le_bytes(IBootBase::encoded_movk_w8_lsl16(0x40));
        for loc in binary::find_all(&buffer.original, &mov328, None) {
            if buffer.original_u32(loc + 4) != Some(movk40) {
                continue;
            }
            let mut step = loc + 8;
            while step < loc + 32 {
                let word = match buffer.original_u32(step) {
                    Some(word) => word,
                    None => {
                        step += 4;
                        continue;
                    }
                };
                if inst::is_bl(word) {
                    // `bl`, then a cbnz (either width) — NOP the cbnz.
                    if let Some(next) = buffer.original_u32(step + 4)
                        && next & 0x7F00_0000 == 0x3500_0000
                    {
                        records.emit(
                            buffer,
                            step + 4,
                            &nop(),
                            None,
                            &format!("{}-boot-panic_bypass", self.component()),
                            "panic bypass: NOP cbnz w0",
                        )?;
                        return Ok(());
                    }
                    break; // bl found but no cbnz — try the next mov candidate.
                }
                step += 4;
            }
        }
        Ok(())
    }

    // MARK: - 6. Bootx precondition (iBEC) (IBootPatchBootxPrecondition.swift)

    /// NOP the conditional branch gating the modern iBoot bootx-handoff panic.
    fn patch_bootx_precondition(
        &self,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let hash_getters = self.enumerate_hash_getters(buffer);
        let bit_getters = self.enumerate_bit_getters(buffer);
        if hash_getters.is_empty() || bit_getters.is_empty() {
            return Ok(());
        }
        let panic_blocks = self.enumerate_panic_blocks(buffer, &hash_getters);
        if panic_blocks.is_empty() {
            return Ok(());
        }

        let mut gates: HashSet<usize> = HashSet::new();
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 2 {
                continue;
            }
            for i in 1..insns.len() {
                let tbz = &insns[i];
                let prev = &insns[i - 1];
                if tbz.mnemonic != "tbz" {
                    continue;
                }
                // tbz w0, #0 (any target).
                match buffer.original_u32(tbz.address as usize) {
                    Some(word) if word & 0xFFF8_001F == 0x3600_0000 => {}
                    _ => continue,
                }
                let target = match tbz.detail.as_ref().and_then(|d| d.operands.get(2)) {
                    Some(operand) => operand.imm as usize,
                    None => continue,
                };
                if !panic_blocks.contains(&target) || prev.mnemonic != "bl" {
                    continue;
                }
                let bl_target = match prev.detail.as_ref().and_then(|d| d.operands.first()) {
                    Some(operand) => operand.imm as usize,
                    None => continue,
                };
                if bit_getters.contains(&bl_target) {
                    gates.insert(tbz.address as usize);
                }
            }
        }

        // Absent on pre-26.4 iBoot, and refused when ambiguous.
        if gates.len() != 1 {
            return Ok(());
        }
        let gate = *gates.iter().next().expect("one gate");
        records.emit(
            buffer,
            gate,
            &nop(),
            None,
            &format!("{}-boot-bootx_precondition", self.component()),
            "bootx precondition: NOP gate TBZ",
        )
    }

    /// 5-insn `MOVZ + 3×MOVK + RET` functions loading a 64-bit constant into one register.
    fn enumerate_hash_getters(&self, buffer: &Buffer) -> HashSet<usize> {
        let mut out = HashSet::new();
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 5 {
                continue;
            }
            for i in 0..insns.len() - 4 {
                if insns[i].mnemonic != "mov" && insns[i].mnemonic != "movz" {
                    continue;
                }
                if insns[i + 1].mnemonic != "movk"
                    || insns[i + 2].mnemonic != "movk"
                    || insns[i + 3].mnemonic != "movk"
                    || insns[i + 4].mnemonic != "ret"
                {
                    continue;
                }
                let mut regs = HashSet::new();
                let mut ok = true;
                for k in 0..4 {
                    match buffer.original_u32(insns[i + k].address as usize) {
                        Some(word) => {
                            regs.insert(inst::rd(word));
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && regs.len() == 1 {
                    out.insert(insns[i].address as usize);
                }
            }
        }
        out
    }

    /// 4-insn `ADRP + LDRB + UBFX (width=1) + RET` "return one bit of one byte" functions.
    fn enumerate_bit_getters(&self, buffer: &Buffer) -> HashSet<usize> {
        let mut out = HashSet::new();
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 4 {
                continue;
            }
            for i in 0..insns.len() - 3 {
                let mnems = [
                    insns[i].mnemonic.as_str(),
                    insns[i + 1].mnemonic.as_str(),
                    insns[i + 2].mnemonic.as_str(),
                    insns[i + 3].mnemonic.as_str(),
                ];
                if mnems != ["adrp", "ldrb", "ubfx", "ret"] {
                    continue;
                }
                let width_one = insns[i + 2]
                    .detail
                    .as_ref()
                    .and_then(|d| d.operands.get(3))
                    .is_some_and(|op| op.imm == 1);
                if width_one {
                    out.insert(insns[i].address as usize);
                }
            }
        }
        out
    }

    /// `BL <hash_getter> ; MOV W?, #<imm> ; BL <anything>` triples, by the first BL's offset.
    fn enumerate_panic_blocks(
        &self,
        buffer: &Buffer,
        hash_getters: &HashSet<usize>,
    ) -> HashSet<usize> {
        let mut out = HashSet::new();
        for insns in self.chunked_disasm(buffer) {
            if insns.len() < 3 {
                continue;
            }
            for i in 0..insns.len() - 2 {
                if insns[i].mnemonic != "bl" {
                    continue;
                }
                if insns[i + 1].mnemonic != "mov" && insns[i + 1].mnemonic != "movz" {
                    continue;
                }
                if insns[i + 2].mnemonic != "bl" {
                    continue;
                }
                let bl_target = match insns[i].detail.as_ref().and_then(|d| d.operands.first()) {
                    Some(operand) => operand.imm as usize,
                    None => continue,
                };
                if hash_getters.contains(&bl_target) {
                    out.insert(insns[i].address as usize);
                }
            }
        }
        out
    }

    // MARK: - 7. Display scale (LLB, iPad guests) (IBootPatchDisplayScale.swift)

    /// Replace LLB's `add wN, wN, #1` (boot-video scale + 1) with `mov wN, #scale`, so the guest's
    /// own artwork scale reaches `/chosen/display-scale`.
    fn patch_display_scale(
        &self,
        scale: u16,
        buffer: &mut Buffer,
        records: &mut Records,
    ) -> Result<(), BufferError> {
        let string_offset = match self.find_cstring(buffer, "display-scale") {
            Some(offset) => offset,
            None => return Ok(()),
        };
        let id = format!("{}-cfw-display_scale", self.component());

        for xref in self.find_adrp_add_references(buffer, string_offset) {
            let mut offset = xref + 8;
            let limit = (xref + 8 + 48 * 4).min(buffer.original.len().saturating_sub(12));
            while offset <= limit {
                if let Some(number) = self.display_scale_site(buffer, offset)
                    && let Some(replacement) = encoder::movz_w(number, scale, 0)
                {
                    records.emit(
                        buffer,
                        offset + 4,
                        &replacement,
                        None,
                        &id,
                        "display-scale: guest artwork scale instead of the boot video's",
                    )?;
                    return Ok(());
                }
                offset += 4;
            }
        }
        Ok(())
    }

    /// The register number of `ubfx wN, wM, #16, #8 ; add wN, wN, #1 ; str wN, [xK]` at `offset`.
    fn display_scale_site(&self, buffer: &Buffer, offset: usize) -> Option<u32> {
        let extract = self.decode_one(&buffer.original, offset)?;
        let increment = self.decode_one(&buffer.original, offset + 4)?;
        let store = self.decode_one(&buffer.original, offset + 8)?;
        // ubfx wN, wM, #16, #8
        let extract_detail = extract.detail.as_ref()?;
        if extract.mnemonic != "ubfx"
            || extract_detail.operands.len() != 4
            || extract_detail.operands[2].imm != 16
            || extract_detail.operands[3].imm != 8
        {
            return None;
        }
        let number = inst::rd(buffer.original_u32(offset)?);
        // add wN, wN, #1
        let inc_word = buffer.original_u32(offset + 4)?;
        if increment.mnemonic != "add"
            || inst::rd(inc_word) != number
            || inst::rn(inc_word) != number
            || inst::add_sub_imm12(inc_word) != 1
        {
            return None;
        }
        // str wN, [xK] (zero displacement)
        let store_detail = store.detail.as_ref()?;
        if store.mnemonic != "str"
            || store_detail.operands.len() != 2
            || inst::rd(buffer.original_u32(offset + 8)?) != number
            || store_detail.operands[1].mem.disp != 0
        {
            return None;
        }
        Some(number)
    }

    /// The offset of a NUL-terminated C string that begins on a string boundary.
    fn find_cstring(&self, buffer: &Buffer, text: &str) -> Option<usize> {
        let mut needle = text.as_bytes().to_vec();
        needle.push(0);
        binary::find_all(&buffer.original, &needle, None)
            .into_iter()
            .find(|&offset| offset == 0 || buffer.original[offset - 1] == 0)
    }

    /// ADRP+ADD pairs that materialise `target` (base address 0: the page arithmetic is the same
    /// at any page-aligned load address).
    fn find_adrp_add_references(&self, buffer: &Buffer, target: usize) -> Vec<usize> {
        let mut references = Vec::new();
        let mut offset = 0;
        while offset + 8 <= buffer.original.len() {
            let adrp = self.decode_one(&buffer.original, offset);
            let add = self.decode_one(&buffer.original, offset + 4);
            let matched = match (adrp, add) {
                (Some(adrp), Some(add)) if adrp.mnemonic == "adrp" && add.mnemonic == "add" => {
                    let adrp_word = buffer.original_u32(offset);
                    let add_word = buffer.original_u32(offset + 4);
                    let page = adrp
                        .detail
                        .as_ref()
                        .and_then(|d| d.operands.get(1))
                        .map(|op| op.imm);
                    let low = add
                        .detail
                        .as_ref()
                        .and_then(|d| d.operands.get(2))
                        .map(|op| op.imm);
                    match (adrp_word, add_word, page, low) {
                        (Some(adrp_word), Some(add_word), Some(page), Some(low)) => {
                            inst::rn(add_word) == inst::rd(adrp_word)
                                && (page + low) as usize == target
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            if matched {
                references.push(offset);
            }
            offset += 4;
        }
        references
    }
}

/// `cmp x8, #0x400` (SUBS XZR, X8, #0x400) as a raw word.
const CMP_X8_0X400: u32 = 0xF110_011F;

/// `mov x0, x22` (ORR X0, XZR, X22) as a raw word.
const MOV_X0_X22: u32 = 0xAA16_03E0;

/// `nop` as four little-endian bytes.
fn nop() -> [u8; 4] {
    arm64::encode_u32(constants::NOP)
}

/// `mov x0, #0` as four little-endian bytes.
fn mov_x0_0() -> [u8; 4] {
    arm64::encode_u32(constants::MOV_X0_0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::im4p::IM4P;
    use crate::oracle;

    #[test]
    fn mov_w8_encoders_match_the_pinned_words() {
        // movz w8, #0xA is the tolerated validation-type word in `constants`.
        assert_eq!(
            IBootBase::encoded_mov_w8(0xA),
            constants::MOV_W8_0XA.to_le_bytes()
        );
        // movk w8, #0x1234, lsl #16 sets hw=01 and Rd=8.
        assert_eq!(
            IBootBase::encoded_movk_w8_lsl16(0x1234),
            arm64::encode_u32(0x72A0_0000 | (0x1234 << 5) | 8)
        );
    }

    /// The chunked whole-image disassembly the iBoot shape searches walk must present, at the
    /// file offsets the oracle's iBSS records target, exactly the instructions those records
    /// patched — proof the base's windowing and addressing let the leaf searches find the sites.
    #[test]
    fn chunked_disasm_covers_the_oracle_ibss_sites() {
        let directory = match oracle::oracle_directory() {
            Some(directory) => directory,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping iBoot base oracle check");
                return;
            }
        };
        let path = directory.join("pristine/Firmware/dfu/iBSS.vresearch101.RELEASE.im4p");
        let bytes = std::fs::read(&path).expect("the pristine iBSS should be readable");
        let payload = IM4P::parse(bytes)
            .expect("the iBSS is an IM4P")
            .payload()
            .expect("the iBSS payload decodes");
        let buffer = Buffer::new(payload);

        let base = IBootBase::new(Mode::Ibss);
        let chunks = base.chunked_disasm(&buffer);
        assert!(
            !chunks.is_empty(),
            "the image should disassemble into chunks"
        );

        // The whole image is covered: every file offset decodes in some chunk to the exact
        // instruction at that address.
        let instruction_at = |address: u64| -> Option<String> {
            chunks.iter().flatten().find_map(|insn| {
                if insn.address == address {
                    Some(insn.disasm_string())
                } else {
                    None
                }
            })
        };

        // image4_callback: a `b.ne` immediately followed by `mov x0, x22` (the sites the leaf
        // patch rewrites to NOP / mov x0, #0).
        let bne = instruction_at(0x975c).expect("an instruction decodes at the image4 b.ne site");
        assert!(
            bne.starts_with("b.ne"),
            "expected b.ne at 0x975c, got {bne:?}"
        );
        let mov = instruction_at(0x9760).expect("an instruction decodes at the image4 mov site");
        assert_eq!(mov.trim(), "mov x0, x22", "expected mov x0, x22 at 0x9760");
    }
}
