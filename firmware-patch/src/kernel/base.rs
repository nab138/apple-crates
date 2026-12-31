// Ports FirmwarePatcher/Kernel/KernelPatcherBase.swift, KernelCustomFirmwarePatcherBase.swift and
// Kernel/BasePatches/{APFS,Security,Startup}/*.swift.
//
// `KernelBase` and `KernelCfwBase` are the shared infrastructure every kernel patcher extends: the
// Mach-O map, the ADRP/BL indices, string-reference and function-boundary search, panic discovery,
// symbol resolution, code-cave allocation and kext/fileset range lookup. `patch` below ports the
// leaf base patches (APFS, security, startup) of `KernelPatcher.findAll`, building a `KernelBase`
// and emitting each site through `Records`.

use std::collections::HashMap;

use macho::MachO;

use crate::arm64::inst::{rd, rm, rn};
use crate::arm64::{self, Instruction};
use crate::binary::{Buffer, FormatError, u32_le, u64_le};
use crate::component::{PatchError, Patches, Records};
use crate::context::{Context, Gate};

/// The word that marks a signed-function prologue, upstream's `ARM64.pacibspU32`.
const PACIBSP: u32 = arm64::constants::PACIBSP;
/// Branch-target landing pad placed ahead of `PACIBSP` on iOS 27+.
const BTI_C: u32 = arm64::constants::BTI_C;

/// An ADRP+ADD pair that materialises the address of a string, as `find_string_refs` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringRef {
    pub adrp_offset: usize,
    pub add_offset: usize,
}

/// A segment's virtual and file ranges, for VA↔offset translation and code-range discovery.
#[derive(Debug, Clone)]
struct Segment {
    name: String,
    vm_address: u64,
    vm_size: u64,
    file_offset: u64,
    file_size: u64,
}

/// A section's address, size and file offset, keyed in `sections` by `"segment,section"`.
#[derive(Debug, Clone, Copy)]
struct Section {
    size: u64,
    file_offset: u64,
}

/// A file-offset code range `[start, end)`.
pub type CodeRange = (usize, usize);

/// Base infrastructure for kernel patching: the Mach-O map and the pattern scanners every kernel
/// patcher shares. Build one with [`KernelBase::parse`], then call its search methods; a leaf
/// patch writes its sites through [`crate::component::Records`], not through this type.
pub struct KernelBase {
    /// Base virtual address of the `__TEXT` segment.
    base_va: u64,
    /// Executable file-offset ranges to scan.
    code_ranges: Vec<CodeRange>,
    segments: Vec<Segment>,
    /// Page address (file-offset page) → file offsets of the ADRP instructions targeting it.
    adrp_index: HashMap<u64, Vec<usize>>,
    /// BL target file offset → file offsets of its callers.
    bl_index: HashMap<usize, Vec<usize>>,
    /// Cached `_panic` file offset, once [`KernelBase::find_panic`] has run.
    panic_offset: Option<usize>,
}

impl KernelBase {
    /// Parse the kernelcache Mach-O, discover the base VA and code ranges and build the ADRP/BL
    /// indices. The indices read the untouched image, so they are valid for the whole patch run.
    pub fn parse(buffer: &Buffer) -> Result<KernelBase, PatchError> {
        let macho = MachO::parse(&buffer.original).map_err(|error| PatchError::Format {
            component: "kernelcache",
            source: FormatError::new(format!("the kernelcache is not a Mach-O: {error}")),
        })?;
        let slice = macho.slices().first().ok_or_else(|| PatchError::Format {
            component: "kernelcache",
            source: FormatError::new("the kernelcache has no Mach-O slice"),
        })?;
        let parsed = slice.segments().map_err(|error| PatchError::Format {
            component: "kernelcache",
            source: FormatError::new(format!("the kernelcache segments are unreadable: {error}")),
        })?;

        let mut segments = Vec::new();
        let mut sections = HashMap::new();
        for segment in &parsed {
            for section in &segment.sections {
                sections.insert(
                    format!("{},{}", section.segment_name, section.name),
                    Section {
                        size: section.size,
                        file_offset: u64::from(section.offset),
                    },
                );
            }
            segments.push(Segment {
                name: segment.name.clone(),
                vm_address: segment.vm_address,
                vm_size: segment.vm_size,
                file_offset: segment.file_offset,
                file_size: segment.file_size,
            });
        }

        let base_va = segments
            .iter()
            .find(|segment| segment.name == "__TEXT")
            .map(|segment| segment.vm_address)
            .unwrap_or(0);

        // __TEXT_EXEC if present (fileset kernelcache), otherwise __TEXT,__text.
        let mut code_ranges = Vec::new();
        if let Some(text_exec) = segments
            .iter()
            .find(|segment| segment.name == "__TEXT_EXEC")
        {
            code_ranges.push((
                text_exec.file_offset as usize,
                (text_exec.file_offset + text_exec.file_size) as usize,
            ));
        } else if let Some(text) = sections.get("__TEXT,__text") {
            code_ranges.push((
                text.file_offset as usize,
                (text.file_offset + text.size) as usize,
            ));
        }

        let mut base = KernelBase {
            base_va,
            code_ranges,
            segments,
            adrp_index: HashMap::new(),
            bl_index: HashMap::new(),
            panic_offset: None,
        };
        base.build_adrp_index(buffer);
        base.build_bl_index(buffer);
        Ok(base)
    }

    /// The `__TEXT` segment virtual address every flat file offset is measured from.
    pub fn base_va(&self) -> u64 {
        self.base_va
    }

    /// The executable file-offset ranges, as discovered from `__TEXT_EXEC` (or `__TEXT,__text`).
    pub fn code_ranges(&self) -> &[CodeRange] {
        &self.code_ranges
    }

    // MARK: - Index building

    /// Build the ADRP index: page address → the file offsets of the ADRP instructions that reach
    /// it. The page address is a file-offset page, matching upstream's flat PC model.
    fn build_adrp_index(&mut self, buffer: &Buffer) {
        self.adrp_index.clear();
        for &(start, end) in &self.code_ranges {
            let mut offset = start;
            while offset + 4 <= end {
                if let Some(insn) = u32_le(&buffer.original, offset)
                    && arm64::inst::is_adrp(insn)
                {
                    let page = adrp_page_address(insn, offset);
                    self.adrp_index.entry(page).or_default().push(offset);
                }
                offset += 4;
            }
        }
    }

    /// Build the BL index: target file offset → the file offsets of its callers.
    fn build_bl_index(&mut self, buffer: &Buffer) {
        self.bl_index.clear();
        for &(start, end) in &self.code_ranges {
            let mut offset = start;
            while offset + 4 <= end {
                if let Some(target) = self.decode_bl(buffer, offset) {
                    self.bl_index.entry(target).or_default().push(offset);
                }
                offset += 4;
            }
        }
    }

    // MARK: - String reference search

    /// Every ADRP+ADD reference to the string at `string_offset`, searching the whole image.
    pub fn find_string_refs(&self, buffer: &Buffer, string_offset: usize) -> Vec<StringRef> {
        let target_page = (string_offset as u64) & !0xFFF;
        let page_offset = (string_offset as u64) & 0xFFF;
        let adrp_offsets = match self.adrp_index.get(&target_page) {
            Some(offsets) => offsets,
            None => return Vec::new(),
        };
        let mut refs = Vec::new();
        for &adrp_off in adrp_offsets {
            // Look a few instructions ahead for an ADD with the matching page offset and register.
            let mut delta = 4;
            while delta <= 32 {
                let add_off = adrp_off + delta;
                if add_off + 4 > buffer.len() {
                    break;
                }
                let add_insn = match buffer.u32_at(add_off) {
                    Some(word) => word,
                    None => break,
                };
                if add_insn & 0xFF80_0000 == 0x9100_0000 {
                    let imm12 = (add_insn >> 10) & 0xFFF;
                    let adrp_rd = buffer.u32_at(adrp_off).map(arm64::inst::rd);
                    let add_rn = arm64::inst::rn(add_insn);
                    if adrp_rd == Some(add_rn) && imm12 == page_offset as u32 {
                        refs.push(StringRef {
                            adrp_offset: adrp_off,
                            add_offset: add_off,
                        });
                        break;
                    }
                }
                delta += 4;
            }
        }
        refs
    }

    /// The references of [`find_string_refs`](Self::find_string_refs) whose ADRP lies in `range`.
    pub fn find_string_refs_in_range(
        &self,
        buffer: &Buffer,
        string_offset: usize,
        range: CodeRange,
    ) -> Vec<StringRef> {
        self.find_string_refs(buffer, string_offset)
            .into_iter()
            .filter(|reference| reference.adrp_offset >= range.0 && reference.adrp_offset < range.1)
            .collect()
    }

    /// Find the C string `string`, then its ranged ADRP+ADD references; empty when not found.
    pub fn find_string_refs_for(
        &self,
        buffer: &Buffer,
        range: CodeRange,
        string: &str,
    ) -> Vec<StringRef> {
        match buffer.find_string(string, 0) {
            Some(offset) => self.find_string_refs_in_range(buffer, offset, range),
            None => Vec::new(),
        }
    }

    // MARK: - Branch helpers

    /// The target file offset of the BL at `offset`, or `None` when it is not an in-range BL.
    /// Calls through an arm64e `__auth_stubs` trampoline (`adrp x17; add x17; ldr x16, [x17];
    /// braa x16, x17`) are resolved through their `__auth_got` slot to the destination function.
    pub fn decode_bl(&self, buffer: &Buffer, offset: usize) -> Option<usize> {
        let insn = buffer.u32_at(offset)?;
        if !arm64::inst::is_bl(insn) {
            return None;
        }
        let target = branch_target(offset, insn, 26, buffer.len())?;
        Some(self.resolve_auth_stub(buffer, target).unwrap_or(target))
    }

    /// Resolve a 16-byte arm64e `__auth_stubs` trampoline (`ADRP x17; ADD x17; LDR x16, [x17];
    /// BRAA x16, x17`) through its `__auth_got` slot to an in-range code offset.
    fn resolve_auth_stub(&self, buffer: &Buffer, stub: usize) -> Option<usize> {
        let w0 = u32_le(&buffer.original, stub)?;
        if w0 & 0x9F00_001F != 0x9000_0011 {
            return None;
        }
        let w1 = u32_le(&buffer.original, stub.checked_add(4)?)?;
        let w2 = u32_le(&buffer.original, stub.checked_add(8)?)?;
        let w3 = u32_le(&buffer.original, stub.checked_add(12)?)?;
        if w1 & 0xFFC0_03FF != 0x9100_0231 || w2 & 0xFFC0_03FF != 0xF940_0230 || w3 != 0xD71F_0A11 {
            return None;
        }

        let stub_va = self.file_offset_to_va(stub)?;
        let immlo = ((w0 >> 29) & 0x3) as i64;
        let immhi = ((w0 >> 5) & 0x7_FFFF) as i64;
        let mut imm = (immhi << 2) | immlo;
        if imm & (1 << 20) != 0 {
            imm -= 1 << 21;
        }
        let page_delta = (imm << 12) as u64;
        let add_imm = u64::from((w1 >> 10) & 0xFFF);
        let ldr_imm = u64::from((w2 >> 10) & 0xFFF) * 8;
        let got_va = (stub_va & !0xFFF)
            .wrapping_add(page_delta)
            .wrapping_add(add_imm)
            .wrapping_add(ldr_imm);
        let got_off = self.va_to_file_offset(got_va)?;
        let raw = u64_le(&buffer.original, got_off)?;

        let target_off = self.va_to_file_offset(raw).or_else(|| {
            if raw & (1 << 62) != 0 {
                return None;
            }
            let target_va = self.base_va.checked_add(raw & 0x3FFF_FFFF)?;
            self.va_to_file_offset(target_va)
        })?;
        self.code_ranges
            .iter()
            .any(|&(start, end)| target_off >= start && target_off < end)
            .then_some(target_off)
    }

    /// Whether the instruction at `offset` is a BL targeting `target` (file offset).
    pub fn is_bl_to(&self, buffer: &Buffer, offset: usize, target: usize) -> bool {
        self.decode_bl(buffer, offset) == Some(target)
    }

    /// The conditional-branch target (the last immediate operand), or `None` when `instruction`
    /// is not one of the conditional branches that gate a panic path.
    pub fn conditional_branch_target(&self, instruction: &Instruction) -> Option<usize> {
        if !is_conditional_branch_mnemonic(&instruction.mnemonic) {
            return None;
        }
        let detail = instruction.detail.as_ref()?;
        detail
            .operands
            .iter()
            .rev()
            .find(|operand| operand.op_type == arm64::OperandType::Immediate)
            .map(|operand| operand.imm as usize)
    }

    // MARK: - Panic discovery

    /// Find `_panic` — prioritizing callers referencing `@%s:%d` over `%s:%d` — and cache it.
    /// Returns the file offset it settled on, mirroring upstream's heuristic and 3rd-most-called
    /// fallback.
    pub fn find_panic(&mut self, buffer: &Buffer) -> Option<usize> {
        let mut sorted: Vec<(usize, usize)> = self
            .bl_index
            .iter()
            .map(|(off, callers)| (*off, callers.len()))
            .collect();
        // Most-called first; ties broken by offset so the choice is deterministic.
        sorted.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));

        let candidates: Vec<usize> = sorted
            .iter()
            .take(15)
            .take_while(|&&(_, count)| count >= 2000)
            .map(|&(off, _)| off)
            .collect();

        for needle in [b"@%s:%d".as_slice(), b"%s:%d".as_slice()] {
            let best = candidates
                .iter()
                .enumerate()
                .filter_map(|(rank, &target_off)| {
                    let hits = self.bl_index[&target_off]
                        .iter()
                        .take(30)
                        .filter(|&&caller_off| {
                            self.caller_x0_c_string(buffer, caller_off)
                                .is_some_and(|text| contains(text, needle))
                        })
                        .count();
                    (hits >= 3).then_some((rank, target_off, hits))
                })
                // Highest hit count wins; ties keep the earlier (more-called, lower-offset) candidate.
                .max_by(|left, right| left.2.cmp(&right.2).then_with(|| right.0.cmp(&left.0)));
            if let Some((_, target_off, _)) = best {
                self.panic_offset = Some(target_off);
                return self.panic_offset;
            }
        }

        // Fallback: the 3rd most-called target, like the original Python.
        self.panic_offset = sorted
            .get(2)
            .map(|entry| entry.0)
            .or_else(|| sorted.first().map(|entry| entry.0));
        self.panic_offset
    }

    /// The cached `_panic` offset, if [`find_panic`](Self::find_panic) has run.
    pub fn panic_offset(&self) -> Option<usize> {
        self.panic_offset
    }

    /// The NUL-terminated string loaded into `x0` by `ADRP x0` + `ADD x0, x0, #imm` in the 8
    /// instructions before `caller_off` (up to 256 bytes from the original image).
    fn caller_x0_c_string<'a>(&self, buffer: &'a Buffer, caller_off: usize) -> Option<&'a [u8]> {
        let floor = caller_off.saturating_sub(32);
        let mut back = caller_off.checked_sub(4)?;
        while back >= floor {
            let add_insn = u32_le(&buffer.original, back)?;
            // ADD x0, x0, #imm (64-bit unshifted).
            if add_insn & 0xFFC0_03FF == 0x9100_0000 {
                let add_imm = ((add_insn >> 10) & 0xFFF) as isize;
                let adrp_off = back.checked_sub(4)?;
                let adrp_insn = u32_le(&buffer.original, adrp_off)?;
                // ADRP x0.
                if adrp_insn & 0x9F00_001F != 0x9000_0000 {
                    return None;
                }
                let immhi = (adrp_insn >> 5) & 0x7_FFFF;
                let immlo = (adrp_insn >> 29) & 0x3;
                let mut imm = ((immhi << 2) | immlo) as isize;
                if imm & (1 << 20) != 0 {
                    imm -= 1 << 21;
                }
                let pc_page = (adrp_off & !0xFFF) as isize;
                let str_foff = pc_page + (imm << 12) + add_imm;
                if str_foff < 0 {
                    return None;
                }
                let rest = buffer.original.get(str_foff as usize..)?;
                let window = &rest[..rest.len().min(256)];
                let end = window
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(window.len());
                return Some(&window[..end]);
            }
            if back == 0 {
                break;
            }
            back -= 4;
        }
        None
    }

    /// The offsets a call to the function starting at `func_start` may land on (`BTI C` landing
    /// pad ahead of `PACIBSP` on iOS 27+, the prologue itself, or `func_start + 4`).
    pub fn function_entries(&self, buffer: &Buffer, func_start: usize) -> Vec<usize> {
        let mut entries = vec![func_start, func_start + 4];
        if func_start >= 4 && buffer.u32_at(func_start - 4) == Some(BTI_C) {
            entries.push(func_start - 4);
        }
        entries
    }

    /// Whether the instruction at `offset` is a `BL` to the function at `func_start`, accepting
    /// either entry form (`BTI C` pad or `PACIBSP` prologue).
    pub fn is_call(&self, buffer: &Buffer, offset: usize, func_start: usize) -> bool {
        self.decode_bl(buffer, offset)
            .is_some_and(|target| self.function_entries(buffer, func_start).contains(&target))
    }

    /// A `BL` target normalised to where the function's body starts (`PACIBSP` past a `BTI C` pad).
    pub fn function_body(&self, buffer: &Buffer, entry: usize) -> usize {
        if entry + 8 <= buffer.len()
            && buffer.u32_at(entry) == Some(BTI_C)
            && buffer.u32_at(entry + 4) == Some(PACIBSP)
        {
            entry + 4
        } else {
            entry
        }
    }

    /// Every `BL` to the function at `func_start`, from the BL index across its entry points.
    pub fn callers_of(&self, buffer: &Buffer, func_start: usize) -> Vec<usize> {
        self.function_entries(buffer, func_start)
            .into_iter()
            .flat_map(|entry| self.bl_callers(entry).iter().copied())
            .collect()
    }

    // MARK: - Function discovery

    /// The start of the function containing `offset`: the nearest preceding PACIBSP, or the
    /// `STP x29, x30, [sp, #imm]` prologue, scanning back at most `max_back` bytes.
    pub fn find_function_start(
        &self,
        buffer: &Buffer,
        offset: usize,
        max_back: usize,
    ) -> Option<usize> {
        let stop = offset.saturating_sub(max_back);
        let mut scan = offset.wrapping_sub(4) & !3;
        while scan > stop {
            let insn = buffer.u32_at(scan)?;
            if insn == PACIBSP {
                return Some(scan);
            }
            // STP x29, x30, [sp, #imm] — a common frame-setup prologue.
            if insn & 0x7FC0_7FFF == 0x2900_7BFD {
                let inner_stop = scan.saturating_sub(0x24);
                let mut k = scan.wrapping_sub(4);
                while k > inner_stop {
                    if buffer.u32_at(k) == Some(PACIBSP) {
                        return Some(k);
                    }
                    if k < 4 {
                        break;
                    }
                    k -= 4;
                }
                return Some(scan);
            }
            if scan < 4 {
                break;
            }
            scan -= 4;
        }
        None
    }

    // MARK: - VA / offset conversion

    /// The virtual address a file offset maps to, through the segment that contains it.
    pub fn file_offset_to_va(&self, offset: usize) -> Option<u64> {
        for segment in &self.segments {
            let start = segment.file_offset as usize;
            let end = start + segment.file_size as usize;
            if offset >= start && offset < end {
                return Some(segment.vm_address + (offset - start) as u64);
            }
        }
        None
    }

    /// The file offset a virtual address maps to, through the segment that contains it.
    pub fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        for segment in &self.segments {
            if va >= segment.vm_address
                && va - segment.vm_address < segment.vm_size
                && va - segment.vm_address < segment.file_size
            {
                return Some((segment.file_offset + (va - segment.vm_address)) as usize);
            }
        }
        None
    }

    // MARK: - Kext range discovery

    /// The `__TEXT_EXEC.__text` file-offset range of the AMFI kext, or the full code range.
    pub fn amfi_text_range(&self, buffer: &Buffer) -> CodeRange {
        self.kext_text_range(buffer, "com.apple.driver.AppleMobileFileIntegrity")
    }

    /// The `__TEXT_EXEC.__text` file-offset range of the Sandbox kext, or the full code range.
    pub fn sandbox_text_range(&self, buffer: &Buffer) -> CodeRange {
        self.kext_text_range(buffer, "com.apple.security.sandbox")
    }

    /// The `__TEXT_EXEC.__text` file-offset range of the APFS kext, or the full code range.
    pub fn apfs_text_range(&self, buffer: &Buffer) -> CodeRange {
        self.kext_text_range(buffer, "com.apple.filesystems.apfs")
    }

    /// Look up a kext's `__TEXT_EXEC.__text` range through `__PRELINK_INFO` by bundle identifier,
    /// falling back to the whole kernel code range on any failure (a fileset kernelcache without a
    /// prelink dictionary always falls back, as upstream does).
    pub fn kext_text_range(&self, buffer: &Buffer, bundle_id: &str) -> CodeRange {
        let fallback = self
            .code_ranges
            .first()
            .copied()
            .unwrap_or((0, buffer.len()));
        self.kext_text_range_lookup(buffer, bundle_id)
            .unwrap_or(fallback)
    }

    /// The `__TEXT_EXEC.__text` range of `bundle_id` from `__PRELINK_INFO`, or `None` on any
    /// failure (the caller falls back to the whole code range).
    fn kext_text_range_lookup(&self, buffer: &Buffer, bundle_id: &str) -> Option<CodeRange> {
        let prelink = self
            .segments
            .iter()
            .find(|segment| segment.name == "__PRELINK_INFO")?;
        if prelink.file_size == 0 {
            return None;
        }
        let start = prelink.file_offset as usize;
        let end = (start + prelink.file_size as usize).min(buffer.len());
        let slice = buffer.data.get(start..end)?;
        let xml_start = find(slice, b"<?xml")?;
        let xml_end = find(slice, b"</plist>")?;
        let xml = &slice[xml_start..xml_end + b"</plist>".len()];
        let value = plist::Value::from_reader_xml(std::io::Cursor::new(xml)).ok()?;
        let items = value
            .as_dictionary()
            .and_then(|dict| dict.get("_PrelinkInfoDictionary"))
            .and_then(|value| value.as_array())?;
        items.iter().find_map(|item| {
            let dict = item.as_dictionary()?;
            if dict
                .get("CFBundleIdentifier")
                .and_then(|value| value.as_string())
                != Some(bundle_id)
            {
                return None;
            }
            let exec_addr = dict
                .get("_PrelinkExecutableLoadAddr")
                .and_then(prelink_address)?;
            if exec_addr <= self.base_va {
                return None;
            }
            let kext_foff = (exec_addr - self.base_va) as usize;
            if kext_foff >= buffer.len() {
                return None;
            }
            self.parse_kext_text_exec_range(buffer, kext_foff)
        })
    }

    /// Parse the embedded kext Mach-O at `kext_foff` and return its `__TEXT_EXEC.__text` range
    /// (its `__text` section, or the whole `__TEXT_EXEC` segment as a fallback).
    pub fn parse_kext_text_exec_range(
        &self,
        buffer: &Buffer,
        kext_foff: usize,
    ) -> Option<CodeRange> {
        let data = &buffer.data;
        if u32_le(data, kext_foff)? != 0xFEED_FACF {
            return None;
        }
        let ncmds = u32_le(data, kext_foff + 16)?;
        let mut off = kext_foff + 32;
        for _ in 0..ncmds {
            let cmd = u32_le(data, off)?;
            let cmdsize = u32_le(data, off + 4)? as usize;
            if cmdsize < 8 {
                break;
            }
            if cmd == 0x19 {
                // LC_SEGMENT_64.
                let seg_name = c_name(data.get(off + 8..off + 24)?);
                if seg_name == "__TEXT_EXEC" {
                    let vm_addr = u64_le(data, off + 24)?;
                    let file_size = u64_le(data, off + 48)?;
                    let nsects = u32_le(data, off + 64)?;
                    let mut sect_off = off + 72;
                    for _ in 0..nsects {
                        let sect_name = c_name(data.get(sect_off..sect_off + 16)?);
                        if sect_name == "__text" {
                            let sect_addr = u64_le(data, sect_off + 32)?;
                            let sect_size = u64_le(data, sect_off + 40)?;
                            if sect_addr < self.base_va {
                                break;
                            }
                            let sect_foff = (sect_addr - self.base_va) as usize;
                            return Some((sect_foff, sect_foff + sect_size as usize));
                        }
                        sect_off += 80;
                    }
                    if vm_addr < self.base_va {
                        break;
                    }
                    let seg_foff = (vm_addr - self.base_va) as usize;
                    return Some((seg_foff, seg_foff + file_size as usize));
                }
            }
            off += cmdsize;
        }
        None
    }

    // MARK: - Base-patch accessors (added for the leaf base patches)

    /// How many BL callers reach `target`, from the BL index.
    fn bl_caller_count(&self, target: usize) -> usize {
        self.bl_index.get(&target).map_or(0, Vec::len)
    }

    /// The BL callers of `target`, from the BL index.
    fn bl_callers(&self, target: usize) -> &[usize] {
        self.bl_index.get(&target).map_or(&[], Vec::as_slice)
    }

    /// Every BL target and its caller count, for the histogram scans.
    fn bl_targets(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.bl_index
            .iter()
            .map(|(target, callers)| (*target, callers.len()))
    }

    /// Whether `offset` lies in a known code range.
    fn in_code_range(&self, offset: usize) -> bool {
        self.code_ranges
            .iter()
            .any(|&(start, end)| offset >= start && offset < end)
    }

    /// Find the Sandbox `mac_policy_ops` table via the `mac_policy_conf` struct, exactly as
    /// `KernelPatchSandbox.findSandboxOpsTable`: the `\0Sandbox\0` and `Seatbelt sandbox policy`
    /// strings, then the `__DATA`/`__DATA_CONST` pointer pair whose low 43 bits reference them, and
    /// the `mpc_ops` pointer at +32.
    fn find_sandbox_ops_table(&self, buffer: &Buffer) -> Option<usize> {
        let sandbox_off = find_nul_prefixed_string(buffer, "Sandbox")?;
        let seatbelt_off = buffer.find_string("Seatbelt sandbox policy", 0)?;
        for segment in &self.segments {
            if segment.name != "__DATA_CONST" && segment.name != "__DATA" {
                continue;
            }
            if segment.file_size <= 40 {
                continue;
            }
            let seg_start = segment.file_offset as usize;
            let seg_end = seg_start + segment.file_size as usize;
            let mut i = seg_start;
            while i + 40 <= seg_end {
                let value0 = buffer.u64_at(i).unwrap_or(0);
                if value0 == 0 || value0 & (1 << 63) != 0 {
                    i += 8;
                    continue;
                }
                if (value0 & 0x7FF_FFFF_FFFF) as usize != sandbox_off {
                    i += 8;
                    continue;
                }
                let value1 = buffer.u64_at(i + 8).unwrap_or(0);
                if value1 & (1 << 63) != 0 || (value1 & 0x7FF_FFFF_FFFF) as usize != seatbelt_off {
                    i += 8;
                    continue;
                }
                let ops_value = buffer.u64_at(i + 32).unwrap_or(0);
                if ops_value & (1 << 63) != 0 {
                    i += 8;
                    continue;
                }
                let ops_off = (ops_value & 0x7FF_FFFF_FFFF) as usize;
                if ops_off > 0 && ops_off < buffer.len() {
                    return Some(ops_off);
                }
                i += 8;
            }
        }
        None
    }

    /// The Sandbox kext's `__TEXT_EXEC.__text` range, or `None` when `__PRELINK_INFO` lacks it —
    /// `KernelPatchSandbox.discoverSandboxTextRange`, which skips the range check on failure rather
    /// than falling back to the whole kernel.
    fn discover_sandbox_text_range(&self, buffer: &Buffer) -> Option<CodeRange> {
        self.kext_text_range_lookup(buffer, "com.apple.security.sandbox")
    }
}

/// Extended infrastructure for the custom-firmware kernel patchers (ports
/// `KernelCustomFirmwarePatcherBase.swift`): the symbol table, the code-cave finder, the
/// string-anchored function finders and the proc_info anchors. Wraps a [`KernelBase`]; a leaf CFW
/// patch reaches the base machinery through [`KernelCfwBase::base`].
pub struct KernelCfwBase {
    base: KernelBase,
    /// Symbol name → file offset (`n_value - base_va`), from every LC_SYMTAB including fileset
    /// members.
    symbols: HashMap<String, usize>,
    /// Cached `_proc_security_policy`: `None` not scanned, `Some(None)` scanned-not-found.
    proc_security_policy: Option<Option<usize>>,
}

impl KernelCfwBase {
    /// Parse the kernelcache and build the symbol table from every LC_SYMTAB.
    pub fn parse(buffer: &Buffer) -> Result<KernelCfwBase, PatchError> {
        let base = KernelBase::parse(buffer)?;
        let symbols = build_symbol_table(buffer, base.base_va);
        Ok(KernelCfwBase {
            base,
            symbols,
            proc_security_policy: None,
        })
    }

    /// The shared [`KernelBase`] machinery (string refs, branch decode, panic, VA conversion).
    pub fn base(&self) -> &KernelBase {
        &self.base
    }

    /// The shared [`KernelBase`], mutably, for the methods that fill its caches (`find_panic`).
    pub fn base_mut(&mut self) -> &mut KernelBase {
        &mut self.base
    }

    /// The file offset of a defined function symbol, or `None`.
    pub fn resolve_symbol(&self, name: &str) -> Option<usize> {
        self.symbols.get(name).copied()
    }

    /// The file offset of the first defined symbol whose name contains `needle`
    /// (`MachOParser.findSymbol(containing:)`), or `None`. Deterministic: the lowest offset wins.
    fn symbol_foff_containing(&self, needle: &str) -> Option<usize> {
        self.symbols
            .iter()
            .filter(|(name, _)| name.contains(needle))
            .map(|(_, offset)| *offset)
            .min()
    }

    /// How many symbols the table resolved.
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    // MARK: - Code cave

    /// A run of zeros / `0xFFFFFFFF` / UDF words in `__TEXT_EXEC` or `__TEXT_BOOT_EXEC` large
    /// enough for `size` bytes, aligned to `align`. Reads the working image so an earlier cave is
    /// not reused.
    pub fn find_code_cave(&self, buffer: &Buffer, size: usize, align: usize) -> Option<usize> {
        let exec_names = ["__TEXT_EXEC", "__TEXT_BOOT_EXEC"];
        let mut exec_ranges: Vec<CodeRange> = self
            .base
            .segments
            .iter()
            .filter(|segment| exec_names.contains(&segment.name.as_str()) && segment.file_size > 0)
            .map(|segment| {
                (
                    segment.file_offset as usize,
                    (segment.file_offset + segment.file_size) as usize,
                )
            })
            .collect();
        if exec_ranges.is_empty() {
            exec_ranges = self.base.code_ranges.clone();
        }
        exec_ranges.sort_by_key(|range| range.0);

        let needed = size.div_ceil(align) * align;
        for (range_start, range_end) in exec_ranges {
            let mut run_start: Option<usize> = None;
            let mut run_len = 0;
            let mut off = range_start;
            while off + 4 <= range_end {
                let value = buffer.u32_at(off).unwrap_or(1);
                if value == 0x0000_0000 || value == 0xFFFF_FFFF || value == 0xD420_0000 {
                    if run_start.is_none() {
                        run_start = Some(off);
                        run_len = 4;
                    } else {
                        run_len += 4;
                    }
                    if run_len >= needed {
                        return run_start;
                    }
                } else {
                    run_start = None;
                    run_len = 0;
                }
                off += 4;
            }
        }
        None
    }

    // MARK: - Function finders

    /// The end of the function at `func_start`: the next PACIBSP boundary, or `func_start +
    /// max_size` (clamped to the image). Reads the untouched image.
    pub fn find_func_end(&self, buffer: &Buffer, func_start: usize, max_size: usize) -> usize {
        let limit = (func_start + max_size).min(buffer.original.len());
        let mut off = func_start + 4;
        if func_start + 4 <= buffer.original.len()
            && u32_le(&buffer.original, func_start) == Some(BTI_C)
            && off + 4 <= limit
            && u32_le(&buffer.original, off) == Some(PACIBSP)
        {
            off += 4;
        }
        while off + 4 <= limit {
            if u32_le(&buffer.original, off) == Some(PACIBSP) {
                return off;
            }
            off += 4;
        }
        limit
    }

    /// The start of the first function that references `string`, optionally within `code_range`.
    pub fn find_func_by_string(
        &self,
        buffer: &Buffer,
        string: &str,
        code_range: Option<CodeRange>,
    ) -> Option<usize> {
        let string_offset = buffer.find_string(string, 0)?;
        let refs = match code_range {
            Some(range) => self
                .base
                .find_string_refs_in_range(buffer, string_offset, range),
            None => self.base.find_string_refs(buffer, string_offset),
        };
        let first = refs.first()?;
        self.base
            .find_function_start(buffer, first.adrp_offset, 0x4000)
    }

    // MARK: - proc_info anchors

    /// Find `_proc_security_policy` by its unique `movz w1, #0x3EA` (PRIV_GLOBAL_PROC_INFO)
    /// immediately ahead of a BL. When a kext shares the check, keep the function inside the
    /// kernel proper. Cached across calls.
    pub fn find_proc_security_policy(&mut self, buffer: &Buffer) -> Option<usize> {
        if let Some(cached) = self.proc_security_policy {
            return cached;
        }
        let raw = &buffer.original;
        let mut funcs: Vec<usize> = Vec::new();
        for &(start, end) in &self.base.code_ranges {
            let limit = end.min(raw.len()).saturating_sub(4);
            let mut off = start;
            while off <= limit {
                if let Some(insn) = u32_le(raw, off) {
                    // movz w1, #0x3EA.
                    if arm64::inst::is_movz_w(insn)
                        && arm64::inst::rd(insn) == 1
                        && arm64::inst::mov_imm16(insn) == 0x3EA
                    {
                        let bl_a = u32_le(raw, off + 4).unwrap_or(0);
                        let bl_b = u32_le(raw, off + 8).unwrap_or(0);
                        if (arm64::inst::is_bl(bl_a) || arm64::inst::is_bl(bl_b))
                            && let Some(func) = self.base.find_function_start(buffer, off, 0x4000)
                            && !funcs.contains(&func)
                        {
                            funcs.push(func);
                        }
                    }
                }
                off += 4;
            }
        }

        if funcs.len() > 1
            && let Some(kernel_text) = self.fileset_entry_text_range(buffer, "com.apple.kernel")
        {
            funcs.retain(|&func| func >= kernel_text.0 && func < kernel_text.1);
        }

        let result = if funcs.len() == 1 {
            funcs.first().copied()
        } else {
            None
        };
        self.proc_security_policy = Some(result);
        result
    }

    /// The `__TEXT_EXEC.__text` range of the fileset entry named `entry_id`
    /// (`com.apple.kernel` for the kernel proper), or `None`.
    pub fn fileset_entry_text_range(&self, buffer: &Buffer, entry_id: &str) -> Option<CodeRange> {
        let raw = &buffer.original;
        let ncmds = u32_le(raw, 16)?;
        let mut off = 32;
        for _ in 0..ncmds {
            let cmd = u32_le(raw, off)?;
            let cmdsize = u32_le(raw, off + 4)? as usize;
            if cmdsize < 8 || off + cmdsize > raw.len() {
                break;
            }
            // LC_FILESET_ENTRY: vmaddr +8, fileoff +16, entry_id name offset +24.
            if cmd == 0x8000_0035 && cmdsize >= 28 {
                let name_off = u32_le(raw, off + 24)? as usize;
                if name_off < cmdsize {
                    let name = c_name(&raw[off + name_off..off + cmdsize]);
                    if name == entry_id {
                        let member_off = u64_le(raw, off + 16)? as usize;
                        return self.base.parse_kext_text_exec_range(buffer, member_off);
                    }
                }
            }
            off += cmdsize;
        }
        None
    }

    /// The `__TEXT_EXEC` range as `(start, end)` file offsets, or the first code range.
    pub fn kern_text_range(&self) -> Option<CodeRange> {
        if let Some(segment) = self
            .base
            .segments
            .iter()
            .find(|segment| segment.name == "__TEXT_EXEC" && segment.file_size > 0)
        {
            return Some((
                segment.file_offset as usize,
                (segment.file_offset + segment.file_size) as usize,
            ));
        }
        self.base.code_ranges.first().copied()
    }

    // MARK: - Branch / pointer decode helpers

    /// The target of an unconditional `B` at `offset`, or `None`.
    pub fn decode_b_branch(&self, buffer: &Buffer, offset: usize) -> Option<usize> {
        let insn = buffer.u32_at(offset)?;
        if insn & 0x7C00_0000 != 0x1400_0000 {
            return None;
        }
        branch_target(offset, insn, 26, buffer.len())
    }

    /// Whether `offset` falls within any known code range.
    pub fn is_in_code_range(&self, offset: usize) -> bool {
        self.base
            .code_ranges
            .iter()
            .any(|&(start, end)| offset >= start && offset < end)
    }

    /// Decode a `B`, `BL`, `B.cond`, `CBZ` or `CBNZ` at `offset`: `(target, is_conditional)`.
    pub fn decode_branch_target(&self, buffer: &Buffer, offset: usize) -> Option<(usize, bool)> {
        let insn = buffer.u32_at(offset)?;
        let op6 = insn >> 26;
        if op6 == 0b000101 || op6 == 0b100101 {
            return branch_target(offset, insn, 26, buffer.len()).map(|target| (target, false));
        }
        // B.cond: [31:24]=0x54, bit[4]=0.
        if insn >> 24 == 0x54 && insn & 0x10 == 0 {
            return cond_branch_target(offset, insn, buffer.len()).map(|target| (target, true));
        }
        // CBZ/CBNZ, W or X.
        let cbz_class = insn & 0x7F00_0000;
        if cbz_class == 0x3400_0000
            || cbz_class == 0x3500_0000
            || cbz_class == 0xB400_0000
            || cbz_class == 0xB500_0000
        {
            return cond_branch_target(offset, insn, buffer.len()).map(|target| (target, true));
        }
        None
    }

    /// Decode an arm64e auth-rebase chained-fixup pointer to a file offset, or `None`.
    pub fn decode_chained_ptr(&self, buffer: &Buffer, raw: u64) -> Option<usize> {
        if raw & (1 << 63) == 0 {
            return None;
        }
        let target = (raw & 0x3FFF_FFFF) as usize;
        if target > 0 && target < buffer.len() {
            Some(target)
        } else {
            None
        }
    }
}

// MARK: - Free helpers

/// The file-offset page an ADRP at `offset` addresses, in upstream's flat PC model.
fn adrp_page_address(insn: u32, offset: usize) -> u64 {
    let immhi = (insn >> 5) & 0x7_FFFF;
    let immlo = (insn >> 29) & 0x3;
    let imm21 = (immhi << 2) | immlo;
    let signed = (((imm21 << 11) as i32) >> 11) as i64;
    ((offset as u64) & !0xFFF).wrapping_add((signed << 12) as u64)
}

/// The target file offset of a PC-relative branch whose immediate is the low `imm_bits` bits in
/// 4-byte units, or `None` when it lands outside the image.
fn branch_target(offset: usize, insn: u32, imm_bits: u32, len: usize) -> Option<usize> {
    let mask = (1u32 << imm_bits) - 1;
    let imm = insn & mask;
    let shift = 32 - imm_bits;
    let signed = (((imm << shift) as i32) >> shift) as i64;
    let target = offset as i64 + signed * 4;
    if target >= 0 && (target as usize) + 4 <= len {
        Some(target as usize)
    } else {
        None
    }
}

/// The target of a 19-bit-immediate conditional branch (B.cond/CBZ/CBNZ) at `offset`.
fn cond_branch_target(offset: usize, insn: u32, len: usize) -> Option<usize> {
    let imm19 = (insn >> 5) & 0x7_FFFF;
    let signed = (((imm19 << 13) as i32) >> 13) as i64;
    let target = offset as i64 + signed * 4;
    if target >= 0 && (target as usize) + 4 <= len {
        Some(target as usize)
    } else {
        None
    }
}

/// The conditional-branch mnemonics upstream treats as gates on a panic path.
fn is_conditional_branch_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "b.eq"
            | "b.ne"
            | "b.cs"
            | "b.hs"
            | "b.cc"
            | "b.lo"
            | "b.mi"
            | "b.pl"
            | "b.vs"
            | "b.vc"
            | "b.hi"
            | "b.ls"
            | "b.ge"
            | "b.lt"
            | "b.gt"
            | "b.le"
            | "b.al"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
    )
}

/// A NUL-trimmed name from a fixed-width Mach-O name field.
fn c_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Whether `haystack` contains `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

/// The first offset of `needle` in `haystack`, or `None`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// A prelink load address, however the plist encodes the integer.
fn prelink_address(value: &plist::Value) -> Option<u64> {
    value
        .as_unsigned_integer()
        .or_else(|| value.as_signed_integer().map(|signed| signed as u64))
}

/// Build the symbol table from the top-level LC_SYMTAB and every LC_FILESET_ENTRY member's
/// LC_SYMTAB, mapping each defined section symbol to `n_value - base_va`. Reads the untouched
/// image, so the table reflects unpatched data.
fn build_symbol_table(buffer: &Buffer, base_va: u64) -> HashMap<String, usize> {
    let raw = &buffer.original;
    let mut symbols = HashMap::new();
    let ncmds = match u32_le(raw, 16) {
        Some(ncmds) => ncmds,
        None => return symbols,
    };

    // Pass 1: the top-level LC_SYMTAB.
    let mut off = 32;
    for _ in 0..ncmds {
        let (cmd, cmdsize) = match (u32_le(raw, off), u32_le(raw, off + 4)) {
            (Some(cmd), Some(cmdsize)) => (cmd, cmdsize),
            _ => break,
        };
        if cmdsize < 8 {
            break;
        }
        if cmd == 0x2 {
            parse_symtab(raw, off, base_va, &mut symbols);
        }
        off += cmdsize as usize;
    }

    // Pass 2: each LC_FILESET_ENTRY member's own LC_SYMTAB.
    off = 32;
    for _ in 0..ncmds {
        let (cmd, cmdsize) = match (u32_le(raw, off), u32_le(raw, off + 4)) {
            (Some(cmd), Some(cmdsize)) => (cmd, cmdsize),
            _ => break,
        };
        if cmdsize < 8 {
            break;
        }
        if cmd == 0x8000_0035
            && let Some(member_off) = u64_le(raw, off + 16)
        {
            parse_fileset_symtab(raw, member_off as usize, base_va, &mut symbols);
        }
        off += cmdsize as usize;
    }

    symbols
}

/// Parse the LC_SYMTAB whose command starts at `cmd_off` (an absolute symoff/stroff pair into the
/// whole image), adding its defined section symbols.
fn parse_symtab(raw: &[u8], cmd_off: usize, base_va: u64, symbols: &mut HashMap<String, usize>) {
    let (symoff, nsyms, stroff) = match (
        u32_le(raw, cmd_off + 8),
        u32_le(raw, cmd_off + 12),
        u32_le(raw, cmd_off + 16),
    ) {
        (Some(symoff), Some(nsyms), Some(stroff)) => (symoff, nsyms, stroff),
        _ => return,
    };
    parse_nlist(
        raw,
        symoff as usize,
        nsyms as usize,
        stroff as usize,
        base_va,
        symbols,
    );
}

/// Parse a fileset member's LC_SYMTAB, found by walking the member Mach-O header at `member_off`.
fn parse_fileset_symtab(
    raw: &[u8],
    member_off: usize,
    base_va: u64,
    symbols: &mut HashMap<String, usize>,
) {
    if u32_le(raw, member_off) != Some(0xFEED_FACF) {
        return;
    }
    let ncmds = match u32_le(raw, member_off + 16) {
        Some(ncmds) => ncmds,
        None => return,
    };
    let mut off = member_off + 32;
    for _ in 0..ncmds {
        let (cmd, cmdsize) = match (u32_le(raw, off), u32_le(raw, off + 4)) {
            (Some(cmd), Some(cmdsize)) => (cmd, cmdsize),
            _ => break,
        };
        if cmdsize < 8 {
            break;
        }
        if cmd == 0x2 {
            parse_symtab(raw, off, base_va, symbols);
        }
        off += cmdsize as usize;
    }
}

/// Add every defined section symbol (`n_type & 0x0E == 0x0E`, non-zero value) of an nlist64 array,
/// mapping its name to the flat file offset `n_value - base_va`.
fn parse_nlist(
    raw: &[u8],
    symoff: usize,
    nsyms: usize,
    stroff: usize,
    base_va: u64,
    symbols: &mut HashMap<String, usize>,
) {
    let size = raw.len();
    for index in 0..nsyms {
        let entry = symoff + index * 16;
        if entry + 16 > size {
            break;
        }
        let n_strx = match u32_le(raw, entry) {
            Some(n_strx) => n_strx,
            None => break,
        };
        let n_type = raw[entry + 4];
        let n_value = match u64_le(raw, entry + 8) {
            Some(n_value) => n_value,
            None => break,
        };
        if n_type & 0x0E != 0x0E || n_value == 0 {
            continue;
        }
        let name_off = stroff + n_strx as usize;
        if name_off >= size {
            continue;
        }
        let mut name_end = name_off;
        while name_end < size && name_end - name_off < 512 && raw[name_end] != 0 {
            name_end += 1;
        }
        if name_end <= name_off {
            continue;
        }
        let foff = n_value.wrapping_sub(base_va) as i64;
        if foff >= 0
            && (foff as usize) < size
            && let Ok(name) = std::str::from_utf8(&raw[name_off..name_end])
        {
            symbols.insert(name.to_string(), foff as usize);
        }
    }
}

/// Run the kernel base patches (APFS, security, startup), in `KernelPatcher.findAll` order.
///
/// Builds a [`KernelCfwBase`] (Mach-O map, ADRP/BL indices, symbol table) and discovers `_panic`
/// once, then emits every allowed site through [`Records`]. A site that is genuinely absent is not
/// an error — upstream's patch methods return `false` and `findAll` moves on — so an un-found
/// optional site leaves the buffer untouched rather than failing the component.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut cfw = KernelCfwBase::parse(buffer)?;
    cfw.base_mut().find_panic(buffer);
    let mut records = Records::new("kernelcache", context);

    patch_apfs_root_snapshot(&cfw, buffer, &mut records)?; // 1
    patch_apfs_seal_broken(&cfw, buffer, &mut records)?; // 2
    patch_bsd_init_rootvp(&cfw, buffer, &mut records)?; // 3
    patch_launch_constraints(&cfw, buffer, &mut records)?; // 4-5
    patch_debugger(&cfw, buffer, &mut records)?; // 6-7
    patch_post_validation_nop(&cfw, buffer, &mut records)?; // 8
    patch_post_validation_cmp(&cfw, buffer, &mut records)?; // 9
    patch_dyld_policy(&cfw, buffer, &mut records)?; // 10-11
    patch_apfs_graft(&cfw, buffer, &mut records)?; // 12
    patch_apfs_vfsop_mount_cmp(&cfw, buffer, &mut records)?; // 13
    patch_apfs_mount_upgrade_checks(&cfw, buffer, &mut records)?; // 14
    patch_handle_fsioc_graft(&cfw, buffer, &mut records)?; // 15
    patch_handle_get_dev_by_role(&cfw, buffer, &mut records)?; // 16
    patch_sandbox(&cfw, buffer, &mut records)?; // 17-26

    // EXC_GUARD (Mach port guard) disable: on the dev variant always, and otherwise only when the
    // plan turns `kernel-boot-thread_guard_violation` on — pinned to an iOS 18 base. Mirrors
    // `if isDev || applyExcGuard` with `applyExcGuard = isEnabled(..., fallback: baseIs18)`.
    if applies_exc_guard(context) {
        patch_exc_guard(&cfw, buffer, &mut records)?;
    }

    Ok(records.finish())
}

/// Whether the EXC_GUARD disable runs: the plan's say on `kernel-boot-thread_guard_violation`, or,
/// when no plan restricts the patcher, an iOS 18 base (upstream's `baseIs18` fallback).
fn applies_exc_guard(context: &Context) -> bool {
    match &context.gate {
        Gate::Unrestricted => context.ios_major() == Some(18),
        Gate::Plan { .. } => context.is_enabled("kernel-boot-thread_guard_violation"),
    }
}

/// Convenience: `NOP`/`RET`/… as the four little-endian bytes a patch writes.
fn word(value: u32) -> [u8; 4] {
    arm64::encode_u32(value)
}

// MARK: - Patch 1: _apfs_vfsop_mount root snapshot (KernelPatchApfsSnapshot.swift)

fn patch_apfs_root_snapshot(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let apfs = base.apfs_text_range(buffer);
    let mut refs = base.find_string_refs_for(buffer, apfs, "Rooting from snapshot with xid");
    if refs.is_empty() {
        refs = base.find_string_refs_for(buffer, apfs, "Failed to find the root snapshot");
    }
    for reference in refs {
        let scan_end = (reference.add_offset + 0x200).min(buffer.len().saturating_sub(4));
        let mut scan = reference.add_offset;
        while scan <= scan_end {
            if let Some(insn) = buffer.u32_at(scan)
                && is_test_bit_branch(insn)
                && tb_bit(insn) == 5
            {
                records.emit(
                    buffer,
                    scan,
                    &word(arm64::constants::NOP),
                    None,
                    "kernel-boot-apfs_root_snapshot",
                    "NOP tbz/tbnz #5 (sealed vol check) [_apfs_vfsop_mount]",
                )?;
                return Ok(());
            }
            scan += 4;
        }
    }
    Ok(())
}

// MARK: - Patch 2: _authapfs_seal_is_broken (KernelPatchApfsSeal.swift)

fn patch_apfs_seal_broken(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string("root volume seal is broken", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let apfs = base.apfs_text_range(buffer);
    let refs = base.find_string_refs_in_range(buffer, str_off, apfs);
    let panic_off = match base.panic_offset() {
        Some(offset) => offset,
        None => return Ok(()),
    };

    for reference in refs {
        // The BL to _panic within 0x40 bytes of the ADD.
        let bl_scan_end = (reference.add_offset + 0x40).min(buffer.len().saturating_sub(4));
        let mut bl_off = None;
        let mut scan = reference.add_offset;
        while scan <= bl_scan_end {
            if base.is_bl_to(buffer, scan, panic_off) {
                bl_off = Some(scan);
                break;
            }
            scan += 4;
        }
        let confirmed_bl = match bl_off {
            Some(offset) => offset,
            None => continue,
        };

        // A conditional branch, scanning back from the ADRP, whose target lands in the error block.
        let err_lo = reference.adrp_offset.saturating_sub(0x40);
        let err_hi = confirmed_bl + 4;
        let back_limit = reference.adrp_offset.saturating_sub(0x200);
        let mut back = reference.adrp_offset.wrapping_sub(4);
        while back >= back_limit {
            if let Some(insn) = buffer.u32_at(back)
                && let Some(target) = conditional_branch_target(back, insn, buffer.len())
                && target >= err_lo
                && target <= err_hi
            {
                records.emit(
                    buffer,
                    back,
                    &word(arm64::constants::NOP),
                    None,
                    "kernel-boot-apfs_seal_broken",
                    "NOP cond branch (seal broken) [_authapfs_seal_is_broken]",
                )?;
                return Ok(());
            }
            if back < 4 {
                break;
            }
            back -= 4;
        }
    }
    Ok(())
}

// MARK: - Patch 3: _bsd_init rootvp (KernelPatchBsdInit.swift)

fn patch_bsd_init_rootvp(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let panic_off = match base.panic_offset() {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let str_off = match buffer.find_string("rootvp not authenticated after mounting", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);

    for reference in refs {
        // BL _panic within 0x40 bytes of the ADD.
        let fwd_limit = (reference.add_offset + 0x40).min(buffer.len().saturating_sub(4));
        let mut bl_panic = None;
        let mut scan = reference.add_offset;
        while scan <= fwd_limit {
            if base.decode_bl(buffer, scan) == Some(panic_off) {
                bl_panic = Some(scan);
                break;
            }
            scan += 4;
        }
        let bl_panic = match bl_panic {
            Some(offset) => offset,
            None => continue,
        };

        // A conditional branch, back from the ADRP, into [blPanic - 0x40, blPanic + 4).
        let err_lo = bl_panic.saturating_sub(0x40);
        let err_hi = bl_panic + 4;
        let back_limit = reference.adrp_offset.saturating_sub(0x400);
        let mut back = reference.adrp_offset.wrapping_sub(4);
        while back >= back_limit {
            if back + 4 <= buffer.len()
                && let Some(insn) = buffer.u32_at(back)
                && let Some(target) = conditional_branch_target(back, insn, buffer.len())
                && target >= err_lo
                && target < err_hi
            {
                let va = base.file_offset_to_va(back);
                records.emit(
                    buffer,
                    back,
                    &word(arm64::constants::NOP),
                    va,
                    "kernel-boot-bsd_init_rootvp",
                    "NOP cond branch (rootvp auth) [_bsd_init]",
                )?;
                return Ok(());
            }
            if back < 4 {
                break;
            }
            back -= 4;
        }
    }
    Ok(())
}

// MARK: - Patches 4-5: _proc_check_launch_constraints (KernelPatchLaunchConstraints.swift)

fn patch_launch_constraints(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string("AMFI: Validation Category info", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let amfi = base.amfi_text_range(buffer);
    let refs = base.find_string_refs_in_range(buffer, str_off, amfi);

    for reference in refs {
        if let Some(func_start) = base.find_function_start(buffer, reference.adrp_offset, 0x4000) {
            let va0 = base.file_offset_to_va(func_start);
            let va1 = base.file_offset_to_va(func_start + 4);
            records.emit(
                buffer,
                func_start,
                &word(arm64::constants::MOV_W0_0),
                va0,
                "kernel-boot-launch_constraints.mov",
                "mov w0,#0 [_proc_check_launch_constraints]",
            )?;
            records.emit(
                buffer,
                func_start + 4,
                &word(arm64::constants::RET),
                va1,
                "kernel-boot-launch_constraints.ret",
                "ret [_proc_check_launch_constraints]",
            )?;
            return Ok(());
        }
    }
    Ok(())
}

// MARK: - Patches 6-7: _PE_i_can_has_debugger (KernelPatchDebugger.swift)

fn patch_debugger(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();

    // Strategy 1: a symbol whose name contains PE_i_can_has_debugger, whose entry is neither zero
    // nor a NOP.
    if let Some(func_off) = cfw.symbol_foff_containing("PE_i_can_has_debugger")
        && func_off + 4 < buffer.len()
    {
        let first = buffer.u32_at(func_off).unwrap_or(0);
        if first != 0 && first != arm64::constants::NOP {
            emit_debugger(base, buffer, records, func_off)?;
            return Ok(());
        }
    }

    // Strategy 2: the BL-histogram candidate.
    let hist = find_debugger_by_bl_histogram(base, buffer);
    if let Some(off) = hist {
        emit_debugger(base, buffer, records, off)?;
        return Ok(());
    }

    // Strategy 3: a full code-range scan with the same heuristics.
    if let Some(off) = find_debugger_by_full_scan(base, buffer) {
        emit_debugger(base, buffer, records, off)?;
    }
    Ok(())
}

fn emit_debugger(
    base: &KernelBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
    offset: usize,
) -> Result<(), PatchError> {
    let va = base.file_offset_to_va(offset);
    records.emit(
        buffer,
        offset,
        &word(arm64::constants::MOV_X0_1),
        va,
        "kernel-cfw-debugger.mov_x0_1",
        "mov x0,#1 [_PE_i_can_has_debugger]",
    )?;
    records.emit(
        buffer,
        offset + 4,
        &word(arm64::constants::RET),
        va.map(|address| address + 4),
        "kernel-cfw-debugger.ret",
        "ret [_PE_i_can_has_debugger]",
    )?;
    Ok(())
}

/// The BL target with the most callers in `[50, 250]` whose entry is `ADRP x8`, preceded by a
/// function boundary, with an `LDR wN, [x8, …]` in its prologue.
fn find_debugger_by_bl_histogram(base: &KernelBase, buffer: &Buffer) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (target, count) in base.bl_targets() {
        if !(50..=250).contains(&count) {
            continue;
        }
        if !base.in_code_range(target) || target + 4 >= buffer.len() || target & 3 != 0 {
            continue;
        }
        if !is_adrp_x8(buffer.u32_at(target).unwrap_or(0)) {
            continue;
        }
        if target >= 4 && !is_function_boundary(buffer.u32_at(target - 4).unwrap_or(0)) {
            continue;
        }
        if !has_w_ldr_from_x8(buffer, target) {
            continue;
        }
        if best.is_none_or(|(_, best_count)| count > best_count) {
            best = Some((target, count));
        }
    }
    best.map(|(target, _)| target)
}

/// The linear-sweep fallback: the same heuristics with the BL-count filter applied afterwards.
fn find_debugger_by_full_scan(base: &KernelBase, buffer: &Buffer) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for &(range_start, range_end) in base.code_ranges() {
        let mut off = range_start;
        while off + 12 <= range_end {
            let first = buffer.u32_at(off).unwrap_or(0);
            if is_adrp_x8(first)
                && (off < 4 || is_function_boundary(buffer.u32_at(off - 4).unwrap_or(0)))
                && has_w_ldr_from_x8(buffer, off)
            {
                let count = base.bl_caller_count(off);
                if (50..=250).contains(&count)
                    && best.is_none_or(|(_, best_count)| count > best_count)
                {
                    best = Some((off, count));
                }
            }
            off += 4;
        }
    }
    best.map(|(off, _)| off)
}

/// Whether a `cmp w0, #imm` can be the "reject unless SHA-256" gate (`CS_HASHTYPE_SHA1 == 1` is
/// never a candidate).
pub(crate) fn is_sha256_reject_compare(immediate: u32) -> bool {
    immediate != 1
}

// MARK: - Patch 8: post-validation NOP TBNZ (KernelPatchPostValidation.swift)

fn patch_post_validation_nop(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string("TXM [Error]: CodeSignature", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);
    let disasm = arm64::Disassembler::new().ok();

    // Primary shape: `ldrb wM, [xN, #imm] ; tbnz wM, #0, <extra validation>` within 0x100 bytes.
    if let Some(disasm) = disasm.as_ref() {
        for reference in &refs {
            let scan_end = (reference.add_offset + 0x100).min(buffer.len().saturating_sub(8));
            let mut scan = reference.add_offset;
            while scan <= scan_end {
                let insns = disasm.disassemble(&buffer.original[scan..], scan as u64, 2);
                if insns.len() == 2 {
                    let (load, branch) = (&insns[0], &insns[1]);
                    if let (Some(load_detail), Some(branch_detail)) =
                        (load.detail.as_ref(), branch.detail.as_ref())
                    {
                        let (load_ops, bits) = (&load_detail.operands, &branch_detail.operands);
                        if load.mnemonic == "ldrb"
                            && load_ops.len() == 2
                            && load_ops[0].op_type == arm64::OperandType::Register
                            && load_ops[1].op_type == arm64::OperandType::Memory
                            && branch.mnemonic == "tbnz"
                            && bits.len() == 3
                            && bits[0].op_type == arm64::OperandType::Register
                            && bits[0].reg == load_ops[0].reg
                            && bits[1].op_type == arm64::OperandType::Immediate
                            && bits[1].imm == 0
                        {
                            let site = scan + 4;
                            let va = base.file_offset_to_va(site);
                            let desc = format!(
                                "NOP {} {} [txm post-validation]",
                                branch.mnemonic, branch.operand_string
                            );
                            records.emit(
                                buffer,
                                site,
                                &word(arm64::constants::NOP),
                                va,
                                "kernel-boot-post_validation.nop_tbnz",
                                &desc,
                            )?;
                            return Ok(());
                        }
                    }
                }
                scan += 4;
            }
        }
    }

    // iOS 18 fallback: `cmp wN, #1 ; b.eq` in place of `tbnz wN, #0`.
    for reference in &refs {
        let scan_end = (reference.add_offset + 0x40).min(buffer.len().saturating_sub(8));
        let mut scan = reference.add_offset;
        while scan <= scan_end {
            let cmp = buffer.u32_at(scan).unwrap_or(0);
            let branch = buffer.u32_at(scan + 4).unwrap_or(0);
            if is_cmp_w_imm1(cmp) && is_beq(branch) {
                let site = scan + 4;
                let va = base.file_offset_to_va(site);
                records.emit(
                    buffer,
                    site,
                    &word(arm64::constants::NOP),
                    va,
                    "kernel-boot-post_validation.nop_tbnz",
                    "NOP b.eq [txm post-validation]",
                )?;
                return Ok(());
            }
            scan += 4;
        }
    }
    Ok(())
}

// MARK: - Patch 9: post-validation CMP w0,w0 (KernelPatchPostValidation.swift)

fn patch_post_validation_cmp(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string("AMFI: code signature validation failed", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);

    let mut seen_funcs: Vec<usize> = Vec::new();
    let mut hits: Vec<usize> = Vec::new();

    for reference in refs {
        let caller_start = match base.find_function_start(buffer, reference.adrp_offset, 0x4000) {
            Some(start) if !seen_funcs.contains(&start) => start,
            _ => continue,
        };
        seen_funcs.push(caller_start);
        let caller_end = next_function_boundary(buffer, caller_start, 0x2000);

        // The BL targets in the caller body.
        let mut bl_targets: Vec<usize> = Vec::new();
        let mut scan = caller_start;
        while scan < caller_end {
            if scan > caller_start && buffer.u32_at(scan) == Some(PACIBSP) {
                break;
            }
            if let Some(target) = base.decode_bl(buffer, scan)
                && !bl_targets.contains(&target)
            {
                bl_targets.push(target);
            }
            scan += 4;
        }
        bl_targets.sort_unstable();

        for bl_target in bl_targets {
            if !base.in_code_range(bl_target) {
                continue;
            }
            let target = base.function_body(buffer, bl_target);
            let callee_end = next_function_boundary(buffer, target, 0x200);
            let mut off = target;
            while off + 4 < callee_end {
                if off > target && buffer.u32_at(off) == Some(PACIBSP) {
                    break;
                }
                let i0 = buffer.u32_at(off).unwrap_or(0);
                let i1 = buffer.u32_at(off + 4).unwrap_or(0);
                if is_cmp_w0_imm(i0)
                    && is_sha256_reject_compare(arm64::inst::add_sub_imm12(i0))
                    && is_bne(i1)
                {
                    // A BL within two instructions before the CMP.
                    let mut has_bl_before = false;
                    let mut back = off.wrapping_sub(4);
                    while back + 4 >= off.saturating_sub(4) && back >= target {
                        if base.decode_bl(buffer, back).is_some() {
                            has_bl_before = true;
                            break;
                        }
                        if back < target + 4 || back < 4 {
                            break;
                        }
                        back -= 4;
                    }
                    if has_bl_before && !hits.contains(&off) {
                        hits.push(off);
                    }
                }
                off += 4;
            }
        }
    }

    if hits.len() == 1 {
        let patch_off = hits[0];
        let va = base.file_offset_to_va(patch_off);
        records.emit(
            buffer,
            patch_off,
            &word(arm64::constants::CMP_W0_W0),
            va,
            "kernel-boot-post_validation.cmp_w0_w0",
            "cmp w0,w0 (was cmp w0,#imm) [postValidation]",
        )?;
    }
    Ok(())
}

// MARK: - Patches 10-11: _check_dyld_policy_internal (KernelPatchDyldPolicy.swift)

fn patch_dyld_policy(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string(
        "com.apple.developer.swift-playgrounds-app.development-build",
        0,
    ) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);

    for reference in refs {
        // Back from the ADRP, the BLs each followed by a conditional branch on w0/x0.
        let mut bls: Vec<(usize, usize)> = Vec::new();
        let scan_start = reference.adrp_offset.saturating_sub(80);
        let mut back = reference.adrp_offset.wrapping_sub(4);
        while back >= scan_start {
            if back + 4 <= buffer.len()
                && let Some(target) = base.decode_bl(buffer, back)
                && is_cond_branch_on_reg0(buffer.u32_at(back + 4).unwrap_or(0))
            {
                bls.push((back, target));
            }
            if back < 4 {
                break;
            }
            back -= 4;
        }

        if bls.len() < 2 {
            continue;
        }
        // Closest to the ADRP is @2, the next @1; they must call different functions.
        let bl2 = bls[0];
        let bl1 = bls[1];
        if bl1.1 == bl2.1 {
            continue;
        }
        let va1 = base.file_offset_to_va(bl1.0);
        let va2 = base.file_offset_to_va(bl2.0);
        records.emit(
            buffer,
            bl1.0,
            &word(arm64::constants::MOV_W0_1),
            va1,
            "kernel-boot-dyld_policy.1",
            "mov w0,#1 (was BL) [_check_dyld_policy_internal @1]",
        )?;
        records.emit(
            buffer,
            bl2.0,
            &word(arm64::constants::MOV_W0_1),
            va2,
            "kernel-boot-dyld_policy.2",
            "mov w0,#1 (was BL) [_check_dyld_policy_internal @2]",
        )?;
        return Ok(());
    }
    Ok(())
}

// MARK: - Patch 12: _apfs_graft (KernelPatchApfsGraft.swift)

fn patch_apfs_graft(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    // The exact `\0apfs_graft\0` C symbol; the offset is the character after the leading NUL.
    let str_off = match find_exact(buffer, b"\x00apfs_graft\x00") {
        Some(found) => found + 1,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);
    if refs.is_empty() {
        return Ok(());
    }
    let vrh_func = match find_validate_root_hash_func(base, buffer) {
        Some(func) => func,
        None => return Ok(()),
    };

    for reference in refs {
        let Some(graft_start) = base.find_function_start(buffer, reference.adrp_offset, 0x4000)
        else {
            continue;
        };
        let scan_end = (graft_start + 0x2000).min(buffer.len().saturating_sub(4));
        let mut scan = graft_start;
        while scan <= scan_end {
            if scan > graft_start + 8 && buffer.u32_at(scan) == Some(PACIBSP) {
                break;
            }
            if base.is_call(buffer, scan, vrh_func) {
                let va = base.file_offset_to_va(scan);
                records.emit(
                    buffer,
                    scan,
                    &word(arm64::constants::MOV_W0_0),
                    va,
                    "kernel-boot-apfs_graft",
                    "mov w0,#0 [_apfs_graft]",
                )?;
                return Ok(());
            }
            scan += 4;
        }
    }
    Ok(())
}

/// `validate_on_disk_root_hash`, via `authenticate_root_hash` (<=26.x) or `validate_root_hash` (27+).
fn find_validate_root_hash_func(base: &KernelBase, buffer: &Buffer) -> Option<usize> {
    for (with_nul, bare) in [
        (
            &b"authenticate_root_hash\x00"[..],
            &b"authenticate_root_hash"[..],
        ),
        (&b"validate_root_hash\x00"[..], &b"validate_root_hash"[..]),
    ] {
        let Some(str_off) = find_exact(buffer, with_nul).or_else(|| find_exact(buffer, bare))
        else {
            continue;
        };
        let Some(first) = base.find_string_refs(buffer, str_off).into_iter().next() else {
            continue;
        };
        if let Some(start) = base.find_function_start(buffer, first.adrp_offset, 0x4000) {
            return Some(start);
        }
    }
    None
}

// MARK: - Patch 13: _apfs_vfsop_mount cmp x0,x0 (KernelPatchApfsMount.swift)

fn patch_apfs_vfsop_mount_cmp(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let apfs = base.apfs_text_range(buffer);
    let str_off = match buffer.find_string("apfs_mount_upgrade_checks", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs_in_range(buffer, str_off, apfs);
    let first = match refs.first() {
        Some(reference) => *reference,
        None => return Ok(()),
    };
    let func_start = match base.find_function_start(buffer, first.adrp_offset, 0x4000) {
        Some(start) => start,
        None => return Ok(()),
    };

    // The BL callers of _apfs_mount_upgrade_checks, from the index or a manual scan.
    let mut callers: Vec<usize> = base.callers_of(buffer, func_start);
    if callers.is_empty() {
        for &(range_start, range_end) in base.code_ranges() {
            let mut off = range_start;
            while off + 4 <= range_end {
                if base.is_call(buffer, off, func_start) {
                    callers.push(off);
                }
                off += 4;
            }
        }
    }

    for caller in callers {
        if caller < apfs.0 || caller >= apfs.1 {
            continue;
        }
        let caller_func_start = base.find_function_start(buffer, caller, 0x4000);
        let scan_start =
            caller_func_start.unwrap_or_else(|| caller.saturating_sub(0x800).max(apfs.0));
        let scan_end = (caller + 0x100).min(apfs.1);
        let mut scan = scan_start;
        while scan + 4 <= scan_end {
            let insn = buffer.u32_at(scan).unwrap_or(0);
            // cmp x0, Xm (register), Xm != x0.
            if is_cmp_reg_x0(insn) && rm(insn) != 0 {
                let va = base.file_offset_to_va(scan);
                records.emit(
                    buffer,
                    scan,
                    &word(arm64::constants::CMP_X0_X0),
                    va,
                    "kernel-boot-apfs_vfsop_mount.cmp_x0_x0",
                    "cmp x0,x0 (was cmp x0,Xm) [_apfs_vfsop_mount]",
                )?;
                return Ok(());
            }
            scan += 4;
        }
    }
    Ok(())
}

// MARK: - Patch 14: _apfs_mount_upgrade_checks mov w0,#0 (KernelPatchApfsMount.swift)

fn patch_apfs_mount_upgrade_checks(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let apfs = base.apfs_text_range(buffer);
    let str_off = match buffer.find_string("apfs_mount_upgrade_checks", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs_in_range(buffer, str_off, apfs);
    let first = match refs.first() {
        Some(reference) => *reference,
        None => return Ok(()),
    };
    let func_start = match base.find_function_start(buffer, first.adrp_offset, 0x4000) {
        Some(start) => start,
        None => return Ok(()),
    };

    let limit = (func_start + 0x200).min(buffer.len());
    let mut scan = func_start;
    while scan + 4 <= limit {
        if scan > func_start + 8 && buffer.u32_at(scan) == Some(PACIBSP) {
            break;
        }
        if let Some(bl_target) = base.decode_bl(buffer, scan)
            && is_leaf_function(buffer, bl_target)
        {
            let next_off = scan + 4;
            let next = buffer.u32_at(next_off).unwrap_or(0);
            // tbnz w0, #N.
            if next_off + 4 <= buffer.len()
                && is_tbnz(next)
                && (next >> 31) & 1 == 0
                && rd(next) == 0
            {
                let va = base.file_offset_to_va(next_off);
                records.emit(
                    buffer,
                    next_off,
                    &word(arm64::constants::MOV_W0_0),
                    va,
                    "kernel-boot-apfs_mount_upgrade_checks.mov_w0_0",
                    "mov w0,#0 [_apfs_mount_upgrade_checks]",
                )?;
                return Ok(());
            }
        }
        scan += 4;
    }
    Ok(())
}

/// Whether the function at `func_off` returns within `0x20` bytes (RET/RETAA/RETAB).
fn is_leaf_function(buffer: &Buffer, func_off: usize) -> bool {
    let limit = (func_off + 0x20).min(buffer.len());
    let mut scan = func_off;
    while scan + 4 <= limit {
        let insn = buffer.u32_at(scan).unwrap_or(0);
        if insn == arm64::constants::RET
            || insn == arm64::constants::RETAA
            || insn == arm64::constants::RETAB
        {
            return true;
        }
        scan += 4;
    }
    false
}

// MARK: - Patch 15: _handle_fsioc_graft mov w0,#0 (KernelPatchApfsMount.swift)

fn patch_handle_fsioc_graft(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let apfs = base.apfs_text_range(buffer);
    let fsioc_str = match find_exact(buffer, b"\x00handle_fsioc_graft\x00") {
        Some(found) => found + 1,
        None => return Ok(()),
    };
    let fsioc_refs = base.find_string_refs_in_range(buffer, fsioc_str, apfs);
    if fsioc_refs.is_empty() {
        return Ok(());
    }

    let val_str = match buffer.find_string("validate_payload_and_manifest", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let val_refs = base.find_string_refs_in_range(buffer, val_str, apfs);
    let val_ref = match val_refs.first() {
        Some(reference) => *reference,
        None => return Ok(()),
    };
    let val_func = match base.find_function_start(buffer, val_ref.adrp_offset, 0x4000) {
        Some(start) => start,
        None => return Ok(()),
    };

    for fsioc_ref in fsioc_refs {
        let Some(fsioc_start) = base.find_function_start(buffer, fsioc_ref.adrp_offset, 0x4000)
        else {
            continue;
        };
        let scan_end = (fsioc_start + 0x400).min(buffer.len());
        let mut scan = fsioc_start;
        while scan + 4 <= scan_end {
            if scan > fsioc_start + 8 && buffer.u32_at(scan) == Some(PACIBSP) {
                break;
            }
            if base.is_call(buffer, scan, val_func) {
                let va = base.file_offset_to_va(scan);
                records.emit(
                    buffer,
                    scan,
                    &word(arm64::constants::MOV_W0_0),
                    va,
                    "kernel-boot-handle_fsioc_graft.mov_w0_0",
                    "mov w0,#0 [_handle_fsioc_graft]",
                )?;
                return Ok(());
            }
            scan += 4;
        }
    }
    Ok(())
}

// MARK: - Patch 16: handle_get_dev_by_role entitlement gate (KernelPatchApfsMount.swift)

fn patch_handle_get_dev_by_role(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let apfs = base.apfs_text_range(buffer);
    let str_off = match buffer.find_string("com.apple.apfs.get-dev-by-role", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs_in_range(buffer, str_off, apfs);
    if refs.is_empty() {
        return Ok(());
    }

    // The deny blocks load both a stable panic message and the routine's own name; the name
    // excludes the adjacent keybag handler.
    let msg_refs = string_ref_set(
        base,
        buffer,
        apfs,
        &[
            "%s:%d: %s This operation needs entitlement",
            "%s:%d: %s lookup takes place out of a volume group, but the source volume is in one",
        ],
    );
    let name_refs = string_ref_set(base, buffer, apfs, &["handle_get_dev_by_role"]);

    for reference in &refs {
        let func_start = match base.find_function_start(buffer, reference.adrp_offset, 0x4000) {
            Some(start) => start,
            None => continue,
        };
        let func_end = (func_start + 0x1200).min(buffer.len());

        let mut candidates: Vec<(usize, usize)> = Vec::new();
        let mut scan = func_start;
        while scan + 4 <= func_end {
            let insn = buffer.u32_at(scan).unwrap_or(0);
            // cbz/cbnz on x0/w0 whose target lands in this function.
            if is_compare_branch(insn)
                && rd(insn) == 0
                && let Some(target) = cond_branch_target(scan, insn, buffer.len())
                && target > scan
                && target >= func_start
                && target < func_end
            {
                let span_end = (target + 0x40).min(func_end);
                let in_span =
                    |set: &[usize]| set.iter().any(|&adrp| adrp >= target && adrp < span_end);
                if in_span(&msg_refs)
                    && in_span(&name_refs)
                    && !candidates.iter().any(|&(off, _)| off == scan)
                {
                    candidates.push((scan, target));
                }
            }
            scan += 4;
        }

        if !candidates.is_empty() {
            for (off, target) in candidates {
                let va = base.file_offset_to_va(off);
                let id = format!("kernel-boot-handle_get_dev_by_role.gate_{off:X}");
                let description =
                    format!("NOP [handle_get_dev_by_role entitlement gate -> 0x{target:X}]");
                records.emit(
                    buffer,
                    off,
                    &word(arm64::constants::NOP),
                    va,
                    &id,
                    &description,
                )?;
            }
            return Ok(());
        }
    }
    Ok(())
}

/// The ADRP offsets of every reference to any of `needles`, in `range`.
fn string_ref_set(
    base: &KernelBase,
    buffer: &Buffer,
    range: CodeRange,
    needles: &[&str],
) -> Vec<usize> {
    let mut refs = Vec::new();
    for needle in needles {
        if let Some(str_off) = buffer.find_string(needle, 0) {
            for reference in base.find_string_refs_in_range(buffer, str_off, range) {
                if !refs.contains(&reference.adrp_offset) {
                    refs.push(reference.adrp_offset);
                }
            }
        }
    }
    refs
}

// MARK: - Patches 17-26: Sandbox MACF hooks (KernelPatchSandbox.swift)

fn patch_sandbox(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let ops_table = match base.find_sandbox_ops_table(buffer) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let sandbox_range = base.discover_sandbox_text_range(buffer);

    // name, mac_policy_ops index, patch-set declaration.
    let hooks = [
        (
            "file_check_mmap",
            36usize,
            "kernel-cfw-sandbox_file_check_mmap",
        ),
        (
            "mount_check_mount",
            87,
            "kernel-boot-sandbox_mount_check_mount",
        ),
        (
            "mount_check_remount",
            88,
            "kernel-boot-sandbox_mount_check_remount",
        ),
        (
            "mount_check_umount",
            91,
            "kernel-cfw-sandbox_mount_check_umount",
        ),
        (
            "vnode_check_rename",
            120,
            "kernel-cfw-sandbox_vnode_check_rename",
        ),
    ];

    for (name, index, decl) in hooks {
        let entry_off = ops_table + index * 8;
        if entry_off + 8 > buffer.len() {
            continue;
        }
        let raw = buffer.u64_at(entry_off).unwrap_or(0);
        let func_off = match decode_sandbox_chained_ptr(raw, base.base_va()) {
            Some(offset) => offset,
            None => continue,
        };
        if let Some((start, end)) = sandbox_range
            && (func_off < start || func_off >= end)
        {
            continue;
        }
        let va = base.file_offset_to_va(func_off);
        records.emit(
            buffer,
            func_off,
            &word(arm64::constants::MOV_X0_0),
            va,
            &format!("{decl}.mov_x0_0"),
            &format!("mov x0,#0 [_hook_{name}]"),
        )?;
        records.emit(
            buffer,
            func_off + 4,
            &word(arm64::constants::RET),
            va.map(|address| address + 4),
            &format!("{decl}.ret"),
            &format!("ret [_hook_{name}]"),
        )?;
    }
    Ok(())
}

/// Decode a sandbox `mac_policy_ops` chained-fixup pointer to a file offset: an authenticated
/// rebase keeps the file offset in its low 32 bits; a plain rebase reconstructs the VA from the
/// low 43 and the high 8 bits. `None` for a NULL or below-base pointer.
fn decode_sandbox_chained_ptr(value: u64, base_va: u64) -> Option<usize> {
    if value == 0 {
        return None;
    }
    if value & (1 << 63) != 0 {
        return Some((value & 0xFFFF_FFFF) as usize);
    }
    let low43 = value & 0x7FF_FFFF_FFFF;
    let high8 = (value >> 43) & 0xFF;
    let full_va = (high8 << 56) | low43;
    (full_va > base_va).then(|| (full_va - base_va) as usize)
}

// MARK: - Patch 26: EXC_GUARD disable (KernelPatchExcGuard.swift)

fn patch_exc_guard(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records<'_>,
) -> Result<(), PatchError> {
    let base = cfw.base();
    let str_off = match buffer.find_string("com.apple.security.only-one-exception-port", 0) {
        Some(offset) => offset,
        None => return Ok(()),
    };
    let refs = base.find_string_refs(buffer, str_off);
    let add_off = match refs.first() {
        Some(reference) => reference.add_offset,
        None => return Ok(()),
    };

    let scan_start = add_off.saturating_sub(200);
    let scan_end = (add_off + 400).min(buffer.len().saturating_sub(4));
    let disasm = arm64::Disassembler::new().ok();

    // Precise shape: the BL after `mrs x0, tpidr_el1` whose argument set-up carries the Mach-port
    // guard type (the guard call), falling back to the one with a short argument set-up
    // (`current_thread()`).
    if let Some(disasm) = disasm.as_ref() {
        let mut guard_callees: Vec<usize> = Vec::new();
        let mut current_thread_callees: Vec<usize> = Vec::new();
        let mut off = scan_start;
        while off < scan_end {
            if let Some(target) = base.decode_bl(buffer, off)
                && target > 0
                && target + 0x80 <= buffer.len()
                && buffer.u32_at(target) == Some(PACIBSP)
            {
                let body = buffer.bytes(target, 0x20 * 4).unwrap_or(&[]);
                let insns = disasm.disassemble(body, target as u64, 0x20);
                for (index, insn) in insns.iter().enumerate() {
                    if insn.mnemonic != "mrs"
                        || insn.operand_string.to_lowercase() != "x0, tpidr_el1"
                    {
                        continue;
                    }
                    let following: Vec<&Instruction> =
                        insns.iter().skip(index + 1).take(10).collect();
                    let call = following.iter().find(|insn| insn.mnemonic == "bl");
                    let call = match call {
                        Some(call) => *call,
                        None => continue,
                    };
                    let callee = match base.decode_bl(buffer, call.address as usize) {
                        Some(callee)
                            if callee > 0
                                && callee + 4 <= buffer.len()
                                && buffer.u32_at(callee) == Some(PACIBSP) =>
                        {
                            callee
                        }
                        _ => continue,
                    };
                    let argument_setup: Vec<&&Instruction> = following
                        .iter()
                        .take_while(|insn| insn.address < call.address)
                        .collect();
                    if argument_setup
                        .iter()
                        .any(|insn| sets_mach_port_guard_type(insn))
                    {
                        push_unique(&mut guard_callees, callee);
                    }
                    if argument_setup.len() < 6 {
                        push_unique(&mut current_thread_callees, callee);
                    }
                }
            }
            off += 4;
        }
        let callees = if guard_callees.is_empty() {
            current_thread_callees
        } else {
            guard_callees
        };
        if callees.len() == 1 {
            let inner = callees[0];
            let va = base.file_offset_to_va(inner);
            records.emit(
                buffer,
                inner,
                &word(arm64::constants::RET),
                va,
                "kernel-boot-thread_guard_violation",
                "PACIBSP->RET (disable guard violation delivery)",
            )?;
            return Ok(());
        }
    }

    // Fallback shape: a BL whose target starts with PACIBSP, contains a TBZ/TBNZ in its first 20
    // instructions, then a BL to another PACIBSP-prologue function (thread_guard_violation).
    let mut off = scan_start;
    while off < scan_end {
        let target = match base.decode_bl(buffer, off) {
            Some(target) if target > 0 && target + 40 <= buffer.len() => target,
            _ => {
                off += 4;
                continue;
            }
        };
        if buffer.u32_at(target) != Some(PACIBSP) {
            off += 4;
            continue;
        }
        let mut has_tb = false;
        let mut inner = None;
        let mut delta = 4;
        while delta <= 20 * 4 {
            let ioff = target + delta;
            if ioff + 4 > buffer.len() {
                break;
            }
            let iraw = buffer.u32_at(ioff).unwrap_or(0);
            if iraw & 0x7E00_0000 == 0x3600_0000 {
                has_tb = true;
            }
            if has_tb && arm64::inst::is_bl(iraw) {
                if let Some(bt) = branch_target(ioff, iraw, 26, buffer.len())
                    && buffer.u32_at(bt) == Some(PACIBSP)
                {
                    inner = Some(bt);
                }
                break;
            }
            delta += 4;
        }
        if let Some(inner) = inner {
            let va = base.file_offset_to_va(inner);
            records.emit(
                buffer,
                inner,
                &word(arm64::constants::RET),
                va,
                "kernel-boot-thread_guard_violation",
                "PACIBSP->RET (disable guard violation delivery)",
            )?;
            return Ok(());
        }
        off += 4;
    }
    Ok(())
}

/// Whether `insn` is `movk xN, #imm, lsl #48` whose top bits are GUARD_TYPE_MACH_PORT.
fn sets_mach_port_guard_type(insn: &Instruction) -> bool {
    let detail = match insn.detail.as_ref() {
        Some(detail) => detail,
        None => return false,
    };
    if insn.mnemonic != "movk" || detail.operands.len() != 2 {
        return false;
    }
    let destination = detail.operands[0];
    let immediate = detail.operands[1];
    destination.op_type == arm64::OperandType::Register
        && immediate.op_type == arm64::OperandType::Immediate
        && immediate.shift.shift_type == arm64::ShiftType::Lsl
        && immediate.shift.amount == 48
        && (immediate.imm >> 13) == 0x1
}

fn push_unique(items: &mut Vec<usize>, value: usize) {
    if !items.contains(&value) {
        items.push(value);
    }
}

// MARK: - Shared helpers

/// The first offset of `pattern` in the working image, or `None` (`Data.range(of:)`).
fn find_exact(buffer: &Buffer, pattern: &[u8]) -> Option<usize> {
    memchr::memmem::find(&buffer.data, pattern)
}

/// `\0<string>\0`, the offset of the first character (after the leading NUL).
fn find_nul_prefixed_string(buffer: &Buffer, string: &str) -> Option<usize> {
    let mut pattern = vec![0u8];
    pattern.extend_from_slice(string.as_bytes());
    pattern.push(0);
    find_exact(buffer, &pattern).map(|found| found + 1)
}

/// The next PACIBSP boundary after `start` (exclusive), or `start + max_size` (clamped).
fn next_function_boundary(buffer: &Buffer, start: usize, max_size: usize) -> usize {
    let limit = (start + max_size).min(buffer.len());
    let mut off = start + 4;
    if buffer.u32_at(start) == Some(BTI_C)
        && off + 4 <= limit
        && buffer.u32_at(off) == Some(PACIBSP)
    {
        off += 4;
    }
    while off < limit {
        if buffer.u32_at(off) == Some(PACIBSP) {
            return off;
        }
        off += 4;
    }
    limit
}

// MARK: - Raw instruction predicates (ARM64Inst-style, for the pattern scanners)

/// TBZ or TBNZ ([30:24] = 0110110 / 0110111, bit 31 free).
fn is_test_bit_branch(word: u32) -> bool {
    let op = (word >> 24) & 0x7F;
    op == 0x36 || op == 0x37
}

/// TBNZ ([30:24] = 0110111).
fn is_tbnz(word: u32) -> bool {
    (word >> 24) & 0x7F == 0x37
}

/// The bit index a TBZ/TBNZ tests: `b5:b40`.
fn tb_bit(word: u32) -> u32 {
    (((word >> 31) & 1) << 5) | ((word >> 19) & 0x1F)
}

/// CBZ or CBNZ, 32- or 64-bit (top byte 0x34/0x35/0xB4/0xB5).
fn is_compare_branch(word: u32) -> bool {
    matches!(word >> 24, 0x34 | 0x35 | 0xB4 | 0xB5)
}

/// B.cond (not AL-with-NV): [31:24] = 0x54, bit4 = 0, cond != 0b1111.
fn is_cond_branch(word: u32) -> bool {
    (word & 0xFF00_0010) == 0x5400_0000 && (word & 0xF) != 0xF
}

/// B.EQ ([31:24] = 0x54, cond = 0000).
fn is_beq(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x5400_0000
}

/// B.NE ([31:24] = 0x54, cond = 0001).
fn is_bne(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x5400_0001
}

/// CMP w0, #imm ≡ SUBS WZR, W0, #imm (Rn = 0, Rd = 31).
fn is_cmp_w0_imm(word: u32) -> bool {
    (word & 0xFFC0_03FF) == 0x7100_001F
}

/// CMP wN, #1 ≡ SUBS WZR, Wn, #1 (Rn free, imm12 = 1, Rd = 31).
fn is_cmp_w_imm1(word: u32) -> bool {
    (word & 0xFFFF_FC1F) == 0x7100_041F
}

/// CMP x0, Xm ≡ SUBS XZR, X0, Xm (shifted register, Rn = 0, Rd = 31).
fn is_cmp_reg_x0(word: u32) -> bool {
    (word & 0xFF20_001F) == 0xEB00_001F && rn(word) == 0
}

/// ADRP x8 — the `_PE_i_can_has_debugger` prologue's first instruction.
fn is_adrp_x8(word: u32) -> bool {
    arm64::inst::is_adrp(word) && rd(word) == 8
}

/// A function-boundary word (RET/RETAA/RETAB/PACIBSP).
fn is_function_boundary(word: u32) -> bool {
    arm64::constants::FUNCTION_BOUNDARIES.contains(&word)
}

/// LDR wN, [x8, #imm] within the first `8` instructions after `func_off`.
fn has_w_ldr_from_x8(buffer: &Buffer, func_off: usize) -> bool {
    for step in 1..=8 {
        let off = func_off + step * 4;
        if off + 4 > buffer.len() {
            break;
        }
        let insn = buffer.u32_at(off).unwrap_or(0);
        if insn & 0xFFC0_0000 == 0xB940_0000 && rn(insn) == 8 {
            return true;
        }
    }
    false
}

/// A conditional branch (CBZ/CBNZ/TBZ/TBNZ) on register 0, the dyld-policy gate shape.
fn is_cond_branch_on_reg0(word: u32) -> bool {
    (is_compare_branch(word) || is_test_bit_branch(word)) && rd(word) == 0
}

/// The branch target of a B.cond/CBZ/CBNZ/TBZ/TBNZ at `offset` — the last immediate operand, as
/// `conditionalBranchTarget` reads it. `None` when the word is not one of these.
fn conditional_branch_target(offset: usize, word: u32, len: usize) -> Option<usize> {
    if is_cond_branch(word) || is_compare_branch(word) {
        cond_branch_target(offset, word, len)
    } else if is_test_bit_branch(word) {
        tb_branch_target(offset, word, len)
    } else {
        None
    }
}

/// The target of a 14-bit-immediate test-bit branch (TBZ/TBNZ) at `offset`.
fn tb_branch_target(offset: usize, word: u32, len: usize) -> Option<usize> {
    let imm14 = (word >> 5) & 0x3FFF;
    let signed = (((imm14 << 18) as i32) >> 18) as i64;
    let target = offset as i64 + signed * 4;
    if target >= 0 && (target as usize) + 4 <= len {
        Some(target as usize)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::im4p::IM4P;
    use crate::oracle;

    /// Load the pristine kernelcache from the oracle directory, unwrapping the IM4P, or `None`
    /// when the oracle is unset (so the test passes on a checkout with no firmware).
    fn pristine_kernelcache() -> Option<Buffer> {
        let directory = oracle::oracle_directory()?;
        let path = directory.join("pristine/kernelcache.research.vphone600");
        let bytes = std::fs::read(&path).expect("the pristine kernelcache should be readable");
        let payload = IM4P::parse(bytes)
            .expect("the kernelcache is an IM4P")
            .payload()
            .expect("the IM4P payload decompresses");
        Some(Buffer::new(payload))
    }

    /// The base's structural discovery and search primitives must locate the sites the oracle's
    /// kernel-base records target, without applying any patch.
    #[test]
    fn base_primitives_locate_the_oracle_sites() {
        let buffer = match pristine_kernelcache() {
            Some(buffer) => buffer,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel base oracle check");
                return;
            }
        };

        let mut cfw = KernelCfwBase::parse(&buffer).expect("the kernelcache parses");
        let base = cfw.base();

        // The Mach-O map is sound: a non-zero base VA and at least one executable code range.
        assert_ne!(base.base_va(), 0, "the __TEXT base VA should be found");
        assert!(
            !base.code_ranges().is_empty(),
            "at least one code range should be discovered"
        );

        // Every kernel-base record is an instruction patch, so each site falls inside a code
        // range the base discovered — proof the segment/code-range map is right.
        let records = oracle::load_records(&oracle_records_path("records-kernel-base.json"))
            .expect("the kernel-base records load");
        assert!(!records.is_empty());
        for record in &records {
            assert!(
                base.code_ranges()
                    .iter()
                    .any(|&(start, end)| record.file_offset >= start && record.file_offset < end),
                "{} at {:#x} should lie in a code range",
                record.patch_id,
                record.file_offset
            );
        }

        // Segment-based VA translation reproduces the oracle's own `virtualAddress`: for every
        // record that carries one, the base maps the record's file offset to the exact VA
        // vphone-cli recorded, and the inverse round-trips.
        let mut checked_vas = 0;
        for record in &records {
            if let Some(expected_va) = record.virtual_address {
                assert_eq!(
                    base.file_offset_to_va(record.file_offset),
                    Some(expected_va),
                    "{} at {:#x} should map to VA {expected_va:#x}",
                    record.patch_id,
                    record.file_offset
                );
                assert_eq!(
                    base.va_to_file_offset(expected_va),
                    Some(record.file_offset),
                    "VA {expected_va:#x} should map back to {:#x}",
                    record.file_offset
                );
                checked_vas += 1;
            }
        }
        assert!(
            checked_vas > 0,
            "at least one record should carry a VA to check"
        );

        // This research kernelcache ships with stripped member symtabs, so — exactly as upstream —
        // the symbol table is empty and the base patches anchor on strings instead. The ADRP+ADD
        // scanner finds the call sites of the `%s:%d` panic format, and panic discovery (ADRP/ADD/BL
        // together) settles on a site inside the image.
        assert_eq!(
            cfw.symbol_count(),
            0,
            "this image's member symtabs are stripped"
        );
        let panic_format = buffer
            .find_string("%s:%d", 0)
            .expect("the panic format string is present");
        assert!(
            !base.find_string_refs(&buffer, panic_format).is_empty(),
            "the ADRP+ADD scanner should find references to the panic format string"
        );
        let panic = cfw
            .base_mut()
            .find_panic(&buffer)
            .expect("panic discovery should settle on a site");
        assert!(panic < buffer.len());
    }

    fn oracle_records_path(name: &str) -> std::path::PathBuf {
        oracle::oracle_directory()
            .expect("the oracle directory is set for this test")
            .join(name)
    }

    /// The 17 base-patch declarations, used to pick the base records out of a full `fw patch` run.
    const BASE_DECLARATIONS: [&str; 17] = [
        "kernel-boot-apfs_root_snapshot",
        "kernel-boot-apfs_seal_broken",
        "kernel-boot-bsd_init_rootvp",
        "kernel-boot-launch_constraints",
        "kernel-cfw-debugger",
        "kernel-boot-post_validation",
        "kernel-boot-dyld_policy",
        "kernel-boot-apfs_graft",
        "kernel-boot-apfs_vfsop_mount",
        "kernel-boot-apfs_mount_upgrade_checks",
        "kernel-boot-handle_fsioc_graft",
        "kernel-boot-handle_get_dev_by_role",
        "kernel-boot-sandbox_mount_check_mount",
        "kernel-boot-sandbox_mount_check_remount",
        "kernel-cfw-sandbox_file_check_mmap",
        "kernel-cfw-sandbox_mount_check_umount",
        "kernel-cfw-sandbox_vnode_check_rename",
    ];

    fn is_base_record(record: &crate::record::PatchRecord) -> bool {
        record.component == "kernelcache"
            && BASE_DECLARATIONS
                .iter()
                .any(|declaration| oracle::covers(declaration, &record.patch_id))
    }

    /// The base patches, unrestricted, reproduce `records-kernel-base.json` byte for byte — every
    /// `(patchID, fileOffset)` site, with the same original and patched bytes.
    #[test]
    fn base_patches_match_the_oracle() {
        let mut buffer = match pristine_kernelcache() {
            Some(buffer) => buffer,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel base oracle diff");
                return;
            }
        };
        let context = Context::unrestricted();
        let actual = patch(&mut buffer, &context).expect("the base patcher runs");

        let expected = oracle::load_records(&oracle_records_path("records-kernel-base.json"))
            .expect("the kernel-base records load");
        let diff = oracle::OracleDiff::compare(&expected, &actual);
        assert!(diff.is_match(), "kernel-base diff:\n{}", diff.report());

        // The same 28 base records appear, unchanged, inside a full standard `fw patch` run.
        let standard: Vec<crate::record::PatchRecord> =
            oracle::load_records(&oracle_records_path("records-standard-26.6.2.json"))
                .expect("the standard records load")
                .into_iter()
                .filter(is_base_record)
                .collect();
        let standard_diff = oracle::OracleDiff::compare(&standard, &actual);
        assert!(
            standard_diff.is_match(),
            "standard base-subset diff:\n{}",
            standard_diff.report()
        );
    }

    /// The gate turns a base patch off without touching the others: disabling `apfs_root_snapshot`
    /// drops exactly its record, and the buffer keeps that site untouched.
    #[test]
    fn a_disabled_base_patch_writes_nothing() {
        let mut buffer = match pristine_kernelcache() {
            Some(buffer) => buffer,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel base gate check");
                return;
            }
        };
        let declared: Vec<String> = BASE_DECLARATIONS.iter().map(|id| id.to_string()).collect();
        let enabled: Vec<String> = declared
            .iter()
            .filter(|id| *id != "kernel-boot-apfs_root_snapshot")
            .cloned()
            .collect();
        let context = Context {
            gate: crate::context::Gate::plan(declared, enabled),
            ..Context::unrestricted()
        };
        let records = patch(&mut buffer, &context).expect("the base patcher runs");
        assert!(
            !records
                .iter()
                .any(|record| record.patch_id == "kernel-boot-apfs_root_snapshot"),
            "the disabled snapshot patch should emit nothing"
        );
        assert!(
            records
                .iter()
                .any(|record| record.patch_id == "kernel-boot-apfs_seal_broken"),
            "the other base patches still apply"
        );
    }

    #[test]
    fn decode_bl_resolves_arm64e_auth_stub_to_chained_target() {
        let base_va = 0xFFFF_FE00_0700_4000u64;
        let mut data = vec![0u8; 0x3000];
        let write_u32 = |buf: &mut [u8], off: usize, val: u32| {
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };

        // Chained DYLD_CHAINED_PTR_ARM64E_KERNEL64 rebase at __DATA_CONST + 0x80 -> base_va + 0x2100.
        let target_off = 0x2100usize;
        data[0x1080..0x1088]
            .copy_from_slice(&(0x8011_0000_0000_0000u64 | target_off as u64).to_le_bytes());

        // 16-byte __auth_stubs trampoline at 0x2040 -> GOT slot at 0x1080.
        let stub_off = 0x2040usize;
        write_u32(
            &mut data,
            stub_off,
            0x9000_0011 | (3 << 29) | (0x7_FFFF << 5),
        ); // ADRP x17, -0x1000
        write_u32(&mut data, stub_off + 4, 0x9100_0231 | (0x80 << 10)); // ADD x17, x17, #0x80
        write_u32(&mut data, stub_off + 8, 0xF940_0230); // LDR x16, [x17]
        write_u32(&mut data, stub_off + 12, 0xD71F_0A11); // BRAA x16, x17

        // BL stub (at 0x2000 -> 0x2040) and direct BL target (at 0x2004 -> 0x2100).
        write_u32(&mut data, 0x2000, 0x9400_0010);
        write_u32(&mut data, 0x2004, 0x9400_003F);

        let buffer = Buffer::new(data);
        let mut base = KernelBase {
            base_va,
            code_ranges: vec![(0x2000, 0x3000)],
            segments: vec![
                Segment {
                    name: "__TEXT".into(),
                    vm_address: base_va,
                    vm_size: 0x1000,
                    file_offset: 0,
                    file_size: 0x1000,
                },
                Segment {
                    name: "__DATA_CONST".into(),
                    vm_address: base_va + 0x1000,
                    vm_size: 0x1000,
                    file_offset: 0x1000,
                    file_size: 0x1000,
                },
                Segment {
                    name: "__TEXT_EXEC".into(),
                    vm_address: base_va + 0x2000,
                    vm_size: 0x1000,
                    file_offset: 0x2000,
                    file_size: 0x1000,
                },
            ],
            adrp_index: HashMap::new(),
            bl_index: HashMap::new(),
            panic_offset: None,
        };
        base.build_bl_index(&buffer);

        assert_eq!(base.decode_bl(&buffer, 0x2000), Some(target_off));
        assert!(base.is_bl_to(&buffer, 0x2000, target_off));
        assert_eq!(base.decode_bl(&buffer, 0x2004), Some(target_off));
        assert_eq!(base.bl_callers(target_off), &[0x2000, 0x2004]);
    }

    #[test]
    fn find_panic_prefers_at_file_line_over_more_called_logger() {
        let base_va = 0xFFFF_FE00_0700_4000u64;
        let mut data = vec![0u8; 0x2_0000];
        let write_u32 = |buf: &mut [u8], off: usize, val: u32| {
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        let write_bytes = |buf: &mut [u8], off: usize, bytes: &[u8]| {
            buf[off..off + bytes.len()].copy_from_slice(bytes);
        };
        let emit_bl = |buf: &mut [u8], off: usize, target: usize| {
            let delta = ((target as isize - off as isize) >> 2) as u32 & 0x03FF_FFFF;
            write_u32(buf, off, 0x9400_0000 | delta);
        };
        let emit_adrp_add_bl = |buf: &mut [u8], off: usize, str_off: usize, target: usize| {
            let imm21 = (-((off >> 12) as i32) as u32) & 0x1F_FFFF;
            let adrp = 0x9000_0000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7_FFFF) << 5);
            let add = 0x9100_0000 | ((str_off as u32) << 10);
            write_u32(buf, off, adrp);
            write_u32(buf, off + 4, add);
            emit_bl(buf, off + 8, target);
        };

        let log_str_off = 0x100usize;
        write_bytes(&mut data, log_str_off, b"%s:%d: log entry\0");
        let adj_str_off = 0x140usize;
        write_bytes(&mut data, adj_str_off, b"ok\0\"adjacent\" @%s:%d\0");
        let panic_str_off = 0x200usize;
        write_bytes(
            &mut data,
            panic_str_off,
            b"\"this panic message is deliberately longer than sixty bytes before location\" @%s:%d\0",
        );

        let iolog_off = 0x1_F000usize;
        let panic_off = 0x1_F010usize;
        write_u32(&mut data, iolog_off, arm64::constants::RET);
        write_u32(&mut data, panic_off, arm64::constants::RET);

        // 2,500 callers to _IOLog: 15 bare `%s:%d`, 15 `"ok\0"` before an adjacent `@%s:%d`,
        // plus 2,470 more BL callers so its caller count exceeds `_panic`.
        for i in 0..15 {
            emit_adrp_add_bl(&mut data, 0x1000 + i * 12, log_str_off, iolog_off);
        }
        for i in 0..15 {
            emit_adrp_add_bl(&mut data, 0x1200 + i * 12, adj_str_off, iolog_off);
        }
        for i in 0..2470 {
            emit_bl(&mut data, 0x2000 + i * 4, iolog_off);
        }

        // 2,100 callers to _panic: 30 with >60-byte `@%s:%d` strings, plus 2,070 more BL callers.
        for i in 0..30 {
            emit_adrp_add_bl(&mut data, 0x6000 + i * 12, panic_str_off, panic_off);
        }
        for i in 0..2070 {
            emit_bl(&mut data, 0x7000 + i * 4, panic_off);
        }

        let buffer = Buffer::new(data);
        let mut base = KernelBase {
            base_va,
            code_ranges: vec![(0x1000, 0x2_0000)],
            segments: vec![
                Segment {
                    name: "__TEXT".into(),
                    vm_address: base_va,
                    vm_size: 0x1000,
                    file_offset: 0,
                    file_size: 0x1000,
                },
                Segment {
                    name: "__TEXT_EXEC".into(),
                    vm_address: base_va + 0x1000,
                    vm_size: 0x1_F000,
                    file_offset: 0x1000,
                    file_size: 0x1_F000,
                },
            ],
            adrp_index: HashMap::new(),
            bl_index: HashMap::new(),
            panic_offset: None,
        };
        base.build_bl_index(&buffer);

        assert_eq!(base.bl_caller_count(iolog_off), 2500);
        assert_eq!(base.bl_caller_count(panic_off), 2100);
        assert_eq!(base.find_panic(&buffer), Some(panic_off));
        assert_eq!(base.panic_offset(), Some(panic_off));
    }
}
