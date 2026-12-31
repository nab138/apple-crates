// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Storage/*.swift.
//
// The kernel CFW storage patches: bsd_init rootvp-auth bypass, the iOS-27 DiskImages2 ABI pokes,
// the dounmount cleanup-call NOP, and the SecureRootName policy force-success.

use crate::arm64::{self, Disassembler, constants, encoder, inst};
use crate::binary::{Buffer, find as find_bytes};
use crate::component::{Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::support::{apply_ios27, va};

const COMPONENT: &str = "kernelcache";

pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut cfw = KernelCfwBase::parse(buffer)?;
    let disasm = Disassembler::new().ok();
    let mut records = Records::new(COMPONENT, context);

    // iOS-27-only (Group A in findAll).
    if apply_ios27(context)
        && let Some(disasm) = disasm.as_ref()
    {
        patch_diskimages2(&cfw, buffer, disasm, &mut records)?;
    }
    // Group B.
    patch_bsd_init_auth(&mut cfw, buffer, disasm.as_ref(), &mut records)?;
    patch_dounmount(&cfw, buffer, &mut records)?;
    patch_io_secure_bsd_root(&cfw, buffer, &mut records)?;
    Ok(records.finish())
}

// MARK: - _bsd_init rootvp auth bypass

const ROOTVP_AUTH: &str = "rootvp not authenticated after mounting";
const ROOTVP_ALT: &str = "rootvp not authenticated after mounting @%s:%d";

pub(crate) fn patch_bsd_init_auth(
    cfw: &mut KernelCfwBase,
    buffer: &mut Buffer,
    disasm: Option<&Disassembler>,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let disasm = match disasm {
        Some(d) => d,
        None => return Ok(()),
    };
    let func_start = match resolve_bsd_init(cfw, buffer) {
        Some(off) => off,
        None => return Ok(()),
    };
    let (adrp_off, add_off) = match rootvp_panic_ref_in_func(cfw, buffer, func_start) {
        Some(pair) => pair,
        None => return Ok(()),
    };
    let panic = cfw.base_mut().find_panic(buffer);
    let bl_panic_off = match find_panic_call_near(cfw, buffer, add_off, panic) {
        Some(off) => off,
        None => return Ok(()),
    };

    let err_lo = bl_panic_off.saturating_sub(0x40);
    let err_hi = bl_panic_off + 4;
    let imageboot = cfw.resolve_symbol("_imageboot_needed");
    let scan_start = func_start.max(adrp_off.saturating_sub(0x400));

    let mut candidates: Vec<(usize, BranchState)> = Vec::new();
    let mut off = scan_start;
    while off < adrp_off {
        if let Some(state) =
            match_rootauth_branch_site(cfw, buffer, disasm, off, err_lo, err_hi, imageboot)
        {
            candidates.push((off, state));
        }
        off += 4;
    }
    if candidates.is_empty() {
        return Ok(());
    }
    let (branch_off, state) = if candidates.len() == 1 {
        candidates[0]
    } else {
        let live: Vec<_> = candidates
            .iter()
            .filter(|(_, s)| *s == BranchState::Live)
            .collect();
        if live.len() != 1 {
            return Ok(());
        }
        *live[0]
    };
    if state == BranchState::Patched {
        return Ok(());
    }

    records.emit(
        buffer,
        branch_off,
        &arm64::encode_u32(constants::NOP),
        va(cfw, branch_off),
        "kernel-boot-bsd_init_auth.nop_cbnz",
        "NOP cbnz (rootvp auth) [_bsd_init]",
    )?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BranchState {
    Live,
    Patched,
}

fn resolve_bsd_init(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    if let Some(off) = cfw.resolve_symbol("_bsd_init") {
        return Some(off);
    }
    for needle in [ROOTVP_ALT, ROOTVP_AUTH] {
        if let Some(str_off) = buffer.find_string(needle, 0) {
            let refs = cfw.base().find_string_refs(buffer, str_off);
            if let Some(reference) = refs.first()
                && let Some(func) =
                    cfw.base()
                        .find_function_start(buffer, reference.adrp_offset, 0x4000)
            {
                return Some(func);
            }
        }
    }
    None
}

fn rootvp_panic_ref_in_func(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    func_start: usize,
) -> Option<(usize, usize)> {
    let str_off = buffer.find_string(ROOTVP_AUTH, 0)?;
    for reference in cfw.base().find_string_refs(buffer, str_off) {
        if cfw
            .base()
            .find_function_start(buffer, reference.adrp_offset, 0x4000)
            == Some(func_start)
        {
            return Some((reference.adrp_offset, reference.add_offset));
        }
    }
    None
}

fn find_panic_call_near(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    add_off: usize,
    panic: Option<usize>,
) -> Option<usize> {
    let panic = panic?;
    let limit = (add_off + 0x40).min(buffer.len());
    let mut scan = add_off;
    while scan < limit {
        if cfw.base().decode_bl(buffer, scan) == Some(panic) {
            return Some(scan);
        }
        scan += 4;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn match_rootauth_branch_site(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    disasm: &Disassembler,
    off: usize,
    err_lo: usize,
    err_hi: usize,
    imageboot: Option<usize>,
) -> Option<BranchState> {
    // Preceded by a BL/BLR.
    if off < 4 {
        return None;
    }
    let prev = disasm.disassemble_one(buffer.bytes(off - 4, 4).ok()?, (off - 4) as u64)?;
    if !prev.mnemonic.starts_with("bl") {
        return None;
    }
    // A BL to _imageboot_needed (any BL on a stripped kernel) within 3 instructions after.
    if !has_imageboot_call_near(cfw, buffer, off, imageboot) {
        return None;
    }

    let word = buffer.u32_at(off)?;
    if word == constants::NOP {
        return Some(BranchState::Patched);
    }
    // CBNZ w0 or x0.
    let is_cbnz =
        (inst::is_cbnz_w(word) || (word & 0xFF00_0000) == 0xB500_0000) && inst::rd(word) == 0;
    if !is_cbnz {
        return None;
    }
    let (target, _) = cfw.decode_branch_target(buffer, off)?;
    if target >= err_lo && target <= err_hi {
        Some(BranchState::Live)
    } else {
        None
    }
}

fn has_imageboot_call_near(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    off: usize,
    imageboot: Option<usize>,
) -> bool {
    let limit = (off + 0x18).min(buffer.len());
    let mut scan = off + 4;
    while scan < limit {
        if let Some(target) = cfw.base().decode_bl(buffer, scan) {
            match imageboot {
                Some(ib) if target == ib => return true,
                None => return true,
                _ => {}
            }
        }
        scan += 4;
    }
    false
}

// MARK: - DiskImages2 ABI pokes (iOS-27 only)

pub(crate) fn patch_diskimages2(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    disasm: &Disassembler,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    nop_abi_version_gate(
        cfw,
        buffer,
        disasm,
        records,
        "static IOReturn DIDeviceCreatorUserClient::CreateDevice(OSObject *, void *, IOExternalMethodArguments *)",
        "kernel-boot-di2.createdevice_abi",
        "nop [DI2 CreateDevice controller-ABI cmp#9/b.ne gate]",
    )?;
    nop_abi_version_gate(
        cfw,
        buffer,
        disasm,
        records,
        "static IOReturn DIDeviceIOUserClient::Connect(OSObject *, void *, IOExternalMethodArguments *)",
        "kernel-boot-di2.connect_abi",
        "nop [DI2 Connect daemon-ABI cmp#9/b.ne gate]",
    )?;
    patch_diskimages2_notification_port_array(cfw, buffer, disasm, records)?;
    Ok(())
}

fn nop_abi_version_gate(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    _disasm: &Disassembler,
    records: &mut Records,
    func_sig: &str,
    patch_id: &str,
    desc: &str,
) -> Result<(), crate::component::PatchError> {
    let sig_off = match buffer.find_string(func_sig, 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, sig_off);
    let func_start = match refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    }) {
        Some(off) => off,
        None => return Ok(()),
    };
    let func_end = cfw.find_func_end(buffer, func_start, 0x2000);

    // cmp Wn,#9 (SUBS WZR,Wn,#9) immediately followed by b.ne.
    let mut hits = Vec::new();
    let mut off = func_start;
    while off + 8 <= func_end {
        let cmp = buffer.u32_at(off).unwrap_or(0);
        let nxt = buffer.u32_at(off + 4).unwrap_or(0);
        let is_cmp9 =
            cmp & 0xFFC0_0000 == 0x7100_0000 && inst::rd(cmp) == 31 && (cmp >> 10) & 0xFFF == 9;
        let is_bne = nxt & 0xFF00_001F == 0x5400_0001;
        if is_cmp9 && is_bne {
            hits.push(off + 4);
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let bne_off = hits[0];
    records.emit(
        buffer,
        bne_off,
        &arm64::encode_u32(constants::NOP),
        va(cfw, bne_off),
        patch_id,
        desc,
    )?;
    Ok(())
}

pub(crate) fn patch_diskimages2_notification_port_array(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    disasm: &Disassembler,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let alloc_site = match find_di2_alloc_ports_size_site(cfw, buffer, disasm) {
        Some(off) => off,
        None => return Ok(()), // build-specific codegen: skip GATE2, keep ABI gates
    };
    let (rnp_start, rnp_end) = match find_di2_register_notif_func(cfw, buffer) {
        Some(range) => range,
        None => return Ok(()),
    };
    let f1 = find_unique_field_load(buffer, disasm, rnp_start, rnp_end, "ldrh", 0xD8, false);
    let f2 = find_unique_field_load(buffer, disasm, rnp_start, rnp_end, "ldr", 0xE8, true);
    let (f1, f2) = match (f1, f2) {
        (Some(f1), Some(f2)) => (f1, f2),
        _ => return Ok(()), // all-or-nothing
    };

    // AllocPortsArray size shift -> mov x1,#0x4000.
    let alloc_dst = inst::rd(buffer.u32_at(alloc_site).unwrap_or(0));
    if let Some(bytes) = encoder::movz_x(alloc_dst, 0x4000, 0) {
        records.emit(
            buffer,
            alloc_site,
            &bytes,
            va(cfw, alloc_site),
            "kernel-boot-di2.allocports_size",
            "mov x1,#0x4000 [DI2 AllocPortsArray widen notif-ports alloc to 0x800 entries]",
        )?;
    }
    apply_field_load_mov800(
        cfw,
        buffer,
        f1,
        "kernel-boot-di2.notif_boundcheck_d8",
        "mov wD,#0x800 [DI2 RegisterNotificationPort bound-check field1 @+0xd8]",
        records,
    )?;
    apply_field_load_mov800(
        cfw,
        buffer,
        f2,
        "kernel-boot-di2.notif_boundcheck_e8",
        "mov wD,#0x800 [DI2 RegisterNotificationPort bound-check field2 @+0xe8]",
        records,
    )?;
    Ok(())
}

fn find_di2_alloc_ports_size_site(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    disasm: &Disassembler,
) -> Option<usize> {
    let sig = "static IOReturn DIDeviceIOUserClient::AllocPortsArray(OSObject *, void *, IOExternalMethodArguments *)";
    let sig_off = buffer.find_string(sig, 0)?;
    let refs = cfw.base().find_string_refs(buffer, sig_off);
    let func_start = refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    })?;
    let func_end = cfw.find_func_end(buffer, func_start, 0x1000);

    // The unique `lsl x1, xN, #3` that writes the size register.
    let mut hits = Vec::new();
    let mut off = func_start;
    while off + 4 <= func_end {
        if let Some(insn) = disasm.disassemble_one(buffer.bytes(off, 4).ok()?, off as u64) {
            let word = buffer.u32_at(off).unwrap_or(0);
            if insn.mnemonic == "lsl" && inst::rd(word) == 1 && (word >> 31) & 1 == 1 {
                hits.push(off);
            }
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

fn find_di2_register_notif_func(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<(usize, usize)> {
    let s_off = buffer.find_string("!notification_ports[ type ]", 0)?;
    let refs = cfw.base().find_string_refs(buffer, s_off);
    let func_start = refs.first().and_then(|r| {
        cfw.base()
            .find_function_start(buffer, r.adrp_offset, 0x4000)
    })?;
    Some((func_start, cfw.find_func_end(buffer, func_start, 0x400)))
}

fn find_unique_field_load(
    buffer: &Buffer,
    disasm: &Disassembler,
    func_start: usize,
    func_end: usize,
    mnemonic: &str,
    disp: i32,
    require_w_dest: bool,
) -> Option<usize> {
    let mut hits = Vec::new();
    let mut off = func_start;
    while off + 4 <= func_end {
        if let Some(insn) = disasm.disassemble_one(buffer.bytes(off, 4).ok()?, off as u64)
            && insn.mnemonic == mnemonic
            && let Some(detail) = insn.detail.as_ref()
            && detail.operands.len() == 2
            && detail.operands[0].op_type == arm64::OperandType::Register
            && detail.operands[1].op_type == arm64::OperandType::Memory
            && detail.operands[1].mem.disp == disp
        {
            let word = buffer.u32_at(off).unwrap_or(0);
            let is_w = word & 0xFFC0_0000 == 0xB940_0000; // LDR Wt (32-bit unsigned)
            if !require_w_dest || is_w {
                hits.push(off);
            }
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

fn apply_field_load_mov800(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    off: usize,
    patch_id: &str,
    desc: &str,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let dst = inst::rd(buffer.u32_at(off).unwrap_or(0));
    if let Some(bytes) = encoder::movz_w(dst, 0x800, 0) {
        records.emit(buffer, off, &bytes, va(cfw, off), patch_id, desc)?;
    }
    Ok(())
}

// MARK: - _dounmount cleanup-call NOP

pub(crate) fn patch_dounmount(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let foff = match cfw.find_func_by_string(buffer, "dounmount:", None) {
        Some(off) => off,
        None => return Ok(()),
    };
    let func_end = cfw.find_func_end(buffer, foff, 0x4000);
    let patch_off = match find_upstream_cleanup_call(buffer, foff, func_end) {
        Some(off) => off,
        None => return Ok(()),
    };
    records.emit(
        buffer,
        patch_off,
        &arm64::encode_u32(constants::NOP),
        va(cfw, patch_off),
        "kernel-boot-dounmount.nop_cleanup_bl",
        "NOP [_dounmount upstream cleanup call]",
    )?;
    Ok(())
}

/// `mov x0,xS ; mov w1,#0 ; mov w2,#0 ; mov w3,#0 ; bl ; mov x0,xS ; bl ; cbz x..`; returns the
/// first BL offset, uniquely.
fn find_upstream_cleanup_call(buffer: &Buffer, start: usize, end: usize) -> Option<usize> {
    let limit = end.checked_sub(0x1C)?;
    if start >= limit {
        return None;
    }
    let mov_x0 = |w: u32| -> Option<u32> {
        // mov x0, xS == ORR X0, XZR, XS : rd=0, rn=31.
        if w & 0xFFE0_FFFF == 0xAA00_03E0 {
            Some(inst::rm(w))
        } else {
            None
        }
    };
    let mut hits = Vec::new();
    let mut off = start;
    while off < limit {
        let words: Vec<u32> = (0..8)
            .map(|k| buffer.u32_at(off + k * 4).unwrap_or(0))
            .collect();
        let src = mov_x0(words[0]);
        let ok = src.is_some()
            && words[1] == 0x5280_0001 // mov w1,#0
            && words[2] == 0x5280_0002 // mov w2,#0
            && words[3] == 0x5280_0003 // mov w3,#0
            && inst::is_bl(words[4])
            && mov_x0(words[5]) == src
            && inst::is_bl(words[6])
            && (words[7] & 0xFF00_0000) == 0xB400_0000; // cbz x
        if ok {
            hits.push(off + 16); // the first BL (index 4)
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

// MARK: - _IOSecureBSDRoot SecureRootName force-success

pub(crate) fn patch_io_secure_bsd_root(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let with_name = functions_referencing_string(cfw, buffer, "SecureRootName");
    let with_root = functions_referencing_string(cfw, buffer, "SecureRoot");
    let common: std::collections::BTreeSet<usize> =
        with_name.intersection(&with_root).copied().collect();
    let candidates = if common.is_empty() { with_name } else { common };
    if candidates.is_empty() {
        return Ok(());
    }

    let mut sites: Vec<(usize, u32)> = Vec::new();
    for func_start in &candidates {
        let func_end = cfw.find_func_end(buffer, *func_start, 0x1200);
        if let Some(site) = find_secure_root_return_site(buffer, *func_start, func_end) {
            sites.push(site);
        }
    }
    if sites.len() != 1 {
        return Ok(());
    }
    let (off, rd) = sites[0];
    if let Some(bytes) = encoder::movz_w(rd, 0, 0) {
        records.emit(
            buffer,
            off,
            &bytes,
            va(cfw, off),
            "kernel-boot-io_secure_bsd_root.zero_return",
            "mov w,#0 [_IOSecureBSDRoot SecureRootName allow]",
        )?;
    }
    Ok(())
}

fn functions_referencing_string(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    needle: &str,
) -> std::collections::BTreeSet<usize> {
    let mut result = std::collections::BTreeSet::new();
    let encoded = needle.as_bytes();
    let mut search_from = 0usize;
    while search_from < buffer.len() {
        let pos = match find_bytes(&buffer.data, encoded, search_from..buffer.len()) {
            Some(pos) => pos,
            None => break,
        };
        // C-string boundaries around the match.
        let mut cstr_start = pos;
        while cstr_start > 0 && buffer.data[cstr_start - 1] != 0 {
            cstr_start -= 1;
        }
        let mut cstr_end = pos;
        while cstr_end < buffer.len() && buffer.data[cstr_end] != 0 {
            cstr_end += 1;
        }
        if &buffer.data[cstr_start..cstr_end] == encoded {
            for reference in cfw.base().find_string_refs(buffer, cstr_start) {
                if let Some(func) =
                    cfw.base()
                        .find_function_start(buffer, reference.adrp_offset, 0x4000)
                {
                    result.insert(func);
                }
            }
        }
        search_from = pos + 1;
    }
    result
}

/// The unique `csel Wd, wzr, Wn, cond` whose deny value Wn is built with the IOKit error high half.
fn find_secure_root_return_site(
    buffer: &Buffer,
    func_start: usize,
    func_end: usize,
) -> Option<(usize, u32)> {
    let mut hits = Vec::new();
    let mut off = func_start;
    while off + 4 < func_end {
        let word = buffer.u32_at(off).unwrap_or(0);
        // CSEL (32-bit): fixed bits of the class, bits [11:10]=00.
        if word & 0xFFE0_0C00 == 0x1A80_0000 {
            let rd = inst::rd(word);
            let rn = inst::rn(word);
            let rm = inst::rm(word);
            // Allow value must be wzr (Rn == 31); deny value is Rm.
            if rn == 31 && has_iokit_error_build(buffer, off, func_start, rm) {
                hits.push((off, rd));
            }
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

/// Walk back for `movk W<reg>, #0xe000, lsl #16` — the IOKit return-code high half.
fn has_iokit_error_build(buffer: &Buffer, off: usize, func_start: usize, reg: u32) -> bool {
    let lookback = func_start.max(off.saturating_sub(0x40));
    let mut probe = off.saturating_sub(4);
    while probe >= lookback {
        let word = buffer.u32_at(probe).unwrap_or(0);
        // MOVK W (32-bit): 0x72800000 base; hw at [22:21], imm16 at [20:5].
        let is_movk_w = word & 0xFF80_0000 == 0x7280_0000;
        if is_movk_w
            && (word >> 21) & 0x3 == 1
            && inst::mov_imm16(word) == 0xE000
            && inst::rd(word) == reg
        {
            return true;
        }
        if probe < lookback + 4 {
            break;
        }
        probe -= 4;
    }
    false
}
