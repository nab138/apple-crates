// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Process/KernelCustomFirmwarePatchKcall10.swift.
//
// Replaces sysent[439] (SYS_kas_info) with a cave implementing the kcall10 primitive: uap[0] is a
// target function pointer, uap[1..7] its arguments, and the result is returned as a 64-bit value.
// The sysent rows carry arm64e chained auth-rebase fixup pointers, which this rebuilds.

use super::segments;
use crate::arm64;
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

const SYSENT_MAX_ENTRIES: usize = 558;
const SYSENT_ENTRY_SIZE: usize = 24;
const SYSENT_PAC_DIVERSITY: u32 = 0xBCAD;
const KCALL10_NARG: u16 = 8;
const KCALL10_ARG_BYTES: u16 = 32;
const KCALL10_RETURN_TYPE: u32 = 7;

/// Install the kcall10 sysent[439] cave and rewrite the row's chained pointers and metadata.
pub fn kcall10(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-boot-kcall10") {
        return Ok(());
    }
    let sysent_off = match find_sysent_table(cfw, buffer) {
        Some(off) => off,
        None => return Ok(()),
    };
    let entry439 = sysent_off + 439 * SYSENT_ENTRY_SIZE;

    let munger_target = match find_munge32_for_narg(cfw, buffer, sysent_off) {
        Some(target) => target,
        None => return Ok(()),
    };

    let cave_bytes = build_kcall10_cave();
    let cave_off = match cfw.find_code_cave(buffer, cave_bytes.len(), 4) {
        Some(off) => off,
        None => return Ok(()),
    };

    if entry439 + SYSENT_ENTRY_SIZE > buffer.len() {
        return Ok(());
    }
    let old_sy_call = buffer.u64_at(entry439).unwrap_or(0);
    let call_next = chain_next(old_sy_call);
    let old_munge = buffer.u64_at(entry439 + 8).unwrap_or(0);
    let munge_next = chain_next(old_munge);
    let munge_div = chain_diversity(old_munge);
    let munge_addr_div = chain_addr_div(old_munge);
    let munge_key = chain_key(old_munge);

    records.emit(
        buffer,
        cave_off,
        &cave_bytes,
        None,
        "kernel-boot-kcall10.cave",
        "kcall10 ABI-correct cave (target + 7 args -> uint64 x0)",
    )?;
    records.emit(
        buffer,
        entry439,
        &chained_auth_ptr(cave_off, call_next, SYSENT_PAC_DIVERSITY, 0, 0),
        None,
        "kernel-boot-kcall10.sy_call",
        "sysent[439].sy_call = kcall10 cave (auth rebase, div=0xBCAD)",
    )?;
    records.emit(
        buffer,
        entry439 + 8,
        &chained_auth_ptr(
            munger_target,
            munge_next,
            munge_div,
            munge_key,
            munge_addr_div,
        ),
        None,
        "kernel-boot-kcall10.sy_munge",
        "sysent[439].sy_arg_munge32 = 8-arg helper [kcall10]",
    )?;
    let mut metadata = [0u8; 8];
    metadata[0..4].copy_from_slice(&KCALL10_RETURN_TYPE.to_le_bytes());
    metadata[4..6].copy_from_slice(&KCALL10_NARG.to_le_bytes());
    metadata[6..8].copy_from_slice(&KCALL10_ARG_BYTES.to_le_bytes());
    records.emit(
        buffer,
        entry439 + 16,
        &metadata,
        None,
        "kernel-boot-kcall10.sysent_meta",
        "sysent[439].sy_return_type=7,sy_narg=8,sy_arg_bytes=0x20 [kcall10]",
    )?;
    Ok(())
}

/// The longest run of valid 24-byte sysent rows in a DATA segment is the table base.
fn find_sysent_table(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let segs = segments(buffer);
    let mut exec_ranges: Vec<(usize, usize)> = segs
        .iter()
        .filter(|s| (s.name == "__TEXT_EXEC" || s.name == "__TEXT_BOOT_EXEC") && s.end > s.start)
        .map(|s| (s.start, s.end))
        .collect();
    if exec_ranges.is_empty() {
        exec_ranges = cfw.base().code_ranges().to_vec();
    }
    let in_exec = |fo: usize| fo > 0 && exec_ranges.iter().any(|&(s, e)| fo >= s && fo < e);

    let valid_entry = |o: usize| -> bool {
        if o + SYSENT_ENTRY_SIZE > buffer.len() {
            return false;
        }
        let raw = buffer.u64_at(o).unwrap_or(0);
        let Some(ptr) = cfw.decode_chained_ptr(buffer, raw) else {
            return false;
        };
        if !in_exec(ptr) {
            return false;
        }
        let rt = buffer.u32_at(o + 16).unwrap_or(0xFFFF_FFFF);
        let narg = buffer.u32_at(o + 20).map(|v| v & 0xFFFF).unwrap_or(0xFFFF);
        let arg_bytes = buffer.u32_at(o + 20).map(|v| v >> 16).unwrap_or(0xFFFF);
        rt <= 9 && narg <= 12 && arg_bytes <= 96
    };

    let mut best_base: Option<usize> = None;
    let mut best_len = 0usize;
    for seg in segs
        .iter()
        .filter(|s| s.name.contains("DATA") && s.end > s.start)
    {
        let s_end = seg.end.min(buffer.len());
        let mut off = seg.start;
        while off + SYSENT_ENTRY_SIZE <= s_end {
            if valid_entry(off) {
                let run_start = off;
                let mut n = 0;
                while off + SYSENT_ENTRY_SIZE <= s_end && valid_entry(off) {
                    n += 1;
                    off += SYSENT_ENTRY_SIZE;
                }
                if n > best_len {
                    best_len = n;
                    best_base = Some(run_start);
                }
            } else {
                off += 8;
            }
        }
    }
    (best_len >= 256).then_some(best_base).flatten()
}

/// The unique 8-arg munge32 helper target shared by sysent rows with matching metadata.
fn find_munge32_for_narg(cfw: &KernelCfwBase, buffer: &Buffer, sysent_off: usize) -> Option<usize> {
    let mut only: Option<usize> = None;
    for idx in 0..SYSENT_MAX_ENTRIES {
        let entry = sysent_off + idx * SYSENT_ENTRY_SIZE;
        if entry + SYSENT_ENTRY_SIZE > buffer.len() {
            break;
        }
        let packed = buffer.u32_at(entry + 20).unwrap_or(0);
        let cur_narg = (packed & 0xFFFF) as u16;
        let cur_arg_bytes = (packed >> 16) as u16;
        if cur_narg != KCALL10_NARG || cur_arg_bytes != KCALL10_ARG_BYTES {
            continue;
        }
        let raw_munge = buffer.u64_at(entry + 8).unwrap_or(0);
        let Some(target) = cfw.decode_chained_ptr(buffer, raw_munge) else {
            continue;
        };
        if target == 0 {
            continue;
        }
        match only {
            None => only = Some(target),
            Some(existing) if existing == target => {}
            Some(_) => return None, // multiple distinct helpers -> ambiguous
        }
    }
    only
}

/// The ABI-correct kcall10 function body: all words are position-independent, so the cave bytes are
/// fixed regardless of where the cave lands.
fn build_kcall10_cave() -> Vec<u8> {
    const WORDS: [u32; 27] = [
        arm64::PACIBSP,
        0xD100_C3FF, // sub sp, sp, #0x30
        0xA900_5BF5, // stp x21, x22, [sp]
        0xA901_53F3, // stp x19, x20, [sp, #0x10]
        0xA902_7BFD, // stp x29, x30, [sp, #0x20]
        0x9100_83FD, // add x29, sp, #0x20
        0x5280_02D3, // movz w19, #0x16
        0xAA01_03F4, // mov x20, x1
        0xAA02_03F5, // mov x21, x2
        0xB400_0194, // cbz x20, #+0x30
        0xB400_0175, // cbz x21, #+0x2c
        0xF940_0290, // ldr x16, [x20]
        0xB400_0130, // cbz x16, #+0x24
        0xA940_8680, // ldp x0, x1, [x20, #0x8]
        0xA941_8E82, // ldp x2, x3, [x20, #0x18]
        0xA942_9684, // ldp x4, x5, [x20, #0x28]
        0xF940_1E86, // ldr x6, [x20, #0x38]
        0xAA1F_03E7, // mov x7, xzr
        0xD63F_0200, // blr x16
        0xF900_02A0, // str x0, [x21]
        0x5280_0013, // movz w19, #0
        0x2A13_03E0, // mov w0, w19
        0xA940_5BF5, // ldp x21, x22, [sp]
        0xA941_53F3, // ldp x19, x20, [sp, #0x10]
        0xA942_7BFD, // ldp x29, x30, [sp, #0x20]
        0x9100_C3FF, // add sp, sp, #0x30
        arm64::RETAB,
    ];
    let mut bytes = Vec::with_capacity(WORDS.len() * 4);
    for &w in &WORDS {
        bytes.extend_from_slice(&arm64::encode_u32(w));
    }
    bytes
}

/// Encode an arm64e kernelcache auth-rebase chained fixup pointer.
fn chained_auth_ptr(target: usize, next: u32, diversity: u32, key: u32, addr_div: u32) -> [u8; 8] {
    let val: u64 = ((target as u64) & 0x3FFF_FFFF)
        | (u64::from(diversity & 0xFFFF) << 32)
        | (u64::from(addr_div & 1) << 48)
        | (u64::from(key & 3) << 49)
        | (u64::from(next & 0xFFF) << 51)
        | (1u64 << 63);
    val.to_le_bytes()
}

fn chain_next(raw: u64) -> u32 {
    ((raw >> 51) & 0xFFF) as u32
}
fn chain_diversity(raw: u64) -> u32 {
    ((raw >> 32) & 0xFFFF) as u32
}
fn chain_addr_div(raw: u64) -> u32 {
    ((raw >> 48) & 1) as u32
}
fn chain_key(raw: u64) -> u32 {
    ((raw >> 49) & 3) as u32
}
