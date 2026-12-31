// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Process/KernelCustomFirmwarePatchSyscallmask.swift.
//
// Retargeted C22: hijack the low-level syscallmask apply wrapper. Save the RO selector, redirect
// the tail branch into a cave that overwrites the process's syscall mask with an all-0xFF blob
// through the mutation helper, then tail-calls the normal setter.

use super::{movz_w, word};
use crate::arm64::{self, inst, syscallmask as sm};
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

const FF_BLOB_SIZE: usize = 0x100;

/// Install the C22 syscall-mask cave and the two redirects into it.
pub fn syscallmask(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-boot-syscallmask") {
        return Ok(());
    }
    let func_off = match find_apply_func(cfw, buffer) {
        Some(off) => off,
        None => return Ok(()),
    };
    let call_off = match find_inject_bl(cfw, buffer, func_off) {
        Some(off) => off,
        None => return Ok(()),
    };
    let (branch_off, setter_off) = match find_tail_branch(cfw, buffer, func_off) {
        Some(found) => found,
        None => return Ok(()),
    };
    let helper_target = match cfw.base().decode_bl(buffer, call_off) {
        Some(target) => target,
        None => return Ok(()),
    };
    let mutator_off = match resolve_mutator(cfw, buffer, helper_target) {
        Some(off) => off,
        None => return Ok(()),
    };

    let cave_size = FF_BLOB_SIZE + 0x80;
    let cave_off = match cfw.find_code_cave(buffer, cave_size, 4) {
        Some(off) => off,
        None => return Ok(()),
    };
    let (cave_bytes, code_off) = match build_cave(cave_off, mutator_off, setter_off) {
        Some(pair) => pair,
        None => return Ok(()),
    };
    let branch_to_cave = match arm64::encoder::b(branch_off as i64, code_off as i64) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };

    // mov x17, x0 (ORR X17, XZR, X0) — save the RO selector the pre-setter BL would consume.
    records.emit(
        buffer,
        call_off,
        &arm64::encode_u32(0xAA00_03F1),
        None,
        "kernel-boot-syscallmask.save_selector",
        "mov x17,x0 [syscallmask C22 save RO selector]",
    )?;
    records.emit(
        buffer,
        branch_off,
        &branch_to_cave,
        None,
        "kernel-boot-syscallmask.tail_redirect",
        "b cave [syscallmask C22 mutate mask then setter]",
    )?;
    records.emit(
        buffer,
        cave_off,
        &cave_bytes,
        None,
        "kernel-boot-syscallmask.c22_cave",
        "syscallmask C22 cave (ff blob + structural mutator + setter tail)",
    )?;
    Ok(())
}

/// The low-level apply wrapper: the callee the error-string manager invokes three times (w1=0,1,2).
fn find_apply_func(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let manager = find_manager_func(cfw, buffer)?;
    find_wrapper_in_manager(cfw, buffer, manager)
}

fn find_manager_func(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let error_strings = [
        "failed to apply unix syscall mask",
        "failed to apply mach trap mask",
        "failed to apply kernel MIG routine mask",
    ];
    let mut candidates: Option<Vec<usize>> = None;
    for string in error_strings {
        let str_off = buffer.find_string(string, 0)?;
        let refs = cfw.base().find_string_refs(buffer, str_off);
        let mut starts: Vec<usize> = refs
            .iter()
            .filter_map(|r| {
                cfw.base()
                    .find_function_start(buffer, r.adrp_offset, 0x4000)
            })
            .collect();
        starts.sort_unstable();
        starts.dedup();
        if starts.is_empty() {
            return None;
        }
        candidates = Some(match candidates {
            Some(existing) => existing
                .into_iter()
                .filter(|func| starts.contains(func))
                .collect(),
            None => starts,
        });
        if candidates.as_ref().map(|c| c.is_empty()).unwrap_or(true) {
            return None;
        }
    }
    candidates?.into_iter().min()
}

fn find_wrapper_in_manager(cfw: &KernelCfwBase, buffer: &Buffer, manager: usize) -> Option<usize> {
    let func_end = cfw.find_func_end(buffer, manager, 0x300);
    let mut target_calls: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut off = manager;
    while off < func_end {
        if let Some(target) = cfw.base().decode_bl(buffer, off) {
            match target_calls.iter_mut().find(|(t, _)| *t == target) {
                Some((_, calls)) => calls.push(off),
                None => target_calls.push((target, vec![off])),
            }
        }
        off += 4;
    }
    // Most-called first; ties by target for determinism.
    target_calls.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    for (target, calls) in &target_calls {
        if calls.len() < 3 {
            continue;
        }
        let mut whiches: Vec<u32> = calls
            .iter()
            .filter_map(|&call| extract_w1_imm(buffer, manager, call))
            .collect();
        whiches.sort_unstable();
        whiches.dedup();
        if [0, 1, 2].iter().all(|v| whiches.contains(v)) {
            return Some(*target);
        }
    }
    None
}

/// The nearest `mov w1, #imm` ahead of a call site, within 0x20 bytes.
fn extract_w1_imm(buffer: &Buffer, func_off: usize, call_off: usize) -> Option<u32> {
    let scan_start = func_off.max(call_off.saturating_sub(0x20));
    let mut off = call_off.checked_sub(4)?;
    while off >= scan_start {
        if let Some(w) = word(buffer, off)
            && let Some((rd, imm)) = movz_w(w)
            && rd == 1
        {
            return Some(imm);
        }
        if off < 4 {
            break;
        }
        off -= 4;
    }
    None
}

/// The pre-setter helper BL: the first BL after the first `cbz x2` in the wrapper prologue.
fn find_inject_bl(cfw: &KernelCfwBase, buffer: &Buffer, func_off: usize) -> Option<usize> {
    let func_end = cfw.find_func_end(buffer, func_off, 0x280);
    let scan_end = (func_off + 0x80).min(func_end);
    let mut seen_cbz_x2 = false;
    let mut off = func_off;
    while off < scan_end {
        let w = word(buffer, off)?;
        if inst::is_cbz_x(w) && inst::rd(w) == 2 {
            seen_cbz_x2 = true;
        } else if seen_cbz_x2 && cfw.base().decode_bl(buffer, off).is_some() {
            return Some(off);
        }
        off += 4;
    }
    None
}

/// The last unconditional `B` into kernel text — the setter tail branch.
fn find_tail_branch(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    func_off: usize,
) -> Option<(usize, usize)> {
    let func_end = cfw.find_func_end(buffer, func_off, 0x280);
    let kern_text = cfw.kern_text_range();
    let mut off = func_end.checked_sub(4)?;
    while off >= func_off {
        if let Some(w) = word(buffer, off)
            && w & 0xFC00_0000 == 0x1400_0000
        {
            let imm26 = w & 0x03FF_FFFF;
            let signed = ((imm26 << 6) as i32 >> 6) as i64;
            let target = off as i64 + signed * 4;
            if target >= 0 {
                let target = target as usize;
                let in_text = kern_text
                    .map(|(s, e)| target >= s && target < e)
                    .unwrap_or(false);
                if in_text {
                    return Some((off, target));
                }
            }
        }
        if off < 4 {
            break;
        }
        off -= 4;
    }
    None
}

/// The mutation helper: the function immediately after the helper's containing function, which must
/// open with PACIBSP or BTI.
fn resolve_mutator(cfw: &KernelCfwBase, buffer: &Buffer, helper_target: usize) -> Option<usize> {
    let helper_func = cfw
        .base()
        .find_function_start(buffer, helper_target, 0x4000)?;
    let mutator_off = cfw.find_func_end(buffer, helper_func, 0x200);
    if mutator_off <= helper_target || mutator_off >= helper_func + 0x200 {
        return None;
    }
    let head = word(buffer, mutator_off)?;
    (head == arm64::PACIBSP || head == 0xD503_241F).then_some(mutator_off)
}

/// Build the C22 cave: a 0x100-byte 0xFF blob followed by the code section. Returns the full bytes
/// and the code-section start offset.
fn build_cave(cave_off: usize, zalloc_off: usize, setter_off: usize) -> Option<(Vec<u8>, usize)> {
    let code_off = cave_off + FF_BLOB_SIZE;
    let mut code: Vec<u32> = vec![
        sm::CBZ_X2_0X6C,
        sm::SUB_SP_0X40,
        sm::STP_X19_X20_0X10,
        sm::STP_X21_X22_0X20,
        sm::STP_FP_LR_0X30,
        sm::MOV_X19_X0,
        sm::MOV_X20_X1,
        sm::MOV_X21_X2,
        sm::MOV_X22_X3,
        sm::MOV_X8_8,
        sm::MOV_X0_X17,
        sm::MOV_X1_X21,
        sm::MOV_X2_0,
    ];
    // 13: adr x3, #blobDelta — the blob sits at cave_off, the code at code_off.
    let adr_off = code_off + code.len() * 4;
    let blob_delta = cave_off as i64 - adr_off as i64;
    let delta = blob_delta as u32;
    let immlo = delta & 0x3;
    let immhi = (delta >> 2) & 0x7FFFF;
    code.push((immlo << 29) | (0b10000 << 24) | (immhi << 5) | 3);

    code.push(sm::UDIV_X4_X22_X8);
    code.push(sm::MSUB_X10_X4_X8_X22);
    code.push(sm::CBZ_X10_8);
    code.push(sm::ADD_X4_X4_1);

    // 18: bl mutator.
    let bl_off = code_off + code.len() * 4;
    let bl = arm64::encoder::bl(bl_off as i64, zalloc_off as i64)?;
    code.push(u32::from_le_bytes(bl));

    code.push(sm::MOV_X0_X19);
    code.push(sm::MOV_X1_X20);
    code.push(sm::MOV_X2_X21);
    code.push(sm::MOV_X3_X22);
    code.push(sm::LDP_X19_X20_0X10);
    code.push(sm::LDP_X21_X22_0X20);
    code.push(sm::LDP_FP_LR_0X30);
    code.push(sm::ADD_SP_0X40);

    // 27: b setter (tail-call).
    let branch_off = code_off + code.len() * 4;
    let branch = arm64::encoder::b(branch_off as i64, setter_off as i64)?;
    code.push(u32::from_le_bytes(branch));

    let mut bytes = vec![0xFFu8; FF_BLOB_SIZE];
    for w in code {
        bytes.extend_from_slice(&arm64::encode_u32(w));
    }
    Some((bytes, code_off))
}
