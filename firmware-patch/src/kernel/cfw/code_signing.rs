// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/CodeSigning/*.swift.
//
// The kernel CFW code-signing patches: the AMFI trustcache always-allow stub, the AMFI
// post-validation compare relax, the load_dylinker policy-gate bypass, and the C21-v3 /
// faithful-C23 cred-label trampolines. (AmfiExecve is deliberately not called, matching upstream.)

use crate::arm64::{self, Disassembler, constants, encoder};
use crate::binary::Buffer;
use crate::component::{Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::support::{self, va};

const COMPONENT: &str = "kernelcache";

pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let disasm = Disassembler::new().ok();
    let mut records = Records::new(COMPONENT, context);

    // Group A.
    patch_amfi_cdhash_in_trustcache(&cfw, buffer, &mut records)?;
    // Group B.
    patch_post_validation_additional(&cfw, buffer, &mut records)?;
    patch_load_dylinker(&cfw, buffer, &mut records)?;
    // Group C.
    patch_cred_label_update_execve(&cfw, buffer, disasm.as_ref(), &mut records)?;
    patch_hook_cred_label_update_execve(&cfw, buffer, &mut records)?;

    Ok(records.finish())
}

// MARK: - AMFIIsCDHashInTrustCache (always-allow stub)

pub(crate) fn patch_amfi_cdhash_in_trustcache(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let (amfi_start, amfi_end) = cfw.base().amfi_text_range(buffer);

    // 26.x passes the out-param pointer in x2; iOS 27 AMFI took another arg and passes x3.
    const OUT_PARAM_CANDIDATES: [u32; 2] = [2, 3];
    const MOV_X20_X0: u32 = 0xAA00_03F4;
    const STP_MASK: u32 = 0xFFC0_7FFF;
    const STP_VAL: u32 = 0xA900_7FFF;
    const BL_MASK: u32 = 0xFC00_0000;
    const BL_VAL: u32 = 0x9400_0000;
    const CBNZ_W_MASK: u32 = 0x7F00_0000;
    const CBNZ_W_VAL: u32 = 0x3500_0000;
    const CBZ_X_MASK: u32 = 0xFF00_0000;
    const CBZ_X_VAL: u32 = 0xB400_0000;

    let mut hits: Vec<(usize, u32)> = Vec::new();
    let mut off = amfi_start;
    while off + 4 < amfi_end {
        if buffer.u32_at(off) != Some(constants::PACIBSP) {
            off += 4;
            continue;
        }
        let func_start = off;
        let mut func_end = (func_start + 0x200).min(amfi_end);
        let mut probe = func_start + 4;
        while probe < func_end {
            if buffer.u32_at(probe) == Some(constants::PACIBSP) {
                func_end = probe;
                break;
            }
            probe += 4;
        }

        let insns: Vec<u32> = (func_start..func_end)
            .step_by(4)
            .filter_map(|p| buffer.u32_at(p))
            .collect();

        // i1: mov x19, xN ; i2: stp xzr,xzr,[sp,..] ; i3: mov xN, sp ; i4: bl ; i5: mov x20,x0 ;
        // then cbnz w0 (rt 0) and cbz x19 (rt 19) after i5.
        for out_param in OUT_PARAM_CANDIDATES {
            // `mov x19, xN` (ORR X19, XZR, XN) and `mov xN, sp` (ADD XN, SP, #0).
            let mov_x19_xn = 0xAA00_03F3 | (out_param << 16);
            let mov_xn_sp = 0x9100_03E0 | out_param;
            if let Some(i1) = insns.iter().position(|&w| w == mov_x19_xn)
                && let Some(i2rel) = insns[i1 + 1..]
                    .iter()
                    .position(|&w| w & STP_MASK == STP_VAL)
                && let i2 = i1 + 1 + i2rel
                && let Some(i3rel) = insns[i2 + 1..].iter().position(|&w| w == mov_xn_sp)
                && let i3 = i2 + 1 + i3rel
                && let Some(i4rel) = insns[i3 + 1..].iter().position(|&w| w & BL_MASK == BL_VAL)
                && let i4 = i3 + 1 + i4rel
                && let Some(i5rel) = insns[i4 + 1..].iter().position(|&w| w == MOV_X20_X0)
                && let i5 = i4 + 1 + i5rel
                && insns[i5 + 1..]
                    .iter()
                    .any(|&w| w & CBNZ_W_MASK == CBNZ_W_VAL && w & 0x1F == 0)
                && insns[i5 + 1..]
                    .iter()
                    .any(|&w| w & CBZ_X_MASK == CBZ_X_VAL && w & 0x1F == 19)
            {
                hits.push((func_start, out_param));
                break;
            }
        }
        off = func_end;
    }

    if hits.len() != 1 {
        return Ok(());
    }
    let (func_start, out_param) = hits[0];
    // On iOS 27 (`out_param == 3`), AMFI reads a hash type from the record, so leave it to caller.
    let sites: &[(usize, u32, &str, &str)] = if out_param == 2 {
        &[
            (
                0usize,
                constants::MOV_X0_1,
                "kernel-boot-amfi_trustcache.1",
                "mov x0,#1 [AMFIIsCDHashInTrustCache]",
            ),
            (
                4,
                constants::CBZ_X2_8,
                "kernel-boot-amfi_trustcache.2",
                "cbz x2,+8 [AMFIIsCDHashInTrustCache]",
            ),
            (
                8,
                constants::STR_X0_X2,
                "kernel-boot-amfi_trustcache.3",
                "str x0,[x2] [AMFIIsCDHashInTrustCache]",
            ),
            (
                12,
                constants::RET,
                "kernel-boot-amfi_trustcache.4",
                "ret [AMFIIsCDHashInTrustCache]",
            ),
        ]
    } else {
        &[
            (
                0usize,
                constants::MOV_X0_1,
                "kernel-boot-amfi_trustcache.1",
                "mov x0,#1 [AMFIIsCDHashInTrustCache]",
            ),
            (
                4,
                constants::RET,
                "kernel-boot-amfi_trustcache.4",
                "ret [AMFIIsCDHashInTrustCache]",
            ),
        ]
    };
    for &(delta, word, id, desc) in sites {
        let at = func_start + delta;
        records.emit(buffer, at, &arm64::encode_u32(word), va(cfw, at), id, desc)?;
    }
    Ok(())
}

// MARK: - postValidation additional (cmp w0,#imm -> cmp w0,w0)

pub(crate) fn patch_post_validation_additional(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let str_off = match buffer.find_string("AMFI: code signature validation failed", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    if refs.is_empty() {
        return Ok(());
    }

    let mut seen_funcs = std::collections::BTreeSet::new();
    let mut hits = std::collections::BTreeSet::new();
    let mut already = std::collections::BTreeSet::new();

    for reference in &refs {
        let caller_start =
            match cfw
                .base()
                .find_function_start(buffer, reference.adrp_offset, 0x4000)
            {
                Some(start) if seen_funcs.insert(start) => start,
                _ => continue,
            };
        let caller_end = cfw.find_func_end(buffer, caller_start, 0x2000);

        let mut bl_targets = std::collections::BTreeSet::new();
        let mut scan = caller_start;
        while scan < caller_end {
            if let Some(target) = cfw.base().decode_bl(buffer, scan) {
                bl_targets.insert(target);
            }
            scan += 4;
        }

        for &bl_target in &bl_targets {
            if !cfw.is_in_code_range(bl_target) {
                continue;
            }
            let target = cfw.base().function_body(buffer, bl_target);
            let callee_end = cfw.find_func_end(buffer, target, 0x200);
            let mut off = target;
            while off + 4 < callee_end {
                let i0 = buffer.u32_at(off).unwrap_or(0);
                let i1 = buffer.u32_at(off + 4).unwrap_or(0);
                if i1 & 0xFF00_001F == 0x5400_0001 {
                    // b.ne
                    let is_imm = i0 & 0xFFC0_03FF == 0x7100_001F
                        && crate::kernel::base::is_sha256_reject_compare(
                            arm64::inst::add_sub_imm12(i0),
                        );
                    let is_already = i0 == constants::CMP_W0_W0; // cmp w0,w0
                    if is_imm || is_already {
                        let mut has_bl = false;
                        let floor = off.saturating_sub(12).max(target);
                        let mut back = off.wrapping_sub(4);
                        while back >= floor && back >= target {
                            if cfw.base().decode_bl(buffer, back).is_some() {
                                has_bl = true;
                                break;
                            }
                            if back < 4 {
                                break;
                            }
                            back -= 4;
                        }
                        if has_bl {
                            if is_already {
                                already.insert(off);
                            } else {
                                hits.insert(off);
                            }
                        }
                    }
                }
                off += 4;
            }
        }
    }

    if hits.is_empty() && already.len() == 1 {
        return Ok(()); // base postValidation owns this site already
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let patch_off = *hits.iter().next().unwrap();
    records.emit(
        buffer,
        patch_off,
        &arm64::encode_u32(constants::CMP_W0_W0),
        va(cfw, patch_off),
        "kernel-boot-post_validation_unsigned.cmp_w0_w0",
        "cmp w0,w0 [postValidation additional]",
    )?;
    Ok(())
}

// MARK: - load_dylinker policy bypass

pub(crate) fn patch_load_dylinker(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let str_off = match buffer.find_string("/usr/lib/dyld", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    for reference in &refs {
        if !cfw.is_in_code_range(reference.adrp_offset) {
            continue;
        }
        let func_start = match cfw
            .base()
            .find_function_start(buffer, reference.adrp_offset, 0x4000)
        {
            Some(start) => start,
            None => continue,
        };
        let func_end = cfw.find_func_end(buffer, func_start, 0x1200);

        // BL <check> ; CBZ W0, <allow> ; MOV W0, #2 (deny selector).
        let mut off = func_start;
        while off + 12 <= func_end {
            let bl = buffer.u32_at(off).unwrap_or(0);
            let cbz = buffer.u32_at(off + 4).unwrap_or(0);
            let sel = buffer.u32_at(off + 8).unwrap_or(0);
            // The CBZ at off+4 selects the allow path; replace the BL at off with a direct
            // branch to that allow target, skipping the policy check entirely.
            if arm64::inst::is_bl(bl)
                && arm64::inst::is_cbz_w(cbz)
                && arm64::inst::rd(cbz) == 0
                && sel == 0x5280_0040
                && let Some((allow_target, _)) = cfw.decode_branch_target(buffer, off + 4)
                && let Some(bytes) = encoder::b(off as i64, allow_target as i64)
            {
                records.emit(
                    buffer,
                    off,
                    &bytes,
                    va(cfw, off),
                    "kernel-boot-load_dylinker.policy_bypass",
                    "b [_load_dylinker policy bypass]",
                )?;
                return Ok(());
            }
            off += 4;
        }
    }
    Ok(())
}

// MARK: - _cred_label_update_execve (C21-v3)

const RELAX_CS_MASK_AND: u32 = 0x1212_6508; // and w8, w8, #0xFFFFC0FF
const RELAX_SET_ORR: u32 = 0x321E_0508; // orr w8, w8, #0xC
const LDR_W8_X26: u32 = 0xB940_0348;
const STR_W8_X26: u32 = 0xB900_0348;
const MOV_W0_0_U32: u32 = 0x5280_0000;
const MOV_W0_1_U32: u32 = 0x5280_0020;

pub(crate) fn patch_cred_label_update_execve(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    disasm: Option<&Disassembler>,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let disasm = match disasm {
        Some(d) => d,
        None => return Ok(()),
    };
    let func_off = match locate_cred_label(cfw, buffer, disasm) {
        Some(off) => off,
        None => return Ok(()),
    };
    let epilogue_off = match find_epilogue(cfw, buffer, disasm, func_off) {
        Some(off) => off,
        None => return Ok(()),
    };

    let deny_off = find_deny_return(buffer, func_off, epilogue_off);
    let deny_already = match deny_off {
        Some(off) => buffer.u32_at(off) == Some(MOV_W0_0_U32),
        None => return Ok(()),
    };

    let success_exits = find_success_exits(cfw, buffer, func_off, epilogue_off);
    if success_exits.is_empty() {
        return Ok(());
    }

    let csflags_insn = match find_csflags_reload(cfw, buffer, disasm, func_off) {
        Some(word) => word,
        None => return Ok(()),
    };

    let mut deny_cave_off = None;
    if !deny_already {
        deny_cave_off = cfw.find_code_cave(buffer, 8, 4);
        if deny_cave_off.is_none() {
            return Ok(());
        }
    }

    // Success cave: 32 bytes. When the first free run also fits deny (iOS 18 kernels), the two
    // share one 40-byte run, deny first; if that first run is under 40 bytes, take the separate
    // 40-byte run instead.
    let mut success_cave = cfw.find_code_cave(buffer, 32, 4);
    if let (Some(d), Some(s)) = (deny_cave_off, success_cave)
        && s == d
    {
        success_cave = match cfw.find_code_cave(buffer, 40, 4) {
            Some(c) if c == d => Some(d + 8),
            Some(c) => Some(c),
            None => None,
        };
    }
    let success_cave_off = match success_cave {
        Some(off) => off,
        None => return Ok(()),
    };

    if !deny_already && let (Some(deny_off), Some(deny_cave_off)) = (deny_off, deny_cave_off) {
        let branch_back = match encoder::b((deny_cave_off + 4) as i64, epilogue_off as i64) {
            Some(b) => b,
            None => return Ok(()),
        };
        let mut shell = Vec::new();
        shell.extend_from_slice(&arm64::encode_u32(MOV_W0_0_U32));
        shell.extend_from_slice(&branch_back);
        for i in (0..shell.len()).step_by(4) {
            records.emit(
                buffer,
                deny_cave_off + i,
                &shell[i..i + 4],
                None,
                "kernel-boot-cred_label_update_execve.deny_cave",
                "deny_trampoline [_cred_label_update_execve C21-v3]",
            )?;
        }
        let branch_to_cave = match encoder::b(deny_off as i64, deny_cave_off as i64) {
            Some(b) => b,
            None => return Ok(()),
        };
        records.emit(
            buffer,
            deny_off,
            &branch_to_cave,
            None,
            "kernel-boot-cred_label_update_execve.deny_redirect",
            "b deny cave [_cred_label_update_execve C21-v3]",
        )?;
    }

    // Success shellcode (8 instrs = 32 bytes).
    let success_branch_back = match encoder::b((success_cave_off + 28) as i64, epilogue_off as i64)
    {
        Some(b) => b,
        None => return Ok(()),
    };
    let mut shell = Vec::new();
    shell.extend_from_slice(&csflags_insn.to_le_bytes());
    shell.extend_from_slice(&encode_cbz_x26_skip16());
    shell.extend_from_slice(&arm64::encode_u32(LDR_W8_X26));
    shell.extend_from_slice(&arm64::encode_u32(RELAX_CS_MASK_AND));
    shell.extend_from_slice(&arm64::encode_u32(RELAX_SET_ORR));
    shell.extend_from_slice(&arm64::encode_u32(STR_W8_X26));
    shell.extend_from_slice(&arm64::encode_u32(MOV_W0_0_U32));
    shell.extend_from_slice(&success_branch_back);
    for i in (0..shell.len()).step_by(4) {
        records.emit(
            buffer,
            success_cave_off + i,
            &shell[i..i + 4],
            None,
            "kernel-boot-cred_label_update_execve.success_cave",
            "success_trampoline [_cred_label_update_execve C21-v3]",
        )?;
    }

    for exit_off in success_exits {
        let branch = match encoder::b(exit_off as i64, success_cave_off as i64) {
            Some(b) => b,
            None => return Ok(()),
        };
        records.emit(
            buffer,
            exit_off,
            &branch,
            None,
            "kernel-boot-cred_label_update_execve.success_redirect",
            "b success cave [_cred_label_update_execve C21-v3]",
        )?;
    }
    Ok(())
}

fn encode_cbz_x26_skip16() -> [u8; 4] {
    arm64::encode_u32(0xB400_0000 | (4 << 5) | 26)
}

fn locate_cred_label(cfw: &KernelCfwBase, buffer: &Buffer, disasm: &Disassembler) -> Option<usize> {
    let anchors = [
        "AMFI: hook..execve() killing",
        "Attempt to execute completely unsigned code",
        "Attempt to execute a Legacy VPN Plugin",
        "dyld signature cannot be verified",
    ];
    let mut candidates = std::collections::BTreeSet::new();
    for anchor in anchors {
        if let Some(str_off) = buffer.find_string(anchor, 0) {
            for reference in cfw.base().find_string_refs(buffer, str_off) {
                if let Some(func) =
                    cfw.base()
                        .find_function_start(buffer, reference.adrp_offset, 0x4000)
                {
                    candidates.insert(func);
                }
            }
        }
    }
    let mut best: Option<usize> = None;
    let mut best_score = -1i64;
    for func_off in candidates {
        let func_end = cfw.find_func_end(buffer, func_off, 0x1000);
        let score = (func_end - func_off) as i64;
        if score > best_score && is_cred_label_candidate(cfw, buffer, disasm, func_off) {
            best_score = score;
            best = Some(func_off);
        }
    }
    best
}

fn is_cred_label_candidate(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    disasm: &Disassembler,
    func_off: usize,
) -> bool {
    let func_end = cfw.find_func_end(buffer, func_off, 0x1000);
    if func_end - func_off < 0x200 {
        return false;
    }
    find_csflags_reload(cfw, buffer, disasm, func_off).is_some()
}

fn find_epilogue(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    disasm: &Disassembler,
    func_off: usize,
) -> Option<usize> {
    let func_end = cfw.find_func_end(buffer, func_off, 0x1000);
    let mut off = func_end.saturating_sub(4);
    while off >= func_off {
        if let Some(insn) = disasm.disassemble_one(buffer.bytes(off, 4).ok()?, off as u64) {
            let op = insn.operand_string.replace(' ', "");
            if insn.mnemonic == "ldp" && op.starts_with("x29,x30,[sp") {
                return Some(off);
            }
        }
        if off < func_off + 4 {
            break;
        }
        off -= 4;
    }
    None
}

fn find_deny_return(buffer: &Buffer, func_off: usize, epilogue_off: usize) -> Option<usize> {
    let scan_start = func_off.max(epilogue_off.saturating_sub(0x40));
    let mut off = epilogue_off.saturating_sub(4);
    while off >= scan_start {
        if buffer.u32_at(off) == Some(MOV_W0_1_U32) && off + 4 == epilogue_off {
            return Some(off);
        }
        if off < scan_start + 4 {
            break;
        }
        off -= 4;
    }
    None
}

fn find_success_exits(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    func_off: usize,
    epilogue_off: usize,
) -> Vec<usize> {
    let mut exits = Vec::new();
    let func_end = cfw.find_func_end(buffer, func_off, 0x1000);
    let mut off = func_off;
    while off < func_end {
        if cfw.decode_b_branch(buffer, off) == Some(epilogue_off) {
            let scan_back = func_off.max(off.saturating_sub(0x10));
            let mut prev = off.saturating_sub(4);
            let mut has_mov = false;
            while prev >= scan_back {
                if buffer.u32_at(prev) == Some(MOV_W0_0_U32) {
                    has_mov = true;
                    break;
                }
                if prev < scan_back + 4 {
                    break;
                }
                prev -= 4;
            }
            if has_mov {
                exits.push(off);
            }
        }
        off += 4;
    }
    exits
}

fn find_csflags_reload(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    disasm: &Disassembler,
    func_off: usize,
) -> Option<u32> {
    let func_end = cfw.find_func_end(buffer, func_off, 0x1000);
    let mut off = func_off;
    while off < func_end {
        if let Some(insn) = disasm.disassemble_one(buffer.bytes(off, 4).ok()?, off as u64) {
            let op = insn.operand_string.replace(' ', "");
            if insn.mnemonic == "ldr" && op.starts_with("x26,[x29") {
                return buffer.u32_at(off);
            }
        }
        off += 4;
    }
    None
}

// MARK: - _hook_cred_label_update_execve (faithful C23)

const HOOK_CRED_LABEL_INDEX: usize = 18;
const C23_CAVE_WORDS: usize = 46;

pub(crate) fn patch_hook_cred_label_update_execve(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let ops_table = match support::find_sandbox_ops_table(buffer) {
        Some(table) => table,
        None => return Ok(()),
    };
    let entry_off = ops_table + HOOK_CRED_LABEL_INDEX * 8;
    if entry_off + 8 > buffer.len() {
        return Ok(());
    }
    let entry_raw = buffer.u64_at(entry_off).unwrap_or(0);
    if entry_raw == 0 || entry_raw & (1 << 63) == 0 {
        return Ok(());
    }
    let wrapper_off = match cfw.decode_chained_ptr(buffer, entry_raw) {
        Some(off) if support::in_code(cfw, off) => off,
        _ => return Ok(()),
    };

    let vfs_ctx = match find_vfs_context_current(cfw, buffer) {
        Some(off) => off,
        None => return Ok(()),
    };
    let vnode_getattr = match find_vnode_getattr(cfw, buffer) {
        Some(off) => off,
        None => return Ok(()),
    };

    let cave_off = match cfw.find_code_cave(buffer, C23_CAVE_WORDS * 4, 4) {
        Some(off) => off,
        None => return Ok(()),
    };
    let cave_bytes = match build_c23_cave(cave_off, vfs_ctx, vnode_getattr, wrapper_off) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let new_entry = match support::retarget_auth_rebase(entry_raw, cave_off) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };

    records.emit(
        buffer,
        entry_off,
        &new_entry,
        None,
        "kernel-boot-hook_cred_label.ops_retarget",
        "retarget ops[18] to faithful C23 cave [_hook_cred_label_update_execve]",
    )?;
    records.emit(
        buffer,
        cave_off,
        &cave_bytes,
        None,
        "kernel-boot-hook_cred_label.c23_cave",
        "faithful upstream C23 cave (vnode getattr -> uid/gid/P_SUGID fixup -> wrapper)",
    )?;
    Ok(())
}

fn find_vfs_context_current(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let (ks, ke) = cfw.kern_text_range()?;
    let prefix = [
        constants::PACIBSP,
        constants::STP_FP_LR_PRE,
        constants::MOV_FP_SP,
        constants::MRS_X0_TPIDR_EL1,
    ];
    let mut hits = Vec::new();
    let mut off = ks;
    while off + (prefix.len() + 1) * 4 <= ke {
        let matched = prefix
            .iter()
            .enumerate()
            .all(|(i, &w)| buffer.u32_at(off + i * 4) == Some(w));
        if matched {
            let w5 = buffer.u32_at(off + prefix.len() * 4).unwrap_or(0);
            if arm64::inst::is_ldr_imm64(w5) && arm64::inst::rn(w5) == 0 && arm64::inst::rd(w5) == 1
            {
                hits.push(off);
            }
        }
        off += 4;
    }
    if hits.len() == 1 { Some(hits[0]) } else { None }
}

fn find_vnode_getattr(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<usize> {
    let mut search_start = buffer.find_string("vnode_getattr", 0)?;
    for _ in 0..6 {
        let refs = cfw.base().find_string_refs(buffer, search_start);
        if let Some(reference) = refs.first() {
            let ref_off = reference.adrp_offset;
            let scan_limit = ref_off.saturating_sub(80);
            let mut scan = ref_off.saturating_sub(4);
            while scan >= scan_limit {
                if let Some(target) = cfw.base().decode_bl(buffer, scan)
                    && support::in_code(cfw, target)
                {
                    return Some(target);
                }
                if scan < scan_limit + 4 {
                    break;
                }
                scan -= 4;
            }
        }
        match buffer.find_string("vnode_getattr", search_start + 1) {
            Some(next) => search_start = next,
            None => break,
        }
    }
    None
}

fn build_c23_cave(
    cave_off: usize,
    vfs_ctx: usize,
    vnode_getattr: usize,
    wrapper_off: usize,
) -> Option<Vec<u8>> {
    use constants::c23;
    let mut code: Vec<u32> = Vec::with_capacity(C23_CAVE_WORDS);
    code.push(constants::NOP);
    code.push(c23::CBZ_X3_0XA8);
    code.push(c23::SUB_SP_0X400);
    code.push(c23::STP_FP_LR);
    code.push(c23::STP_X0_X1_0X10);
    code.push(c23::STP_X2_X3_0X20);
    code.push(c23::STP_X4_X5_0X30);
    code.push(c23::STP_X6_X7_0X40);
    code.push(constants::NOP);
    let bl_vfs = encoder::bl((cave_off + code.len() * 4) as i64, vfs_ctx as i64)?;
    code.push(u32::from_le_bytes(bl_vfs));
    code.push(c23::MOV_X2_X0);
    code.push(c23::LDR_X0_SP_0X28);
    code.push(c23::ADD_X1_SP_0X80);
    code.push(c23::MOVZ_W8_0X380);
    code.push(c23::STP_XZR_X8);
    code.push(c23::STP_XZR_XZR_0X10);
    code.push(constants::NOP);
    let bl_getattr = encoder::bl((cave_off + code.len() * 4) as i64, vnode_getattr as i64)?;
    code.push(u32::from_le_bytes(bl_getattr));
    code.push(c23::CBNZ_X0_0X4C);
    code.push(c23::MOV_W2_0);
    code.push(c23::LDR_W8_SP_0XCC);
    code.push(c23::TBZ_W8_11_0X14);
    code.push(c23::LDR_W8_SP_0XC4);
    code.push(c23::LDR_X0_SP_0X18);
    code.push(c23::STR_W8_X0_0X18);
    code.push(c23::MOV_W2_1);
    code.push(c23::LDR_W8_SP_0XCC);
    code.push(c23::TBZ_W8_10_0X14);
    code.push(c23::MOV_W2_1);
    code.push(c23::LDR_W8_SP_0XC8);
    code.push(c23::LDR_X0_SP_0X18);
    code.push(c23::STR_W8_X0_0X28);
    code.push(c23::CBZ_W2_0X14);
    code.push(c23::LDR_X0_SP_0X20);
    code.push(c23::LDR_W8_X0_0X454);
    code.push(c23::ORR_W8_0X100);
    code.push(c23::STR_W8_X0_0X454);
    code.push(c23::LDP_X0_X1_0X10);
    code.push(c23::LDP_X2_X3_0X20);
    code.push(c23::LDP_X4_X5_0X30);
    code.push(c23::LDP_X6_X7_0X40);
    code.push(c23::LDP_FP_LR);
    code.push(c23::ADD_SP_0X400);
    code.push(constants::NOP);
    let branch_back = encoder::b((cave_off + code.len() * 4) as i64, wrapper_off as i64)?;
    code.push(u32::from_le_bytes(branch_back));
    code.push(constants::NOP);

    if code.len() != C23_CAVE_WORDS {
        return None;
    }
    let mut bytes = Vec::with_capacity(C23_CAVE_WORDS * 4);
    for word in code {
        bytes.extend_from_slice(&arm64::encode_u32(word));
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use macho::{HeaderBuilder, MH_EXECUTE, SegmentInfo, VM_PROT_EXECUTE, VM_PROT_READ};

    #[test]
    fn cred_label_uses_separate_success_cave_when_first_cave_is_under_40_bytes() {
        const PAGE: usize = 0x4000;
        const BASE: u64 = 0xFFFF_FE00_0700_0000;
        let mut header = HeaderBuilder::new(0x0100_000C, 2, MH_EXECUTE);
        header.add_command(
            SegmentInfo {
                name: "__TEXT".into(),
                vm_address: BASE,
                vm_size: PAGE as u64,
                file_offset: 0,
                file_size: PAGE as u64,
                max_protection: VM_PROT_READ,
                init_protection: VM_PROT_READ,
                flags: 0,
                sections: Vec::new(),
            }
            .to_bytes()
            .unwrap(),
        );
        header.add_command(
            SegmentInfo {
                name: "__TEXT_EXEC".into(),
                vm_address: BASE + PAGE as u64,
                vm_size: PAGE as u64,
                file_offset: PAGE as u64,
                file_size: PAGE as u64,
                max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                init_protection: VM_PROT_READ | VM_PROT_EXECUTE,
                flags: 0,
                sections: Vec::new(),
            }
            .to_bytes()
            .unwrap(),
        );
        let header_bytes = header.build().unwrap();
        let mut image = vec![0u8; PAGE * 2];
        image[..header_bytes.len()].copy_from_slice(&header_bytes);

        let write_u32 = |buf: &mut [u8], off: usize, val: u32| {
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        let anchor = b"AMFI: hook..execve() killing\0";
        let str_off = 0x800usize;
        image[str_off..str_off + anchor.len()].copy_from_slice(anchor);

        // Fill __TEXT_EXEC with NOPs so only explicit zero runs count as code caves.
        for off in (PAGE..PAGE * 2).step_by(4) {
            write_u32(&mut image, off, constants::NOP);
        }
        // First cave: 36 bytes (fits deny=8 and success=32 individually, but < 40 combined).
        let first_cave = PAGE;
        image[first_cave..first_cave + 36].fill(0);
        // Second cave: 48 bytes (>= 40 combined).
        let second_cave = PAGE + 0x40;
        image[second_cave..second_cave + 48].fill(0);

        // Minimal _cred_label_update_execve function (>= 0x200 bytes) starting at PAGE + 0x100.
        let func_off = PAGE + 0x100;
        write_u32(&mut image, func_off, constants::PACIBSP);
        // ADRP x0, 0x0 (page delta from func_off+4 == -(PAGE>>12) == -1)
        let imm21 = (-((func_off + 4) as i32 >> 12) as u32) & 0x1F_FFFF;
        write_u32(
            &mut image,
            func_off + 4,
            0x9000_0000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7_FFFF) << 5),
        );
        write_u32(
            &mut image,
            func_off + 8,
            0x9100_0000 | ((str_off as u32) << 10),
        ); // ADD x0, x0, #0x800
        write_u32(&mut image, func_off + 12, 0xF940_0FBA); // LDR x26, [x29, #0x18]

        let deny_off = func_off + 0x200;
        let epilogue_off = deny_off + 4;
        write_u32(&mut image, deny_off, MOV_W0_1_U32);
        write_u32(&mut image, epilogue_off, 0xA8C1_7BFD); // LDP x29, x30, [sp], #0x10
        write_u32(&mut image, epilogue_off + 4, 0xD65F_0FFF); // RETAB

        let success_off = epilogue_off + 0x20;
        write_u32(&mut image, success_off - 4, MOV_W0_0_U32);
        let b_epilogue = encoder::b(success_off as i64, epilogue_off as i64).unwrap();
        image[success_off..success_off + 4].copy_from_slice(&b_epilogue);
        write_u32(&mut image, success_off + 4, constants::PACIBSP);

        let mut buffer = Buffer::new(image);
        let cfw = KernelCfwBase::parse(&buffer).unwrap();
        let disasm = Disassembler::new().unwrap();
        let context = Context::unrestricted();
        let mut records = Records::new("kernelcache", &context);

        patch_cred_label_update_execve(&cfw, &mut buffer, Some(&disasm), &mut records).unwrap();
        let written = records.finish();

        let deny_cave: Vec<_> = written
            .iter()
            .filter(|r| r.patch_id == "kernel-boot-cred_label_update_execve.deny_cave")
            .collect();
        let deny_redirect: Vec<_> = written
            .iter()
            .filter(|r| r.patch_id == "kernel-boot-cred_label_update_execve.deny_redirect")
            .collect();
        let success_cave: Vec<_> = written
            .iter()
            .filter(|r| r.patch_id == "kernel-boot-cred_label_update_execve.success_cave")
            .collect();
        let success_redirect: Vec<_> = written
            .iter()
            .filter(|r| r.patch_id == "kernel-boot-cred_label_update_execve.success_redirect")
            .collect();

        assert_eq!(deny_cave.len(), 2);
        assert_eq!(deny_cave[0].file_offset, first_cave);
        assert_eq!(deny_redirect.len(), 1);
        assert_eq!(deny_redirect[0].file_offset, deny_off);

        assert_eq!(success_cave.len(), 8);
        assert_eq!(success_cave[0].file_offset, second_cave);
        assert_eq!(success_redirect.len(), 1);
        assert_eq!(success_redirect[0].file_offset, success_off);
    }
}
