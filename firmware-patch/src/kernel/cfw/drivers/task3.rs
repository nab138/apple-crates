// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Drivers/KernelCustomFirmwarePatchParavirtTask3.swift.
//
// The paravirtual GPU Task3 shader cache. Two indivisible parts under one declaration:
//
//  * the binary-version request — ask ParavirtualizedGraphics for version 252 (supportsTask3) while
//    the guest keeps the features of the version it was built for (clamp the granted version to the
//    kext's own before the guest's `getAPVFeaturesForVersion`, passing a refusal or an older host's
//    maximum through unchanged); and
//  * the task-identity trampoline — before the host registers a task, fill its TaskRoot header's
//    20-byte executable identity (offset 0x28) with the owning executable's cdhash, so the host
//    names the shader cache after it.
//
// All discovery is string-anchored and register/offset-free; this port decodes raw instruction
// words (the typed `Instruction::Register` carries only an opaque Capstone id), so the site
// selection — and the emitted bytes — match vphone-cli. It is all-or-nothing: unless every
// dependency resolves and every word encodes, no Task3 site is written.

use crate::arm64::{self, encoder, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

use crate::kernel::cfw::process::{decode_logical_imm, word};

const PATCH_ID: &str = "kernel-cfw-paravirt_gpu_task3";
/// The binary version whose host features include supportsTask3.
const TASK3_VERSION: u16 = 252;
/// The identity trampoline is written at `cave`; the feature-version clamp at `cave + FEATURE_SLOT`.
const FEATURE_SLOT: usize = 256;

/// Negotiate Task3 and tag each shader cache with its owning executable's hash.
pub fn paravirt_task3(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows(PATCH_ID) {
        return Ok(());
    }

    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    let name_off = match buffer.find_string("setupVersion", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw
        .base()
        .find_string_refs_in_range(buffer, name_off, (ks, ke));
    let mut starts: Vec<usize> = refs
        .iter()
        .filter_map(|r| {
            cfw.base()
                .find_function_start(buffer, r.adrp_offset, 0x4000)
        })
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let last_ref = refs.iter().map(|r| r.adrp_offset).max();
    let (func_start, last_ref) = match (starts.len(), last_ref) {
        (1, Some(last)) => (starts[0], last),
        _ => return Ok(()),
    };

    // The lone version request inside setupVersion: a `mov wR,#version` whose value is written to
    // the device and read back, then passed to the guest's feature lookup.
    let mut hits: Vec<Hit> = Vec::new();
    let mut off = func_start;
    while off < last_ref {
        if let Some(hit) = version_request_at(buffer, off) {
            hits.push(hit);
        }
        off += 4;
    }
    let hit = match hits.as_slice() {
        [single] => *single,
        _ => return Ok(()),
    };

    // One cave: the identity trampoline, then the feature-version clamp.
    let identity = match paravirt_task_identity(cfw, buffer) {
        Some(identity) => identity,
        None => return Ok(()),
    };
    let cave = match cfw.find_code_cave(buffer, FEATURE_SLOT + 32, 4) {
        Some(cave) => cave,
        None => return Ok(()),
    };

    let request = match encoder::movz_w(hit.rd, TASK3_VERSION, 0) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let code = match pv_identity_code(&identity, cave) {
        Some(code) if code.len() <= FEATURE_SLOT => code,
        _ => return Ok(()),
    };
    let branch = match encoder::b(identity.hook as i64, cave as i64) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let feature_code = match pv_feature_version_code(
        hit.granted,
        hit.version,
        cave + FEATURE_SLOT,
        hit.feature_arg + 4,
    ) {
        Some(code) => code,
        None => return Ok(()),
    };
    let feature_branch = match encoder::b(hit.feature_arg as i64, (cave + FEATURE_SLOT) as i64) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };

    let base = cfw.base();
    records.emit(
        buffer,
        cave,
        &code,
        base.file_offset_to_va(cave),
        "kernel-cfw-paravirt_gpu_task3.identity_code",
        "copy the owning executable's 20-byte cdhash into TaskRoot+0x28",
    )?;
    records.emit(
        buffer,
        identity.hook,
        &branch,
        base.file_offset_to_va(identity.hook),
        "kernel-cfw-paravirt_gpu_task3.identity_hook",
        "write Task3 identity before descriptor preparation and task registration",
    )?;
    records.emit(
        buffer,
        hit.request,
        &request,
        base.file_offset_to_va(hit.request),
        "kernel-cfw-paravirt_gpu_task3.request",
        &format!(
            "binary version request mov w{},#{} -> #{TASK3_VERSION}",
            hit.rd, hit.version
        ),
    )?;
    records.emit(
        buffer,
        cave + FEATURE_SLOT,
        &feature_code,
        base.file_offset_to_va(cave + FEATURE_SLOT),
        "kernel-cfw-paravirt_gpu_task3.features_code",
        &format!(
            "guest features from min(granted, {}); a refusal passes through",
            hit.version
        ),
    )?;
    records.emit(
        buffer,
        hit.feature_arg,
        &feature_branch,
        base.file_offset_to_va(hit.feature_arg),
        "kernel-cfw-paravirt_gpu_task3.features",
        &format!("guest features version mov x0,x{} -> b clamp", hit.granted),
    )?;
    Ok(())
}

// MARK: - Version request discovery

#[derive(Debug, Clone, Copy)]
struct Hit {
    request: usize,
    rd: u32,
    version: u16,
    granted: u32,
    feature_arg: usize,
}

/// Match the version request at `off`: `mov wR,#version` (200 ≤ version < 252), stored to the
/// device, read back, and the granted value handed to the guest's feature lookup.
fn version_request_at(buffer: &Buffer, off: usize) -> Option<Hit> {
    let (rd, version) = plain_move_w(buffer, off)?;
    if !(200..TASK3_VERSION).contains(&version) {
        return None;
    }
    let reg_disp = request_store(buffer, rd, off)?;
    let (granted, granted_off) = readback(buffer, reg_disp, off)?;
    let feature_arg = version_argument(buffer, granted, granted_off)?;
    Some(Hit {
        request: off,
        rd,
        version,
        granted,
        feature_arg,
    })
}

/// The register number and value when the instruction at `off` is a lone `mov wN,#imm16` (a MOVZ,
/// not followed by a MOVK); register 31 (WZR) is rejected.
fn plain_move_w(buffer: &Buffer, off: usize) -> Option<(u32, u16)> {
    let w = word(buffer, off)?;
    if !inst::is_movz_w(w) {
        return None;
    }
    let rd = inst::rd(w);
    if rd == 31 {
        return None;
    }
    if word(buffer, off + 4).map(is_movk_w).unwrap_or(false) {
        return None;
    }
    Some((rd, inst::mov_imm16(w) as u16))
}

/// The displacement of the register store `str wN, [xB, #disp]` within four instructions, where
/// `xB` was just loaded from memory: the version request written to the device.
fn request_store(buffer: &Buffer, rd: u32, off: usize) -> Option<i64> {
    let mut loaded_bases: Vec<u32> = Vec::new();
    let mut delta = 4;
    while delta <= 16 {
        let w = word(buffer, off + delta)?;
        if let Some(ls) = single_unsigned(w)
            && ls.is_load
        {
            loaded_bases.push(ls.rt);
        }
        if let Some(ls) = single_unsigned(w)
            && !ls.is_load
            && !ls.wide
            && ls.rt == rd
            && loaded_bases.contains(&ls.rn)
        {
            return Some(ls.disp);
        }
        if is_jump(w) || is_call(w) || is_ret(w) {
            return None;
        }
        delta += 4;
    }
    None
}

/// The 32-bit load of the same device register within the next 12 instructions: what the host
/// granted. Returns the W-register number and the load's file offset.
fn readback(buffer: &Buffer, disp: i64, off: usize) -> Option<(u32, usize)> {
    let mut delta = 8;
    while delta <= 48 {
        let w = word(buffer, off + delta)?;
        if let Some(ls) = single_unsigned(w)
            && ls.is_load
            && !ls.wide
            && ls.disp == disp
        {
            return Some((ls.rt, off + delta));
        }
        if is_ret(w) || is_uncond_b(w) || is_br(w) {
            return None;
        }
        delta += 4;
    }
    None
}

/// The `mov x0, xV` immediately before a `bl`, within the next 16 instructions, passing the granted
/// version on. `granted` is the W-register number the readback produced; the move uses its X alias.
fn version_argument(buffer: &Buffer, granted: u32, off: usize) -> Option<usize> {
    let mut delta = 4;
    while delta <= 64 {
        let w = word(buffer, off + delta)?;
        if let Some((rd, rm)) = mov_reg_x(w)
            && rd == 0
            && rm == granted
            && word(buffer, off + delta + 4)
                .map(inst::is_bl)
                .unwrap_or(false)
        {
            return Some(off + delta);
        }
        if is_ret(w) || is_uncond_b(w) || is_br(w) {
            return None;
        }
        delta += 4;
    }
    None
}

// MARK: - Task3 executable identity

#[derive(Debug, Clone, Copy)]
struct ParavirtTaskIdentity {
    hook: usize,
    self_register: u32,
    root_register: u32,
    descriptor_offset: u32,
    owner_offset: u32,
    get_bsd_task_info: usize,
    get_cd_hash: usize,
}

/// Discover every dependency before emitting any of the indivisible Task3 sites. No task/proc
/// layout offsets are assumed.
fn paravirt_task_identity(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<ParavirtTaskIdentity> {
    let anchor = buffer.find_string("%s: Failed to create Page Table Lock\n", 0)?;
    let mut starts: Vec<usize> = cfw
        .base()
        .find_string_refs(buffer, anchor)
        .iter()
        .filter_map(|r| pv_function_start(buffer, r.adrp_offset))
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let start = match starts.as_slice() {
        [single] => *single,
        _ => return None,
    };
    let self_reg = pv_incoming_register(buffer, 0, start)?;
    let task_reg = pv_incoming_register(buffer, 2, start)?;
    let owner_offset = pv_owner_offset(cfw, buffer, start, self_reg, task_reg)?;

    let mut hooks: Vec<(usize, u32, u32)> = Vec::new();
    let mut off = start;
    let scan_end = (start + 0x1000).min(buffer.len().saturating_sub(40));
    while off < scan_end {
        if let Some(hit) = header_hook_at(cfw, buffer, start, self_reg, off) {
            hooks.push(hit);
        }
        off += 4;
    }
    let hook = match hooks.as_slice() {
        [single] => *single,
        _ => return None,
    };
    let helpers = pv_identity_helpers(cfw, buffer)?;
    Some(ParavirtTaskIdentity {
        hook: hook.0,
        self_register: self_reg,
        root_register: hook.1,
        descriptor_offset: hook.2,
        owner_offset,
        get_bsd_task_info: helpers.0,
        get_cd_hash: helpers.1,
    })
}

/// Match the TaskRoot header initialiser at `off`, returning `(hook, root, descriptor_offset)`. The
/// original header ends at 0x28; match its complete tail (unaligned fields included), then displace
/// the descriptor load that follows.
fn header_hook_at(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    self_reg: u32,
    off: usize,
) -> Option<(usize, u32, u32)> {
    // stp w0, wN, [root] ; with the preceding `mov wN,#2`.
    let (rt1, rt2, root, disp) = stp_w_offset(word(buffer, off)?)?;
    if rt1 != 0 || disp != 0 {
        return None;
    }
    let (version_rd, version_imm) = plain_move_w(buffer, off.wrapping_sub(4))?;
    if version_imm != 2 || rt2 != version_rd || root >= 18 {
        return None;
    }
    // The fixed tail of the header.
    if !pv_memory(buffer, off + 4, Mem::str_x(31, root, 8))
        || !pv_memory(buffer, off + 8, Mem::str_w(31, root, 0x10))
    {
        return None;
    }
    // ldr field, [self, #?] ; stur field, [root, #0x14].
    let field = single_unsigned(word(buffer, off + 12)?)?;
    if !field.is_load || field.rn != self_reg {
        return None;
    }
    if !pv_memory(
        buffer,
        off + 16,
        Mem::stur(field.rt, field.wide, root, 0x14),
    ) {
        return None;
    }
    if !pv_memory(buffer, off + 20, Mem::stur(31, true, root, 0x1c))
        || !pv_memory(buffer, off + 24, Mem::str_w(31, root, 0x24))
    {
        return None;
    }
    // ldr x0, [self, #descriptor] ; ldr x16, [x0, #0].
    let load = single_unsigned(word(buffer, off + 28)?)?;
    if !load.is_load || !load.wide || load.rt != 0 || load.rn != self_reg || load.disp < 0 {
        return None;
    }
    if !pv_descriptor_has_key_space(cfw, buffer, start, off, self_reg, load.disp) {
        return None;
    }
    if !pv_memory(buffer, off + 32, Mem::ldr_x(16, 0, 0)) {
        return None;
    }
    Some((off + 28, root, load.disp as u32))
}

/// Follow the sized allocation's saved return value to the descriptor ivar: a `mov w2,#size`
/// (size ≥ 60) ahead of a `bl` whose result (`mov xSaved, x0`, saved ≥ 19) is stored to
/// `[self, #descriptor_offset]`. The bounded header view is 40 bytes; the backing allocation must
/// independently have room for the host's 60-byte Task3 root read.
fn pv_descriptor_has_key_space(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    end: usize,
    self_reg: u32,
    descriptor_offset: i64,
) -> bool {
    let mut off = start;
    while off < end {
        if let Some((size_rd, size_imm)) = plain_move_w(buffer, off)
            && size_rd == 2
            && size_imm >= 60
            && pv_branch(cfw, buffer, off + 4, Branch::Bl).is_some()
            && let Some(w) = word(buffer, off + 8)
            && let Some((saved, rm)) = mov_reg_x(w)
            && rm == 0
            && saved >= 19
        {
            let mut store = off + 12;
            let limit = (off + 64).min(end);
            while store <= limit {
                if pv_memory(
                    buffer,
                    store,
                    Mem::str_x(saved, self_reg, descriptor_offset),
                ) {
                    return true;
                }
                store += 4;
            }
        }
        off += 4;
    }
    false
}

/// The nearest preceding PACIBSP (no STP fallback), scanning back at most 0x4000 bytes.
fn pv_function_start(buffer: &Buffer, at: usize) -> Option<usize> {
    let stop = at.saturating_sub(0x4000);
    let mut off = at & !3;
    while off >= stop {
        if word(buffer, off) == Some(arm64::constants::PACIBSP) {
            return Some(off);
        }
        if off < 4 {
            break;
        }
        off -= 4;
    }
    None
}

/// The first `mov xR, x<arg>` (R ≥ 19) within the first 0x80 bytes of the function at `start`,
/// before any call: the register the incoming argument `arg` is saved into.
fn pv_incoming_register(buffer: &Buffer, arg: u32, start: usize) -> Option<u32> {
    let mut off = start + 4;
    while off < start + 0x80 {
        let w = word(buffer, off)?;
        if is_call(w) {
            return None;
        }
        if let Some((rd, rm)) = mov_reg_x(w)
            && rm == arg
            && rd >= 19
        {
            return Some(rd);
        }
        off += 4;
    }
    None
}

/// Follow the superclass vtable, then recover the store of its incoming task argument. Returns the
/// `str xTask, [xSelf, #offset]` displacement in the parent initialiser.
fn pv_owner_offset(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    start: usize,
    self_reg: u32,
    task_reg: u32,
) -> Option<u32> {
    let mut offsets: Vec<u32> = Vec::new();
    let mut off = start;
    while off < start + 0x200 {
        if let Some(parent_offset) = pv_owner_offset_at(cfw, buffer, off, self_reg, task_reg) {
            offsets.push(parent_offset);
        }
        off += 4;
    }
    offsets.sort_unstable();
    offsets.dedup();
    match offsets.as_slice() {
        [single] => Some(*single),
        _ => None,
    }
}

fn pv_owner_offset_at(
    cfw: &KernelCfwBase,
    buffer: &Buffer,
    off: usize,
    self_reg: u32,
    task_reg: u32,
) -> Option<u32> {
    let (global, reg) = pv_global_load(buffer, off)?;
    let table = pv_rebase(buffer, global)?;
    // ldr <slotReg>, [reg, #disp]! — a writeback load of the vtable slot.
    let slot = ldr_wb(word(buffer, off + 8)?)?;
    if slot.rn != reg {
        return None;
    }
    let parent = pv_rebase(buffer, (table as i64 + slot.disp) as usize)?;
    if !cfw.is_in_code_range(parent) || word(buffer, parent) != Some(arm64::constants::PACIBSP) {
        return None;
    }
    // blraa <slotReg>, within ten instructions after the slot load.
    let mut call = None;
    for k in 1..=10 {
        let at = off + 8 + k * 4;
        if let Some(w) = word(buffer, at)
            && is_blraa(w)
            && (w >> 5) & 0x1F == slot.rt
        {
            call = Some(at);
            break;
        }
    }
    let call = call?;
    if call <= off + 8 {
        return None;
    }
    // mov x2, xTask and mov x0, xSelf before the call.
    if !range_has(buffer, off + 12, call, |w| is_mov(w, 2, task_reg))
        || !range_has(buffer, off + 12, call, |w| is_mov(w, 0, self_reg))
    {
        return None;
    }
    let parent_self = pv_incoming_register(buffer, 0, parent)?;
    let parent_task = pv_incoming_register(buffer, 2, parent)?;

    let mut store = parent + 4;
    while store < parent + 0x200 {
        if let Some(w) = word(buffer, store)
            && let Some(st) = single_unsigned(w)
            && !st.is_load
            && st.wide
            && st.rt == parent_task
            && st.rn == parent_self
            && st.disp > 0
            && st.disp % 8 == 0
            && pv_branch(cfw, buffer, store.wrapping_sub(4), Branch::Bl).is_some()
            && word(buffer, store.wrapping_sub(8))
                .map(|w8| is_mov(w8, 0, parent_task))
                .unwrap_or(false)
        {
            return Some(st.disp as u32);
        }
        store += 4;
    }
    None
}

/// Resolve `cs_get_cdhash` (the `(%u): failed to get the cdhash` anchor) and `get_bsdtask_info`
/// (its inverse `proc_task` size global). Source-backed: no fixed address, no task layout.
fn pv_identity_helpers(cfw: &KernelCfwBase, buffer: &Buffer) -> Option<(usize, usize)> {
    let string = buffer.find_string("(%u): failed to get the cdhash\n", 0)?;
    let refs = cfw.base().find_string_refs(buffer, string);
    let reference = match refs.as_slice() {
        [single] => *single,
        _ => return None,
    };
    let start = pv_function_start(buffer, reference.adrp_offset)?;

    let mut hashes: Vec<usize> = Vec::new();
    let mut off = start;
    while off < reference.adrp_offset {
        if let Some(target) = pv_branch(cfw, buffer, off, Branch::Bl)
            && let Some(failure) = pv_branch(cfw, buffer, off + 4, Branch::Cbz)
            && is_cbz_x0(word(buffer, off + 4)?)
            && failure <= reference.adrp_offset
            && failure + 32 >= reference.adrp_offset
            && word(buffer, off + 8)
                .map(|w| is_mov(w, 3, 0))
                .unwrap_or(false)
            && (3..=9).any(|k| {
                plain_move_w(buffer, off + k * 4)
                    .map(|(rd, imm)| rd == 2 && imm == 20)
                    .unwrap_or(false)
            })
        {
            hashes.push(target);
        }
        off += 4;
    }
    hashes.sort_unstable();
    hashes.dedup();
    let hash = match hashes.as_slice() {
        [single] => *single,
        _ => return None,
    };
    if word(buffer, hash) != Some(arm64::constants::PACIBSP) {
        return None;
    }

    // proc_task(p): tbz P_LHASTASK, load proc_struct_size, add it to p, test the result.
    let mut sizes: Vec<usize> = Vec::new();
    let mut off = reference.add_offset + 4;
    while off <= reference.add_offset + 80 {
        if let Some((global, reg)) = pv_global_load(buffer, off)
            && let Some(w) = word(buffer, off + 8)
            && let Some((rd, rn, _)) = add_reg_x(w)
            && rd == 0
            && rn == reg
            && pv_branch(cfw, buffer, off + 12, Branch::Cbz).is_some()
            && let Some(test) = word(buffer, off.wrapping_sub(4))
            && tbz_bit(test) == Some(1)
        {
            sizes.push(global);
        }
        off += 4;
    }
    sizes.sort_unstable();
    sizes.dedup();
    let size = match sizes.as_slice() {
        [single] => *single,
        _ => return None,
    };

    let mut getters: Vec<usize> = Vec::new();
    for off in adrps_to_page(cfw, buffer, (size as u64) & !0xFFF) {
        if let Some(getter) = bsd_getter_at(cfw, buffer, off, size) {
            getters.push(getter);
        }
    }
    getters.sort_unstable();
    getters.dedup();
    match getters.as_slice() {
        [single] => Some((*single, hash)),
        _ => None,
    }
}

/// `get_bsdtask_info` body: load `size`, `subs x1, x0, xG`, `b.eq tail`, then at `tail`
/// `ldr d,[x0]; tst d,#0x800000; csel x0,xzr,x1,eq; ret`. Returns the ADRP offset (the entry).
fn bsd_getter_at(cfw: &KernelCfwBase, buffer: &Buffer, off: usize, size: usize) -> Option<usize> {
    let (global, reg) = pv_global_load(buffer, off)?;
    if global != size {
        return None;
    }
    let (rd, rn, rm) = subs_reg_x(word(buffer, off + 8)?)?;
    if rd != 1 || rn != 0 || rm != reg {
        return None;
    }
    let tail = pv_branch(cfw, buffer, off + 12, Branch::Beq)?;
    if tail <= off || tail >= off + 0x100 {
        return None;
    }
    let load = single_unsigned(word(buffer, tail)?)?;
    if !load.is_load || load.rn != 0 {
        return None;
    }
    let (tst_rn, tst_imm) = tst_imm(word(buffer, tail + 4)?)?;
    if tst_rn != load.rt || tst_imm != 0x0080_0000 {
        return None;
    }
    let (sel_rd, sel_rn, sel_rm, cond) = csel_x(word(buffer, tail + 8)?)?;
    if sel_rd != 0 || sel_rn != 31 || sel_rm != 1 || cond != 0 {
        return None;
    }
    if !is_ret(word(buffer, tail + 12)?) {
        return None;
    }
    Some(off)
}

// MARK: - Cave code builders

/// Inline trampoline: preserve every volatile GPR and LR, obtain the owning task's cdhash, copy
/// exactly 20 bytes, replay the displaced descriptor load. A missing proc/hash leaves a zero key.
fn pv_identity_code(site: &ParavirtTaskIdentity, cave: usize) -> Option<Vec<u8>> {
    let root = site.root_register;
    let mut words: Vec<Option<[u8; 4]>> = vec![
        encoder::str_x_unsigned(31, root, 0x28),
        encoder::str_x_unsigned(31, root, 0x30),
        encoder::str_w_unsigned(31, root, 0x38),
        encoder::sub_imm12(31, 31, 160),
    ];
    let mut reg = 0u32;
    while reg <= 16 {
        words.push(encoder::stp_x(reg, reg + 1, 31, (reg * 8) as i32));
        reg += 2;
    }
    words.push(encoder::stp_x(18, 30, 31, 144));
    words.push(encoder::ldr_x_unsigned(
        0,
        site.self_register,
        site.owner_offset,
    ));
    words.push(encoder::bl(
        (cave + words.len() * 4) as i64,
        site.get_bsd_task_info as i64,
    ));
    let no_proc = words.len();
    words.push(None);
    words.push(encoder::bl(
        (cave + words.len() * 4) as i64,
        site.get_cd_hash as i64,
    ));
    let no_hash = words.len();
    words.push(None);
    words.push(encoder::ldr_x_unsigned(9, 31, root * 8));
    let mut offset = 0u32;
    while offset < 20 {
        words.push(encoder::ldr_w_unsigned(10, 0, offset));
        words.push(encoder::str_w_unsigned(10, 9, 0x28 + offset));
        offset += 4;
    }
    let done = cave + words.len() * 4;
    for index in [no_proc, no_hash] {
        words[index] =
            encoder::compare_branch(false, 0, (cave + index * 4) as i64, done as i64, true);
    }
    for reg in 0u32..=18 {
        words.push(encoder::ldr_x_unsigned(reg, 31, reg * 8));
    }
    words.push(encoder::ldr_x_unsigned(30, 31, 152));
    words.push(encoder::add_imm12(31, 31, 160));
    words.push(encoder::ldr_x_unsigned(
        0,
        site.self_register,
        site.descriptor_offset,
    ));
    words.push(encoder::b(
        (cave + words.len() * 4) as i64,
        (site.hook + 4) as i64,
    ));
    assemble(&words)
}

/// `x0` for the guest's feature lookup: the granted version, or the kext's own when the host
/// granted a newer one. A granted version below the kext's own, and a refusal (bit 31), pass
/// through as the displaced `mov x0, xV` would have.
fn pv_feature_version_code(
    granted: u32,
    version: u16,
    cave: usize,
    resume: usize,
) -> Option<Vec<u8>> {
    let pass_through = cave + 20;
    let words = [
        encoder::sub_imm12(0, granted, u32::from(version) + 1),
        encoder::test_bit_branch(true, 0, 63, (cave + 4) as i64, pass_through as i64),
        encoder::test_bit_branch(true, granted, 31, (cave + 8) as i64, pass_through as i64),
        encoder::movz_w(0, version, 0),
        encoder::b((cave + 16) as i64, resume as i64),
        Some(encoder::mov_x(0, granted)),
        encoder::b((cave + 24) as i64, resume as i64),
    ];
    assemble(&words)
}

/// Concatenate the four-byte words, failing if any did not encode.
fn assemble(words: &[Option<[u8; 4]>]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(word.as_ref()?);
    }
    Some(bytes)
}

// MARK: - Raw instruction decoders

/// A decoded single load/store (immediate): the register-free fields a scanner matches on.
#[derive(Debug, Clone, Copy)]
struct SingleLoadStore {
    rt: u32,
    rn: u32,
    disp: i64,
    /// 64-bit transfer (`x`) when true, 32-bit (`w`) when false.
    wide: bool,
    is_load: bool,
}

/// An unsigned-offset `ldr`/`str` (scaled imm12), W or X only (not `ldrb`/`ldrh`/`ldrsw`/`prfm`).
fn single_unsigned(w: u32) -> Option<SingleLoadStore> {
    if w & 0x3B00_0000 != 0x3900_0000 {
        return None;
    }
    let size = w >> 30;
    if size < 2 {
        return None;
    }
    let is_load = match (w >> 22) & 3 {
        0 => false,
        1 => true,
        _ => return None,
    };
    let scale = 1u32 << size;
    Some(SingleLoadStore {
        rt: w & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp: i64::from(((w >> 10) & 0xFFF) * scale),
        wide: size == 3,
        is_load,
    })
}

/// An unscaled `stur`/`ldur` (signed imm9, no writeback), W or X only.
fn single_unscaled(w: u32) -> Option<SingleLoadStore> {
    if w & 0x3B20_0C00 != 0x3800_0000 {
        return None;
    }
    let size = w >> 30;
    if size < 2 {
        return None;
    }
    let is_load = match (w >> 22) & 3 {
        0 => false,
        1 => true,
        _ => return None,
    };
    let imm9 = (w >> 12) & 0x1FF;
    Some(SingleLoadStore {
        rt: w & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp: i64::from(((imm9 << 23) as i32) >> 23),
        wide: size == 3,
        is_load,
    })
}

/// A writeback `ldr` (pre/post-index, signed imm9), W or X only.
fn ldr_wb(w: u32) -> Option<SingleLoadStore> {
    if w & 0x3B20_0000 != 0x3800_0000 || (w >> 10) & 1 != 1 {
        return None;
    }
    let size = w >> 30;
    if size < 2 || (w >> 22) & 3 != 1 {
        return None;
    }
    let imm9 = (w >> 12) & 0x1FF;
    Some(SingleLoadStore {
        rt: w & 0x1F,
        rn: (w >> 5) & 0x1F,
        disp: i64::from(((imm9 << 23) as i32) >> 23),
        wide: size == 3,
        is_load: true,
    })
}

/// A memory-operand match target for `pv_memory`.
#[derive(Debug, Clone, Copy)]
struct Mem {
    rt: u32,
    rn: u32,
    disp: i64,
    wide: bool,
    is_load: bool,
    unscaled: bool,
}

impl Mem {
    fn str_x(rt: u32, rn: u32, disp: i64) -> Mem {
        Mem {
            rt,
            rn,
            disp,
            wide: true,
            is_load: false,
            unscaled: false,
        }
    }
    fn str_w(rt: u32, rn: u32, disp: i64) -> Mem {
        Mem {
            rt,
            rn,
            disp,
            wide: false,
            is_load: false,
            unscaled: false,
        }
    }
    fn ldr_x(rt: u32, rn: u32, disp: i64) -> Mem {
        Mem {
            rt,
            rn,
            disp,
            wide: true,
            is_load: true,
            unscaled: false,
        }
    }
    fn stur(rt: u32, wide: bool, rn: u32, disp: i64) -> Mem {
        Mem {
            rt,
            rn,
            disp,
            wide,
            is_load: false,
            unscaled: true,
        }
    }
}

/// Whether the word at `at` is exactly the load/store `want` describes (no index, no writeback).
fn pv_memory(buffer: &Buffer, at: usize, want: Mem) -> bool {
    let w = match word(buffer, at) {
        Some(w) => w,
        None => return false,
    };
    let decoded = if want.unscaled {
        single_unscaled(w)
    } else {
        single_unsigned(w)
    };
    match decoded {
        Some(ls) => {
            ls.is_load == want.is_load
                && ls.wide == want.wide
                && ls.rt == want.rt
                && ls.rn == want.rn
                && ls.disp == want.disp
        }
        None => false,
    }
}

/// STP (32-bit, signed offset, no writeback): `(rt1, rt2, rn, disp)`.
fn stp_w_offset(w: u32) -> Option<(u32, u32, u32, i64)> {
    if w & 0xFFC0_0000 != 0x2900_0000 {
        return None;
    }
    let imm7 = (w >> 15) & 0x7F;
    let disp = i64::from(((imm7 << 25) as i32) >> 25) * 4;
    Some((w & 0x1F, (w >> 10) & 0x1F, (w >> 5) & 0x1F, disp))
}

/// `mov Xd, Xm` (ORR Xd, XZR, Xm): `(rd, rm)`.
fn mov_reg_x(w: u32) -> Option<(u32, u32)> {
    (w & 0xFFE0_FFE0 == 0xAA00_03E0).then_some((w & 0x1F, (w >> 16) & 0x1F))
}

/// Whether the word is `mov x<to>, x<from>`.
fn is_mov(w: u32, to: u32, from: u32) -> bool {
    mov_reg_x(w) == Some((to, from))
}

/// ADRP + `ldr xR, [xD, #disp]` of a global: `(global_file_offset, loaded_register)`.
fn pv_global_load(buffer: &Buffer, at: usize) -> Option<(usize, u32)> {
    let adrp = word(buffer, at)?;
    if !inst::is_adrp(adrp) {
        return None;
    }
    let ldr = single_unsigned(word(buffer, at + 4)?)?;
    if !ldr.is_load || !ldr.wide || ldr.rn != inst::rd(adrp) {
        return None;
    }
    let global = adrp_page(adrp, at) as i64 + ldr.disp;
    if global < 0 || global as usize + 8 > buffer.len() {
        return None;
    }
    Some((global as usize, ldr.rt))
}

/// Decode an arm64e auth-rebase chained-fixup pointer (reject binds) to a file offset.
fn pv_rebase(buffer: &Buffer, at: usize) -> Option<usize> {
    if at + 8 > buffer.len() {
        return None;
    }
    let raw = buffer.u64_at(at)?;
    if raw & (1 << 62) != 0 {
        return None;
    }
    let target = (raw & 0x3FFF_FFFF) as usize;
    (target > 0 && target < buffer.len()).then_some(target)
}

/// ADD Xd, Xn, Xm (shifted register, 64-bit): `(rd, rn, rm)`.
fn add_reg_x(w: u32) -> Option<(u32, u32, u32)> {
    (w & 0xFF20_0000 == 0x8B00_0000).then_some((w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F))
}

/// SUBS Xd, Xn, Xm (shifted register, 64-bit): `(rd, rn, rm)`.
fn subs_reg_x(w: u32) -> Option<(u32, u32, u32)> {
    (w & 0xFF20_0000 == 0xEB00_0000).then_some((w & 0x1F, (w >> 5) & 0x1F, (w >> 16) & 0x1F))
}

/// CSEL Xd, Xn, Xm, cond (64-bit): `(rd, rn, rm, cond)`.
fn csel_x(w: u32) -> Option<(u32, u32, u32, u32)> {
    (w & 0xFFE0_0C00 == 0x9A80_0000).then_some((
        w & 0x1F,
        (w >> 5) & 0x1F,
        (w >> 16) & 0x1F,
        (w >> 12) & 0xF,
    ))
}

/// TST Xn/Wn, #imm (ANDS with Rd == 31): `(rn, imm)`.
fn tst_imm(w: u32) -> Option<(u32, u64)> {
    if w & 0x7F80_0000 != 0x7200_0000 || w & 0x1F != 31 {
        return None;
    }
    let wide = (w >> 31) == 1;
    let imm = decode_logical_imm(w, wide)?;
    Some(((w >> 5) & 0x1F, imm))
}

/// TBZ (not TBNZ): the tested bit index.
fn tbz_bit(w: u32) -> Option<u32> {
    if w & 0x7F00_0000 != 0x3600_0000 {
        return None;
    }
    Some((((w >> 31) & 1) << 5) | ((w >> 19) & 0x1F))
}

/// Whether the word at `off` is a lone MOVK (the `plain_move_w` disqualifier).
fn is_movk_w(w: u32) -> bool {
    w & 0xFF80_0000 == 0x7280_0000
}

fn is_cbz_x0(w: u32) -> bool {
    inst::is_cbz_x(w) && inst::rd(w) == 0
}

fn is_blr(w: u32) -> bool {
    w & 0xFFFF_FC1F == 0xD63F_0000
}

fn is_blraa(w: u32) -> bool {
    w & 0xFFFF_FC00 == 0xD73F_0800
}

fn is_blrab(w: u32) -> bool {
    w & 0xFFFF_FC00 == 0xD73F_0C00
}

fn is_call(w: u32) -> bool {
    inst::is_bl(w) || is_blr(w) || is_blraa(w) || is_blrab(w)
}

fn is_uncond_b(w: u32) -> bool {
    w >> 26 == 0b00_0101
}

fn is_br(w: u32) -> bool {
    w & 0xFFFF_FC1F == 0xD61F_0000
}

fn is_ret(w: u32) -> bool {
    w & 0xFFFF_FC1F == 0xD65F_0000 || w == arm64::constants::RETAA || w == arm64::constants::RETAB
}

/// Whether the word is any jump (B, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR).
fn is_jump(w: u32) -> bool {
    is_uncond_b(w)
        || w & 0xFF00_0010 == 0x5400_0000 // B.cond
        || w & 0x7E00_0000 == 0x3400_0000 // CBZ/CBNZ
        || w & 0x7E00_0000 == 0x3600_0000 // TBZ/TBNZ
        || is_br(w)
}

/// The file-offset page an ADRP addresses (the flat PC model the indices use).
fn adrp_page(insn: u32, offset: usize) -> u64 {
    let immhi = (insn >> 5) & 0x7_FFFF;
    let immlo = (insn >> 29) & 0x3;
    let imm21 = (immhi << 2) | immlo;
    let signed = i64::from(((imm21 << 11) as i32) >> 11);
    ((offset as u64) & !0xFFF).wrapping_add((signed << 12) as u64)
}

/// The kind of branch `pv_branch` resolves; the last operand is its target immediate.
#[derive(Debug, Clone, Copy)]
enum Branch {
    Bl,
    Cbz,
    Beq,
}

/// The branch target at `at`, when the word is the given kind and the target lands in a code range.
fn pv_branch(cfw: &KernelCfwBase, buffer: &Buffer, at: usize, kind: Branch) -> Option<usize> {
    let w = word(buffer, at)?;
    let target = match kind {
        Branch::Bl => {
            if !inst::is_bl(w) {
                return None;
            }
            cfw.base().decode_bl(buffer, at)?
        }
        Branch::Cbz => {
            if !inst::is_cbz_w(w) && !inst::is_cbz_x(w) {
                return None;
            }
            imm19_target(at, w)?
        }
        Branch::Beq => {
            if !inst::is_beq(w) {
                return None;
            }
            imm19_target(at, w)?
        }
    };
    cfw.is_in_code_range(target).then_some(target)
}

/// The target of a 19-bit-immediate branch (CBZ/CBNZ/B.cond) at `off`.
fn imm19_target(off: usize, w: u32) -> Option<usize> {
    let imm19 = (w >> 5) & 0x7_FFFF;
    let signed = i64::from(((imm19 << 13) as i32) >> 13);
    let target = off as i64 + signed * 4;
    (target >= 0).then_some(target as usize)
}

/// Every ADRP in a code range whose page target is `page` (replacing the base's private index).
fn adrps_to_page(cfw: &KernelCfwBase, buffer: &Buffer, page: u64) -> Vec<usize> {
    let mut offsets = Vec::new();
    for &(start, end) in cfw.base().code_ranges() {
        let mut off = start;
        while off + 4 <= end {
            if let Some(w) = word(buffer, off)
                && inst::is_adrp(w)
                && adrp_page(w, off) == page
            {
                offsets.push(off);
            }
            off += 4;
        }
    }
    offsets
}

/// Whether any 4-byte-aligned word in `[start, end)` satisfies `pred`.
fn range_has(buffer: &Buffer, start: usize, end: usize, pred: impl Fn(u32) -> bool) -> bool {
    let mut off = start;
    while off < end {
        if let Some(w) = word(buffer, off)
            && pred(w)
        {
            return true;
        }
        off += 4;
    }
    false
}

#[cfg(test)]
mod tests;
