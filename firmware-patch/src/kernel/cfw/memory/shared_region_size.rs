// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Memory/KernelCustomFirmwarePatchSharedRegionSize.swift.
//
// Widen the arm64 shared region from 6 GiB (0x180000000) to 7 GiB (0x1C0000000) so an iOS 27 dyld
// shared cache fits. The stock base and size share one ORR-materialised register splatted through a
// DUP into the nesting pair, so the four-instruction block is rewritten as a unit (the base
// instruction reused verbatim). iOS 27 only.

use crate::arm64::{self, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

use crate::kernel::cfw::process::decode_logical_imm;

const STOCK_BASE_AND_SIZE: u64 = 0x1_8000_0000;
const PATCHED_SIZE: u64 = 0x1_C000_0000;

/// Widen the shared-region size (iOS 27 only).
pub fn shared_region_size(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-boot-shared_region_size";
    if !records.allows(id) {
        return Ok(());
    }
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    let limit = ke.min(buffer.original.len());

    let mut hits: Vec<RegionBlock> = Vec::new();
    let mut off = ks;
    while off + 20 <= limit {
        // DUP Vd.2d, Xn: 0x4E080C00, mask 0xFFFFFC00.
        if let Some(w) = buffer.original_u32(off)
            && w & 0xFFFF_FC00 == 0x4E08_0C00
            && let Some(block) = match_region_block(cfw, buffer, off)
        {
            hits.push(block);
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let hit = &hits[0];

    let size_lo = ((PATCHED_SIZE >> 16) & 0xFFFF) as u16;
    let size_hi = ((PATCHED_SIZE >> 32) & 0xFFFF) as u16;
    if PATCHED_SIZE & 0xFFFF != 0 || size_lo == 0 || size_hi == 0 {
        return Ok(());
    }
    let lo = match arm64::encoder::movz_x(hit.size_reg, size_lo, 16) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let hi = match arm64::encoder::movk_x(hit.size_reg, size_hi, 32) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let pair = match arm64::encoder::stp_x(hit.base_reg, hit.size_reg, 31, hit.pair_disp) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let mut replacement = Vec::with_capacity(16);
    replacement.extend_from_slice(&lo);
    replacement.extend_from_slice(&hi);
    replacement.extend_from_slice(&hit.base_insn);
    replacement.extend_from_slice(&pair);

    records.emit(
        buffer,
        hit.block_off,
        &replacement,
        cfw.base().file_offset_to_va(hit.block_off),
        id,
        "arm64 shared region size 0x180000000 -> 0x1C0000000 [vm_shared_region_create]",
    )?;
    Ok(())
}

struct RegionBlock {
    size_reg: u32,
    base_reg: u32,
    pair_disp: i32,
    block_off: usize,
    base_insn: [u8; 4],
}

/// Confirm the window `mov Xs,#stock ; dup Vd.2d,Xs ; str Qd,[sp,#disp] ; mov Xb,#stock ; b`.
fn match_region_block(cfw: &KernelCfwBase, buffer: &Buffer, dup_off: usize) -> Option<RegionBlock> {
    if dup_off < 4 {
        return None;
    }
    let i0 = buffer.original_u32(dup_off - 4)?;
    let dup = buffer.original_u32(dup_off)?;
    let str_q = buffer.original_u32(dup_off + 4)?;
    let i3 = buffer.original_u32(dup_off + 8)?;
    let branch = buffer.original_u32(dup_off + 12)?;

    // i0: mov Xs, #0x180000000 (ORR Xs, XZR, #imm).
    let size_reg = materialised_register(i0, STOCK_BASE_AND_SIZE)?;
    // dup Vd.2d, Xs — source Rn must be the size register.
    if inst::rn(dup) != size_reg {
        return None;
    }
    let vreg = inst::rd(dup);
    // str Qd, [sp, #disp] — 128-bit SIMD store of the dup's vector into [sp].
    if str_q & 0xFFC0_0000 != 0x3D80_0000 || inst::rd(str_q) != vreg || inst::rn(str_q) != 31 {
        return None;
    }
    let pair_disp = (((str_q >> 10) & 0xFFF) * 16) as i32;
    // i3: mov Xb, #0x180000000, a different register.
    let base_reg = materialised_register(i3, STOCK_BASE_AND_SIZE)?;
    if base_reg == size_reg {
        return None;
    }
    // i4: an unconditional B closes the block (preserved).
    cfw.decode_b_branch(buffer, dup_off + 12)?;
    let _ = branch;

    Some(RegionBlock {
        size_reg,
        base_reg,
        pair_disp,
        block_off: dup_off - 4,
        base_insn: i3.to_le_bytes(),
    })
}

/// The destination X-register of `mov Xd, #value` (ORR logical-immediate alias, or MOVZ), or `None`.
fn materialised_register(w: u32, value: u64) -> Option<u32> {
    // ORR Xd, XZR, #imm (64-bit logical immediate).
    if w & 0xFF80_0000 == 0xB200_0000
        && inst::rn(w) == 31
        && decode_logical_imm(w, true) == Some(value)
    {
        return Some(inst::rd(w));
    }
    None
}
