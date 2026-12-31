// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Drivers/KernelCustomFirmwarePatchIomfbSwap.swift.
//
// Accept the iOS-27 display driver's swap-end structure sizes: flip the dispatch entry's
// checkStructureInputSize to variable, and retarget the handler's internal `cmp w2,#0x588` gate.

use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::kernel::base::KernelCfwBase;

use crate::kernel::cfw::process::{is_b_cond, segments, word};

const SWAP_END_EXPECTED: u32 = 0x588;
const SWAP_END_IOS27: u32 = 0x6E0;
const VARIABLE_SIZE: u32 = 0xFFFF_FFFF;

/// Relax the two IOMFB swap-end size gates (iOS 27 only).
pub fn iomfb_swapend(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows("kernel-boot-iomfb_swapend") {
        return Ok(());
    }
    variable_size(cfw, buffer, records)?;
    handler_size(cfw, buffer, records)?;
    Ok(())
}

/// Flip the SwapEnd dispatch entry's `checkStructureInputSize` to kIOUCVariableStructureSize.
fn variable_size(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let segs = segments(buffer);
    let data_const = match segs
        .iter()
        .find(|s| s.name == "__DATA_CONST" && s.end > s.start)
    {
        Some(seg) => seg,
        None => return Ok(()),
    };
    let start = data_const.start;
    let end = data_const.end;
    let mut hits: Vec<usize> = Vec::new();
    let mut off = start;
    while off + 24 <= end {
        // entry: ptr(8) scalarIn(4) structIn(4) scalarOut(4) structOut(4).
        if buffer.u32_at(off + 12) == Some(SWAP_END_EXPECTED)
            && buffer.u32_at(off + 8) == Some(0)
            && buffer.u32_at(off + 16) == Some(0)
            && buffer.u32_at(off + 20) == Some(0)
            && buffer
                .u32_at(off + 4)
                .map(|hi| hi >> 24 >= 0x80)
                .unwrap_or(false)
        {
            hits.push(off);
        }
        off += 8;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let size_field = hits[0] + 12;
    records.emit(
        buffer,
        size_field,
        &VARIABLE_SIZE.to_le_bytes(),
        cfw.base().file_offset_to_va(size_field),
        "kernel-boot-iomfb_swapend.variable_size",
        "SwapEnd checkStructureInputSize 0x588 -> variable",
    )?;
    Ok(())
}

/// Retarget the handler's internal `cmp w2, #0x588 ; b.ne` size gate to the iOS 27 size.
fn handler_size(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    // cmp w2, #0x588 ≡ SUBS wzr, w2, #0x588.
    let cmp_old: u32 = 0x7100_0000 | (SWAP_END_EXPECTED << 10) | (2 << 5) | 31;
    let mut hits: Vec<usize> = Vec::new();
    let mut off = ks;
    while off + 8 <= ke {
        if word(buffer, off) == Some(cmp_old) && is_b_cond(word(buffer, off + 4).unwrap_or(0), 1) {
            hits.push(off);
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let cmp_off = hits[0];
    let w = word(buffer, cmp_off).unwrap_or(cmp_old);
    let patched = (w & !(0xFFF << 10)) | (SWAP_END_IOS27 << 10);
    records.emit(
        buffer,
        cmp_off,
        &patched.to_le_bytes(),
        cfw.base().file_offset_to_va(cmp_off),
        "kernel-boot-iomfb_swapend.handler_size",
        "swap_submit cmp w2,#0x588 -> #0x6e0",
    )?;
    Ok(())
}
