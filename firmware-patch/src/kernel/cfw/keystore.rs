// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Keystore/KernelCustomFirmwarePatchAksUnlockBag.swift.
//
// Let the AppleSEPKeyStore keybag-unlock handler accept iOS 27's 5-scalar call. Gated, like the
// pipeline's `applyAksUnlockBag5`, on an iOS 26.6-or-newer base; the anchor self-guards on a kernel
// that already accepts 5. This is a code-cave patch, so its emitted offsets depend on the global
// cave-allocation order across every CFW patch (see the module report).

use crate::arm64::{Condition, encoder};
use crate::binary::Buffer;
use crate::component::{Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::support::va;

const COMPONENT: &str = "kernelcache";

/// (mask, value) per anchor word from the handler's `bti j`, in VA order.
const AKS_ANCHOR: [(u32, u32); 13] = [
    (0xFFFF_FFFF, 0xD503_249F), // bti j
    (0xFFFF_FFFF, 0xB940_2A68), // ldr w8,[x19,#0x28]
    (0xFFFF_FFFF, 0x7100_0D1F), // cmp w8,#3
    (0xFF00_001F, 0x5400_0000), // b.eq <count3>
    (0xFFFF_FFFF, 0x7100_111F), // cmp w8,#4 (redirect site)
    (0xFF00_001F, 0x5400_0001), // b.ne <BadArgument>
    (0xFFFF_FFFF, 0xB940_5268), // ldr w8,[x19,#0x50]
    (0xFF00_001F, 0x3500_0008), // cbnz w8,<BadArgument>
    (0xFFFF_FFFF, 0xF940_1268), // ldr x8,[x19,#0x20]
    (0xFFFF_FFFF, 0xF940_0D09), // ldr x9,[x8,#0x18]
    (0xFFFF_FFFF, 0xF100_013F), // cmp x9,#0
    (0xFFFF_FFFF, 0x1A9F_07F9), // cset w25,ne
    (0xFC00_0000, 0x1400_0000), // b <join>
];

pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(COMPONENT, context);
    if apply_aks_unlock_bag5(context) {
        patch_aks_unlock_bag_count5(&cfw, buffer, &mut records)?;
    }
    Ok(records.finish())
}

/// The pipeline's `applyAksUnlockBag5`: a 27 base, or any 26.6-or-newer base.
pub(crate) fn apply_aks_unlock_bag5(context: &Context) -> bool {
    if context.ios_major() == Some(27) {
        return true;
    }
    match context.ios_base {
        Some(version) => version.major == 26 && version.minor >= 6,
        None => false,
    }
}

pub(crate) fn patch_aks_unlock_bag_count5(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), crate::component::PatchError> {
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };

    let mut hits = Vec::new();
    let mut off = ks;
    while off + AKS_ANCHOR.len() * 4 <= ke {
        if anchor_matches(buffer, off) {
            hits.push(off);
        }
        off += 4;
    }
    if hits.len() != 1 {
        return Ok(());
    }
    let anchor = hits[0];

    let site = anchor + 0x10; // cmp w8,#4
    let count4 = anchor + 0x18; // count-4 path entry
    let bad = match (
        cfw.decode_branch_target(buffer, anchor + 0x14),
        cfw.decode_branch_target(buffer, anchor + 0x1C),
    ) {
        (Some((bad, _)), Some((cbnz_bad, _))) if bad == cbnz_bad => bad,
        _ => return Ok(()),
    };

    let cave = match cfw.find_code_cave(buffer, 24, 4) {
        Some(off) => off,
        None => return Ok(()),
    };

    // site/cave/count4/bad all lie in __TEXT_EXEC, so a file-offset delta equals the VA delta.
    let lok = cave + 0x14;
    let parts = (|| {
        Some((
            encoder::cmp_w_imm(8, 4)?,
            encoder::b_cond((cave + 0x04) as i64, lok as i64, Condition::Eq)?,
            encoder::cmp_w_imm(8, 5)?,
            encoder::b_cond((cave + 0x0C) as i64, lok as i64, Condition::Eq)?,
            encoder::b((cave + 0x10) as i64, bad as i64)?,
            encoder::b(lok as i64, count4 as i64)?,
            encoder::b(site as i64, cave as i64)?,
        ))
    })();
    let (cmp4, eq4, cmp5, eq5, b_bad, b_count4, redirect) = match parts {
        Some(parts) => parts,
        None => return Ok(()),
    };

    records.emit(
        buffer,
        site,
        &redirect,
        va(cfw, site),
        "kernel-cfw-aks_unlock_bag.redirect",
        "cmp w8,#4 -> b cave [aks_unlock_bag accept scalarInputCount 5]",
    )?;
    let mut cave_bytes = Vec::with_capacity(24);
    for part in [cmp4, eq4, cmp5, eq5, b_bad, b_count4] {
        cave_bytes.extend_from_slice(&part);
    }
    records.emit(
        buffer,
        cave,
        &cave_bytes,
        va(cfw, cave),
        "kernel-cfw-aks_unlock_bag.cave",
        "scalarInputCount 4 or 5 -> count-4 path, else BadArgument",
    )?;
    Ok(())
}

fn anchor_matches(buffer: &Buffer, off: usize) -> bool {
    AKS_ANCHOR
        .iter()
        .enumerate()
        .all(|(i, &(mask, value))| buffer.u32_at(off + i * 4).map(|w| w & mask) == Some(value))
}
