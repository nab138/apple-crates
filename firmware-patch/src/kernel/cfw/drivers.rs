// Ports FirmwarePatcher/Kernel/CustomFirmwarePatches/Drivers/*.swift.
//
// The kernel CFW driver patches: the NVRAM verifyPermission gate NOP, the paravirtual display
// 120 Hz timing, the paravirtual GPU Task3 shader cache and GLES renderer, and the iOS-27 IOMFB
// swap-end sizes. Decisions use raw-word decoding (see process.rs).

use crate::arm64::{self, inst};
use crate::binary::Buffer;
use crate::component::{PatchError, Patches, Records};
use crate::context::Context;
use crate::kernel::base::KernelCfwBase;

use super::process::{ldst_unscaled, word};

mod gles;
mod iomfb;
mod task3;

pub use gles::paravirt_gles;
pub use iomfb::iomfb_swapend;
pub use task3::paravirt_task3;

/// The proMotion/task3/gles catalog identifiers (not `kernel-boot-*`/`kernel-cfw-*` symmetrical).
pub(crate) const PROMOTION: &str = "kernel-cfw-display_promotion";

/// Run the drivers subsystem's custom-firmware patches, cave-allocating in findAll order (Group B
/// task3 after the Group A caves, which the aggregator/test arranges).
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let cfw = KernelCfwBase::parse(buffer)?;
    let mut records = Records::new(super::process::COMPONENT, context);
    super::process::run_steps(
        &cfw,
        buffer,
        &mut records,
        &[
            nvram_verify_permission,
            paravirt_display_refresh,
            paravirt_task3,
            paravirt_gles,
            iomfb_swapend,
        ],
    )?;
    Ok(records.finish())
}

// MARK: - nvram verifyPermission

/// NOP the verifyPermission gate in the `krn.` NVRAM key-prefix path.
pub fn nvram_verify_permission(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    let id = "kernel-cfw-nvram_verify_permission";
    if !records.allows(id) {
        return Ok(());
    }
    let str_off = match buffer.find_string("krn.", 0) {
        Some(off) => off,
        None => return Ok(()),
    };
    let refs = cfw.base().find_string_refs(buffer, str_off);
    let mut hits: Vec<usize> = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    for reference in &refs {
        let ref_adrp = reference.adrp_offset;
        let func_off = match cfw.base().find_function_start(buffer, ref_adrp, 0x4000) {
            Some(func) => func,
            None => continue,
        };
        if seen.contains(&func_off) {
            continue;
        }
        seen.push(func_off);
        let scan_start = func_off.max(ref_adrp.saturating_sub(0x20));
        let mut off = ref_adrp.saturating_sub(4);
        while off >= scan_start {
            if is_tbz_or_tbnz(buffer, off) {
                hits.push(off);
                break;
            }
            if off < 4 {
                break;
            }
            off -= 4;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    if hits.len() != 1 {
        return Ok(());
    }
    let site = hits[0];
    records.emit(
        buffer,
        site,
        &arm64::encode_u32(arm64::NOP),
        cfw.base().file_offset_to_va(site),
        id,
        "NOP [verifyPermission NVRAM]",
    )?;
    Ok(())
}

fn is_tbz_or_tbnz(buffer: &Buffer, off: usize) -> bool {
    word(buffer, off)
        .map(|w| w & 0x7E00_0000 == 0x3600_0000)
        .unwrap_or(false)
}

// MARK: - paravirtual display 120 Hz

/// Make the paravirtual display advertise a 120 Hz timing instead of the host's 60 Hz.
pub fn paravirt_display_refresh(
    cfw: &KernelCfwBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), PatchError> {
    if !records.allows(PROMOTION) {
        return Ok(());
    }
    let (ks, ke) = match cfw.kern_text_range() {
        Some(range) => range,
        None => return Ok(()),
    };
    let name_off = match buffer.find_string("createDisplayAttributes", 0) {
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

    let mut hits: Vec<usize> = Vec::new();
    let mut off = func_start;
    while off + 12 <= last_ref {
        let width = load_from_base(buffer, off, 16, 1, -8);
        let height = load_from_base(buffer, off + 4, 16, 2, -6);
        let refresh = load_from_base(buffer, off + 8, 32, 3, -4);
        if let (Some(w), Some(h), Some(r)) = (width, height, refresh)
            && w == h
            && h == r
            && call_follows(buffer, off + 12)
        {
            hits.push(off + 8);
        }
        off += 4;
    }
    let load_off = match hits.as_slice() {
        [single] => *single,
        _ => return Ok(()),
    };
    let movz = match arm64::encoder::movz_w(3, 120, 16) {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    records.emit(
        buffer,
        load_off,
        &movz,
        cfw.base().file_offset_to_va(load_off),
        PROMOTION,
        "timing element refresh -> movz w3,#120,lsl #16 [16.16 Hz]",
    )?;
    Ok(())
}

/// The base register of a `ldur(h) wReg, [base, #disp]` with the expected width and register.
fn load_from_base(buffer: &Buffer, off: usize, width: u32, reg: u32, disp: i64) -> Option<u32> {
    let ls = ldst_unscaled(word(buffer, off)?)?;
    (ls.is_load && ls.width == width && ls.rt == reg && ls.disp == disp && ls.rn != 31)
        .then_some(ls.rn)
}

/// Whether a `bl` comes within the next three instructions, before any other control flow.
fn call_follows(buffer: &Buffer, off: usize) -> bool {
    let mut delta = 0;
    while delta < 12 {
        let w = match word(buffer, off + delta) {
            Some(w) => w,
            None => return false,
        };
        if inst::is_bl(w) {
            return true;
        }
        if is_jump_or_return(w) {
            return false;
        }
        delta += 4;
    }
    false
}

/// Whether the word redirects control flow other than a `bl` (B, B.cond, CBZ/CBNZ, TBZ/TBNZ, RET,
/// BR/BLR family).
fn is_jump_or_return(w: u32) -> bool {
    w & 0xFC00_0000 == 0x1400_0000 // B
        || w & 0xFF00_0010 == 0x5400_0000 // B.cond
        || w & 0x7F00_0000 == 0x3400_0000 // CBZ
        || w & 0x7F00_0000 == 0x3500_0000 // CBNZ
        || w & 0x7E00_0000 == 0x3600_0000 // TBZ/TBNZ
        || w & 0xFFFF_FC1F == 0xD61F_0000 // BR
        || w & 0xFFFF_FC1F == 0xD63F_0000 // BLR
        || w == arm64::RET
        || w & 0xFFFF_FBFF == 0xD65F_0BFF // RETAA/RETAB
}
