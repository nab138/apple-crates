// Version-agnostic early EfiDisplay framebuffer patcher for LLB and iBEC.
//
// Programs apple-gfx-mmio's EfiDisplay registers (0x3020_1200..0x3020_1228) with the linear
// VRAM framebuffer LLB/iBEC already allocates, enabling XNU -v verbose console, early kernel panic
// output, and a Recovery Mode graphic. Hand-off to AppleParavirtGPU happens when XNU's display
// driver clears EfiEnable (0x3020_1200 = 0) or automatically in reims-vgpu on the guest GPU's first
// present on port 0.

use super::IBootBase;
use crate::arm64::encoder::{self, Condition};
use crate::arm64::{self, inst};
use crate::binary::{self, Buffer, BufferError};
use crate::component::Records;

/// Base MMIO address of apple-gfx-mmio's EfiDisplay registers on vresearch101.
const EFI_DISPLAY_BASE_LO: u16 = 0x1200;
const EFI_DISPLAY_BASE_HI: u16 = 0x3020;

/// Maximum EFI framebuffer length accepted by reims-vgpu (64 MiB).
const MAX_FRAMEBUFFER_BYTES: u32 = 0x0400_0000;

/// Minimum bytes of zero padding required inside the RX `.text` cave.
const MIN_CAVE_BYTES: usize = 0x340;

const RET_WORD: u32 = 0xD65F_03C0;
const DSB_SY_WORD: u32 = 0xD503_3F9F;
const XZR: u32 = 31;
const SP: u32 = 31;

/// Located boot-video handoff site inside LLB/iBEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BootVideoSite {
    /// Offset of `stp x_, x_, [xBase, #0x28]` writing `boot_args->Video.v_baseAddr`.
    pub stp_offset: usize,
    /// Original 32-bit instruction at `stp_offset`.
    pub orig_stp_word: u32,
    /// Base register `xBase` holding `boot_args` (e.g. `19` for `x19`).
    pub base_reg: u32,
    /// Extracted `paint_get_display_info` ABI for the recovery hook, if matched.
    pub display_info: Option<DisplayInfoCall>,
}

/// Extracted `paint_get_display_info` target and stack-struct field layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DisplayInfoCall {
    /// Offset of `paint_get_display_info`.
    pub fn_offset: usize,
    /// Total byte size of the output struct allocated on the stack.
    pub struct_size: u32,
    /// Offset of `baseAddr` (`u64`) relative to the start of the output struct.
    pub rel_base: u32,
    /// Offset of `width` (`u32`, immediately followed by `height` `u32`) relative to struct start.
    pub rel_w: u32,
    /// Offset of `rowBytes` (`u32`) relative to struct start.
    pub rel_row: u32,
}

/// Located recovery-mode console banner site inside LLB/iBEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoverySite {
    /// Offset of the `bl printf` printing `"Entering recovery mode..."`.
    pub bl_offset: usize,
    /// Target offset of that `printf` call.
    pub orig_printf_target: usize,
}

/// Patch LLB or iBEC to expose the linear VRAM framebuffer via `EfiDisplay`.
///
/// Missing sites log a warning and leave the buffer untouched so an unrecognized firmware revision
/// never breaks a restore.
pub(crate) fn patch(
    base: &IBootBase,
    buffer: &mut Buffer,
    records: &mut Records,
) -> Result<(), BufferError> {
    let Some(boot_video) = find_boot_video_site(&buffer.original) else {
        log::warn!(
            "{}: could not locate boot_args->Video site; skipping EfiDisplay patch",
            base.component()
        );
        return Ok(());
    };
    let recovery = boot_video
        .display_info
        .and_then(|_| find_recovery_site(&buffer.original));
    // Inspect working bytes so earlier patches placed in the cave (such as boot-args) are kept.
    let Some(cave_offset) = find_code_cave(&buffer.data, MIN_CAVE_BYTES) else {
        log::warn!(
            "{}: no RX code cave large enough for EfiDisplay stub; skipping",
            base.component()
        );
        return Ok(());
    };

    let Some(emitted) = assemble_stub(cave_offset, &boot_video, recovery.as_ref()) else {
        log::warn!(
            "{}: failed to encode EfiDisplay stub at {cave_offset:#x}; skipping",
            base.component()
        );
        return Ok(());
    };

    if emitted.code.len() > available_cave_bytes(&buffer.data, cave_offset) {
        log::warn!(
            "{}: EfiDisplay stub ({:#x} bytes) exceeds cave at {cave_offset:#x}; skipping",
            base.component(),
            emitted.code.len()
        );
        return Ok(());
    }

    let id = format!("{}-boot-efi_display", base.component());
    records.emit(
        buffer,
        cave_offset,
        &emitted.code,
        None,
        &id,
        "efi-display: expose linear VRAM framebuffer through apple-gfx-mmio",
    )?;

    if let Some(bl_boot) = encoder::bl(
        boot_video.stp_offset as i64,
        emitted.boot_hook_offset as i64,
    ) {
        records.emit(
            buffer,
            boot_video.stp_offset,
            &bl_boot,
            None,
            &id,
            "efi-display: enable linear framebuffer once boot_args->Video is populated",
        )?;
    }

    if let (Some(rec_site), Some(rec_hook_off)) = (recovery, emitted.recovery_hook_offset)
        && let Some(bl_rec) = encoder::bl(rec_site.bl_offset as i64, rec_hook_off as i64)
    {
        records.emit(
            buffer,
            rec_site.bl_offset,
            &bl_rec,
            None,
            &id,
            "efi-display: render Recovery Mode screen and enable linear framebuffer",
        )?;
    }

    Ok(())
}

/// Find a 16-byte-aligned RX zero-filled code cave of at least `needed` bytes before `VBAR_EL1`
/// (or inside `0..vbar` as a fallback).
pub(crate) fn find_code_cave(data: &[u8], needed: usize) -> Option<usize> {
    let vbar = find_vbar_el1(data)?;
    if vbar > data.len() {
        return None;
    }

    // Primary: zero-padded alignment gap immediately preceding the 2 KiB-aligned VBAR vector table.
    let mut z = vbar;
    while z > 0 && data[z - 1] == 0 {
        z -= 1;
    }
    let start = ((z + 16) + 15) & !15;
    if vbar.saturating_sub(start) >= needed {
        return Some(start);
    }

    // Fallback: any contiguous run of zeroes inside `0..vbar` with 16-byte safety margins.
    let mut i = 0;
    while i < vbar {
        if data[i] == 0 {
            let run_start = i;
            while i < vbar && data[i] == 0 {
                i += 1;
            }
            let aligned = ((run_start + 16) + 15) & !15;
            if i.saturating_sub(aligned) >= needed + 16 {
                return Some(aligned);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn available_cave_bytes(data: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < data.len() && data[end] == 0 {
        end += 1;
    }
    end.saturating_sub(start)
}

fn find_vbar_el1(data: &[u8]) -> Option<usize> {
    let mut off = 0;
    while off + 4 <= data.len() {
        let w = read_u32(data, off);
        // `msr VBAR_EL1, xRt` (ignore `xzr`, rt == 31).
        if (w & 0xFFFF_FFE0) == 0xD518_C000 && inst::rd(w) != 31 {
            let rt = inst::rd(w);
            for k in 1..=6 {
                let Some(add_off) = off.checked_sub(k * 4) else {
                    break;
                };
                let w_add = read_u32(data, add_off);
                if (w_add & 0xFFC0_0000) == 0x9100_0000 && inst::rd(w_add) == rt {
                    let add_rn = inst::rn(w_add);
                    for d in 1..=3 {
                        let Some(adrp_off) = add_off.checked_sub(d * 4) else {
                            break;
                        };
                        let w_adrp = read_u32(data, adrp_off);
                        if inst::is_adrp(w_adrp) && inst::rd(w_adrp) == add_rn {
                            let target = decode_adrp_add(w_adrp, adrp_off, w_add);
                            if target > 0x10000 && target < data.len() && (target & 0x7FF) == 0 {
                                return Some(target);
                            }
                        }
                    }
                }
            }
        }
        off += 4;
    }
    None
}

/// Locate the instruction writing `boot_args->Video.v_baseAddr` (`stp .., [xBase, #0x28]`) via its
/// adjacent `-s` / `-v` boot-args parse reference.
pub(crate) fn find_boot_video_site(data: &[u8]) -> Option<BootVideoSite> {
    let str_off = find_cstring_prefix(data, b"-s\0-v\0")?;
    for xref in find_adrp_add_refs(data, str_off) {
        for back in 1..=12 {
            let Some(stp_off) = xref.checked_sub(back * 4) else {
                break;
            };
            let w = read_u32(data, stp_off);
            // 64-bit signed-offset STP with imm7 == 5 (`#0x28`).
            if (w & 0xFFC0_0000) == 0xA900_0000 && ((w >> 15) & 0x7F) == 5 {
                let base_reg = inst::rn(w);
                if base_reg != 31 && has_adjacent_video_stores(data, stp_off, base_reg) {
                    let display_info = extract_display_info_call(data, stp_off);
                    return Some(BootVideoSite {
                        stp_offset: stp_off,
                        orig_stp_word: w,
                        base_reg,
                        display_info,
                    });
                }
            }
        }
    }
    None
}

fn has_adjacent_video_stores(data: &[u8], stp_offset: usize, base_reg: u32) -> bool {
    let mut saw_38 = false;
    let mut saw_48 = false;
    for back in 1..=6 {
        let Some(off) = stp_offset.checked_sub(back * 4) else {
            break;
        };
        let w = read_u32(data, off);
        if (w & 0xFFC0_0000) == 0xA900_0000 && inst::rn(w) == base_reg {
            let imm7 = (w >> 15) & 0x7F;
            if imm7 == 7 {
                saw_38 = true;
            } else if imm7 == 9 {
                saw_48 = true;
            }
        }
    }
    saw_38 && saw_48
}

fn extract_display_info_call(data: &[u8], stp_offset: usize) -> Option<DisplayInfoCall> {
    let mut bl_offset = None;
    for back in 1..=10 {
        let Some(off) = stp_offset.checked_sub(back * 4) else {
            break;
        };
        let w = read_u32(data, off);
        if inst::is_bl(w) {
            bl_offset = Some((
                off,
                arm64::encoder::decode_branch_target(w, off as u64)? as usize,
            ));
            break;
        }
    }
    let (bl_off, fn_offset) = bl_offset?;

    let mut b_off = None;
    let mut ldp_offs = Vec::new();
    let mut off = bl_off + 4;
    while off < stp_offset {
        let w = read_u32(data, off);
        // `ldr x_, [sp, #b_off]`
        if (w & 0xFFC0_03E0) == 0xF940_03E0 {
            b_off = Some(inst::add_sub_imm12(w) * 8);
        }
        // 32-bit `ldp w_, w_, [sp, #off]`
        if (w & 0xFFC0_03E0) == 0x2940_03E0 {
            let imm7 = ((w >> 15) & 0x7F) as i32;
            let signed = (imm7 << 25) >> 25;
            if signed >= 0 {
                ldp_offs.push((signed as u32) * 4);
            }
        }
        off += 4;
    }

    let b_off = b_off?;
    if ldp_offs.len() != 2 {
        return None;
    }
    let w_off = *ldp_offs.iter().min()?;
    let r_off = *ldp_offs.iter().max()?;
    if r_off != w_off + 8 {
        return None;
    }

    for back in 1..=14 {
        let Some(add_off) = bl_off.checked_sub(back * 4) else {
            break;
        };
        let w = read_u32(data, add_off);
        // `add x_, sp, #sp_base`
        if (w & 0xFFC0_03E0) == 0x9100_03E0 {
            let sp_base = inst::add_sub_imm12(w);
            let struct_end = r_off + 8;
            if sp_base <= b_off
                && b_off < struct_end
                && struct_end - sp_base <= 0x40
                && sp_base <= w_off
            {
                return Some(DisplayInfoCall {
                    fn_offset,
                    struct_size: struct_end - sp_base,
                    rel_base: b_off - sp_base,
                    rel_w: w_off - sp_base,
                    rel_row: r_off - sp_base,
                });
            }
        }
    }
    None
}

/// Locate `"Entering recovery mode, starting command prompt"` and its immediately following `bl printf`.
pub(crate) fn find_recovery_site(data: &[u8]) -> Option<RecoverySite> {
    let str_off = find_cstring_prefix(data, b"Entering recovery mode, starting command prompt")?;
    for xref in find_adrp_add_refs(data, str_off) {
        for fwd in 2..=4 {
            let bl_off = xref + fwd * 4;
            if bl_off + 4 > data.len() {
                break;
            }
            let w = read_u32(data, bl_off);
            if inst::is_bl(w)
                && let Some(target) = encoder::decode_branch_target(w, bl_off as u64)
            {
                return Some(RecoverySite {
                    bl_offset: bl_off,
                    orig_printf_target: target as usize,
                });
            }
        }
    }
    None
}

struct EmittedStub {
    code: Vec<u8>,
    boot_hook_offset: usize,
    recovery_hook_offset: Option<usize>,
}

/// Assemble `efi_enable_fb`, `boot_video_hook`, optional `recovery_hook`, and the Recovery icon table.
fn assemble_stub(
    cave_offset: usize,
    boot_video: &BootVideoSite,
    recovery: Option<&RecoverySite>,
) -> Option<EmittedStub> {
    let mut asm = Assembler::new(cave_offset);

    // 1. Shared helper: `efi_enable_fb(x0=base, w1=width, w2=height, w3=row_bytes)`
    let efi_enable_fb = asm.pc();
    let cbz_x0 = asm.reserve();
    let cbz_w1 = asm.reserve();
    let cbz_w2 = asm.reserve();
    let cbz_w3 = asm.reserve();
    asm.push(mul_w(4, 2, 3)); // w4 = height * row_bytes
    let cbz_w4 = asm.reserve();
    // Round w4 up to 16 KiB guest page (`((w4 + 0x3fff) >> 14) << 14`)
    asm.push(encoder::movz_w(5, 0x3FFF, 0)?);
    asm.push(add_w(4, 4, 5));
    asm.push(lsr_w(4, 4, 14));
    asm.push(lsl_w(4, 4, 14));
    // Refuse if > 64 MiB
    asm.push(encoder::movz_w(5, 0x0400, 16)?);
    asm.push(compare_w_reg(4, 5));
    let bhi_done = asm.reserve();
    // x6 = start_page = base >> 14
    asm.push(lsr_x(6, 0, 14));
    // x7 = 0x3020_1200
    asm.push(encoder::movz_x(7, EFI_DISPLAY_BASE_LO, 0)?);
    asm.push(encoder::movk_x(7, EFI_DISPLAY_BASE_HI, 16)?);
    // Write EfiEnable = 1 FIRST so reims-vgpu constructs EfiDisplay before geometry writes.
    asm.push(encoder::movz_w(5, 1, 0)?);
    asm.push(encoder::str_w_unsigned(5, 7, 0x00)?);
    asm.push(encoder::str_w_unsigned(6, 7, 0x10)?); // EfiStart
    asm.push(encoder::str_w_unsigned(4, 7, 0x14)?); // EfiLength
    asm.push(encoder::movz_w(5, 32, 0)?);
    asm.push(encoder::str_w_unsigned(5, 7, 0x18)?); // EfiDepth = 32
    asm.push(encoder::str_w_unsigned(3, 7, 0x28)?); // EfiStride = rowBytes
    // Write EfiMode LAST to trigger a single complete mode rebuild (`width | (height << 16)`).
    asm.push(uxth(5, 1));
    asm.push(orr_w_lsl(5, 5, 2, 16));
    asm.push(encoder::str_w_unsigned(5, 7, 0x1C)?); // EfiMode
    asm.push(arm64::encode_u32(DSB_SY_WORD));

    let efi_done = asm.pc();
    asm.patch_cbz(cbz_x0, false, 0, true, efi_done)?;
    asm.patch_cbz(cbz_w1, false, 1, false, efi_done)?;
    asm.patch_cbz(cbz_w2, false, 2, false, efi_done)?;
    asm.patch_cbz(cbz_w3, false, 3, false, efi_done)?;
    asm.patch_cbz(cbz_w4, false, 4, false, efi_done)?;
    asm.patch_b_cond(bhi_done, efi_done, Condition::Hi)?;
    asm.push(arm64::encode_u32(RET_WORD));

    // 2. Hook 1: `boot_video_hook` (replaces `stp x_, x_, [xBase, #0x28]`)
    let boot_hook_offset = asm.pc();
    asm.push(arm64::encode_u32(boot_video.orig_stp_word));
    asm.push(encoder::sub_imm12(SP, SP, 0x50)?);
    asm.push(encoder::stp_x(0, 1, SP, 0x00)?);
    asm.push(encoder::stp_x(2, 3, SP, 0x10)?);
    asm.push(encoder::stp_x(4, 5, SP, 0x20)?);
    asm.push(encoder::stp_x(6, 7, SP, 0x30)?);
    asm.push(encoder::stp_x(29, 30, SP, 0x40)?);

    let breg = boot_video.base_reg;
    asm.push(encoder::ldr_x_unsigned(0, breg, 0x28)?); // v_baseAddr
    asm.push(encoder::ldr_w_unsigned(3, breg, 0x38)?); // v_rowBytes
    asm.push(encoder::ldr_w_unsigned(1, breg, 0x40)?); // v_width
    asm.push(encoder::ldr_w_unsigned(2, breg, 0x48)?); // v_height

    let bh_cbz_x0 = asm.reserve();
    let bh_cbz_w1 = asm.reserve();
    let bh_cbz_w2 = asm.reserve();
    let bh_cbz_w3 = asm.reserve();
    asm.push(umull(4, 2, 3));
    let bh_cbz_x4 = asm.reserve();
    asm.push(encoder::movz_x(
        5,
        (MAX_FRAMEBUFFER_BYTES >> 16) as u16,
        16,
    )?);
    asm.push(encoder::cmp_x(4, 5)?);
    let bh_bhi_done = asm.reserve();
    asm.push(arm64::encode_u32(DSB_SY_WORD));
    let bh_bl_efi = asm.pc();
    asm.push(encoder::bl(bh_bl_efi as i64, efi_enable_fb as i64)?);

    let bh_done = asm.pc();
    asm.patch_cbz(bh_cbz_x0, false, 0, true, bh_done)?;
    asm.patch_cbz(bh_cbz_w1, false, 1, false, bh_done)?;
    asm.patch_cbz(bh_cbz_w2, false, 2, false, bh_done)?;
    asm.patch_cbz(bh_cbz_w3, false, 3, false, bh_done)?;
    asm.patch_cbz(bh_cbz_x4, false, 4, true, bh_done)?;
    asm.patch_b_cond(bh_bhi_done, bh_done, Condition::Hi)?;

    asm.push(ldp_x(29, 30, SP, 0x40)?);
    asm.push(ldp_x(6, 7, SP, 0x30)?);
    asm.push(ldp_x(4, 5, SP, 0x20)?);
    asm.push(ldp_x(2, 3, SP, 0x10)?);
    asm.push(ldp_x(0, 1, SP, 0x00)?);
    asm.push(encoder::add_imm12(SP, SP, 0x50)?);
    asm.push(arm64::encode_u32(RET_WORD));

    // 3. Hook 2 (optional): `recovery_hook` + inline centered Recovery icon rect table
    let mut recovery_hook_offset = None;
    if let (Some(info), Some(rec_site)) = (boot_video.display_info, recovery) {
        let rec_hook = asm.pc();
        recovery_hook_offset = Some(rec_hook);

        // Stack layout (0x70 bytes):
        //   [0x00..0x40): zeroed paint_get_display_info output struct (fits <= 0x40 bytes)
        //   [0x40..0x70): saved x29, x30, x19, x20, x21, x22
        asm.push(encoder::sub_imm12(SP, SP, 0x70)?);
        asm.push(encoder::stp_x(29, 30, SP, 0x40)?);
        asm.push(encoder::stp_x(19, 20, SP, 0x50)?);
        asm.push(encoder::stp_x(21, 22, SP, 0x60)?);
        for off in [0x00, 0x10, 0x20, 0x30] {
            asm.push(encoder::stp_x(XZR, XZR, SP, off)?);
        }

        let bl_printf_pc = asm.pc();
        asm.push(encoder::bl(
            bl_printf_pc as i64,
            rec_site.orig_printf_target as i64,
        )?);

        // paint_get_display_info(out=sp, bound_lo=sp, bound_hi=sp+struct_size, unused=0)
        asm.push(encoder::add_imm12(0, SP, 0)?);
        asm.push(encoder::add_imm12(1, SP, 0)?);
        asm.push(encoder::add_imm12(2, SP, info.struct_size)?);
        asm.push(encoder::movz_x(3, 0, 0)?);
        let bl_disp_pc = asm.pc();
        asm.push(encoder::bl(bl_disp_pc as i64, info.fn_offset as i64)?);

        // x19 = base, w20 = width, w21 = height, w22 = rowBytes
        asm.push(encoder::ldr_x_unsigned(19, SP, info.rel_base)?);
        asm.push(encoder::ldr_w_unsigned(20, SP, info.rel_w)?);
        asm.push(encoder::ldr_w_unsigned(21, SP, info.rel_w + 4)?);
        asm.push(encoder::ldr_w_unsigned(22, SP, info.rel_row)?);

        let rh_cbz_x19 = asm.reserve();
        asm.push(encoder::cmp_w_imm(20, 64)?);
        let rh_blo_w = asm.reserve();
        asm.push(encoder::cmp_w_imm(21, 64)?);
        let rh_blo_h = asm.reserve();
        asm.push(encoder::cmp_w_imm(22, 256)?);
        let rh_blo_row = asm.reserve();
        asm.push(umull(4, 21, 22));
        asm.push(encoder::movz_x(
            5,
            (MAX_FRAMEBUFFER_BYTES >> 16) as u16,
            16,
        )?);
        asm.push(encoder::cmp_x(4, 5)?);
        let rh_bhi_len = asm.reserve();

        // Fill framebuffer with opaque black BGRA8 (`0xFF00_0000_FF00_0000`).
        asm.push(lsr_x(4, 4, 4));
        asm.push(lsl_x(4, 4, 4));
        let rh_cbz_aligned = asm.reserve();
        asm.push(encoder::movz_x(6, 0xFF00, 16)?);
        asm.push(encoder::movk_x(6, 0xFF00, 48)?);
        asm.push(encoder::mov_x(5, 19));
        asm.push(encoder::add_sub_x_shifted(false, 7, 5, 4, 0)?);
        let rh_fill_loop = asm.pc();
        asm.push(stp_x_post_inc(6, 6, 5, 16)?);
        asm.push(encoder::cmp_x(5, 7)?);
        asm.push(encoder::b_cond(
            asm.pc() as i64,
            rh_fill_loop as i64,
            Condition::Lo,
        )?);
        let rh_after_fill = asm.pc();
        asm.patch_cbz(rh_cbz_aligned, false, 4, true, rh_after_fill)?;

        // Draw centered Recovery Mode glyph from inline rect table.
        let adr_table = asm.reserve();
        asm.push(encoder::movz_w(9, RECOVERY_RECTS.len() as u16, 0)?);
        asm.push(lsr_w(10, 20, 1)); // cx = width / 2
        asm.push(lsr_w(11, 21, 1)); // cy = height / 2

        let rect_loop = asm.pc();
        asm.push(ldrsh_w_unsigned(12, 8, 0)?); // dx
        asm.push(ldrsh_w_unsigned(13, 8, 2)?); // dy
        asm.push(ldrh_unsigned(14, 8, 4)?); // rect_w
        asm.push(ldrh_unsigned(15, 8, 6)?); // h_color
        asm.push(encoder::add_imm12(8, 8, 8)?);

        // Select white (0xFFE8_E8E8) when bit 15 of h_color is set, else black (0xFF00_0000).
        asm.push(encoder::bitfield_extract(16, 15, 15, 1, false)?);
        asm.push(encoder::cmp_w_imm(16, 0)?);
        asm.push(encoder::movz_w(16, 0xE8E8, 0)?);
        asm.push(encoder::movk_w(16, 0xFFE8, 16)?);
        asm.push(encoder::movz_w(17, 0xFF00, 16)?);
        asm.push(csel_w(16, 16, 17, Condition::Ne));
        asm.push(encoder::bitfield_extract(15, 15, 0, 15, false)?);

        // x0 = clamp(cx + dx, 0, width), x1 = clamp(x0 + rect_w, 0, width)
        asm.push(add_w(12, 10, 12));
        asm.push(encoder::cmp_w_imm(12, 0)?);
        asm.push(csel_w(12, XZR, 12, Condition::Lt));
        asm.push(add_w(14, 12, 14));
        asm.push(compare_w_reg(14, 20));
        asm.push(csel_w(14, 20, 14, Condition::Gt));
        asm.push(compare_w_reg(12, 14));
        let bge_next_x = asm.reserve();

        // y0 = clamp(cy + dy, 0, height), y1 = clamp(y0 + rect_h, 0, height)
        asm.push(add_w(13, 11, 13));
        asm.push(encoder::cmp_w_imm(13, 0)?);
        asm.push(csel_w(13, XZR, 13, Condition::Lt));
        asm.push(add_w(15, 13, 15));
        asm.push(compare_w_reg(15, 21));
        asm.push(csel_w(15, 21, 15, Condition::Gt));
        asm.push(compare_w_reg(13, 15));
        let bge_next_y = asm.reserve();

        // row_ptr = base + y0 * rowBytes + x0 * 4; cols = x1 - x0; rows = y1 - y0
        asm.push(umull(0, 13, 22));
        asm.push(encoder::add_sub_x_shifted(false, 0, 19, 0, 0)?);
        asm.push(encoder::add_sub_x_shifted(false, 0, 0, 12, 2)?);
        asm.push(sub_w(14, 14, 12));
        asm.push(sub_w(15, 15, 13));

        let row_loop = asm.pc();
        asm.push(encoder::mov_x(1, 0));
        asm.push(encoder::mov_x(2, 14));
        let col_loop = asm.pc();
        asm.push(str_w_post_inc(16, 1, 4)?);
        asm.push(sub_w_imm12(2, 2, 1)?);
        asm.push(encoder::compare_branch(
            true,
            2,
            asm.pc() as i64,
            col_loop as i64,
            false,
        )?);
        asm.push(encoder::add_sub_x_shifted(false, 0, 0, 22, 0)?);
        asm.push(sub_w_imm12(15, 15, 1)?);
        asm.push(encoder::compare_branch(
            true,
            15,
            asm.pc() as i64,
            row_loop as i64,
            false,
        )?);

        let next_rect = asm.pc();
        asm.patch_b_cond(bge_next_x, next_rect, Condition::Ge)?;
        asm.patch_b_cond(bge_next_y, next_rect, Condition::Ge)?;
        asm.push(sub_w_imm12(9, 9, 1)?);
        asm.push(encoder::compare_branch(
            true,
            9,
            asm.pc() as i64,
            rect_loop as i64,
            false,
        )?);

        // Publish framebuffer over EfiDisplay
        asm.push(arm64::encode_u32(DSB_SY_WORD));
        asm.push(encoder::mov_x(0, 19));
        asm.push(encoder::mov_x(1, 20));
        asm.push(encoder::mov_x(2, 21));
        asm.push(encoder::mov_x(3, 22));
        let bl_rec_efi = asm.pc();
        asm.push(encoder::bl(bl_rec_efi as i64, efi_enable_fb as i64)?);

        let rh_done = asm.pc();
        asm.patch_cbz(rh_cbz_x19, false, 19, true, rh_done)?;
        asm.patch_b_cond(rh_blo_w, rh_done, Condition::Lo)?;
        asm.patch_b_cond(rh_blo_h, rh_done, Condition::Lo)?;
        asm.patch_b_cond(rh_blo_row, rh_done, Condition::Lo)?;
        asm.patch_b_cond(rh_bhi_len, rh_done, Condition::Hi)?;

        asm.push(ldp_x(21, 22, SP, 0x60)?);
        asm.push(ldp_x(19, 20, SP, 0x50)?);
        asm.push(ldp_x(29, 30, SP, 0x40)?);
        asm.push(encoder::add_imm12(SP, SP, 0x70)?);
        asm.push(arm64::encode_u32(RET_WORD));

        // Append rect table right after `ret`, 4-byte aligned.
        let rect_table_off = asm.pc();
        asm.patch_adr(adr_table, 8, rect_table_off)?;
        for &(dx, dy, w, h, white) in RECOVERY_RECTS {
            let h_color = (h & 0x7FFF) | if white { 0x8000 } else { 0 };
            asm.push_raw(&dx.to_le_bytes());
            asm.push_raw(&dy.to_le_bytes());
            asm.push_raw(&w.to_le_bytes());
            asm.push_raw(&h_color.to_le_bytes());
        }
    }

    Some(EmittedStub {
        code: asm.finish(),
        boot_hook_offset,
        recovery_hook_offset,
    })
}

/// Centered laptop + USB-C cable Recovery Mode silhouette: `(dx, dy, width, height, white)`.
const RECOVERY_RECTS: &[(i16, i16, u16, u16, bool)] = &[
    // Laptop lid outer frame + inner black cutout
    (-110, -120, 220, 140, true),
    (-102, -112, 204, 124, false),
    // Laptop base + thumb notch cutout
    (-132, 24, 264, 12, true),
    (-28, 24, 56, 4, false),
    // USB-C plug tip, body, collar cutout, and cable stem
    (-6, 48, 12, 10, true),
    (-10, 58, 20, 24, true),
    (-6, 61, 12, 3, false),
    (-4, 82, 8, 66, true),
];

struct Assembler {
    base: usize,
    bytes: Vec<u8>,
}

impl Assembler {
    fn new(base: usize) -> Self {
        Self {
            base,
            bytes: Vec::new(),
        }
    }

    fn pc(&self) -> usize {
        self.base + self.bytes.len()
    }

    fn push(&mut self, insn: [u8; 4]) {
        self.bytes.extend_from_slice(&insn);
    }

    fn push_raw(&mut self, slice: &[u8]) {
        self.bytes.extend_from_slice(slice);
    }

    fn reserve(&mut self) -> usize {
        let off = self.bytes.len();
        self.bytes.extend_from_slice(&[0; 4]);
        off
    }

    fn write_at(&mut self, rel: usize, insn: [u8; 4]) {
        self.bytes[rel..rel + 4].copy_from_slice(&insn);
    }

    fn patch_cbz(
        &mut self,
        rel: usize,
        nonzero: bool,
        reg: u32,
        width64: bool,
        target: usize,
    ) -> Option<()> {
        let pc = self.base + rel;
        let insn = encoder::compare_branch(nonzero, reg, pc as i64, target as i64, width64)?;
        self.write_at(rel, insn);
        Some(())
    }

    fn patch_b_cond(&mut self, rel: usize, target: usize, cond: Condition) -> Option<()> {
        let pc = self.base + rel;
        let insn = encoder::b_cond(pc as i64, target as i64, cond)?;
        self.write_at(rel, insn);
        Some(())
    }

    fn patch_adr(&mut self, rel: usize, rd: u32, target: usize) -> Option<()> {
        let pc = self.base + rel;
        let insn = adr(rd, pc as i64, target as i64)?;
        self.write_at(rel, insn);
        Some(())
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn find_cstring_prefix(data: &[u8], needle: &[u8]) -> Option<usize> {
    binary::find_all(data, needle, None)
        .into_iter()
        .find(|&offset| offset == 0 || data[offset - 1] == 0)
}

fn decode_adrp_page(word: u32, pc: usize) -> i64 {
    let immlo = ((word >> 29) & 0x3) as i64;
    let immhi = ((word >> 5) & 0x7_FFFF) as i64;
    let imm21 = (immhi << 2) | immlo;
    let signed = (imm21 << 43) >> 43;
    ((pc & !0xFFF) as i64) + (signed << 12)
}

fn decode_adrp_add(adrp_word: u32, adrp_pc: usize, add_word: u32) -> usize {
    let page = decode_adrp_page(adrp_word, adrp_pc);
    let imm12 = inst::add_sub_imm12(add_word) as i64;
    (page + imm12) as usize
}

fn find_adrp_add_refs(data: &[u8], target: usize) -> Vec<usize> {
    let mut refs = Vec::new();
    let target_page = (target & !0xFFF) as i64;
    let target_lo = (target & 0xFFF) as u32;
    let mut off = 0;
    while off + 8 <= data.len() {
        let w1 = read_u32(data, off);
        if inst::is_adrp(w1) && decode_adrp_page(w1, off) == target_page {
            let rd = inst::rd(w1);
            for j in 1..=4 {
                let add_off = off + j * 4;
                if add_off + 4 > data.len() {
                    break;
                }
                let w2 = read_u32(data, add_off);
                if (w2 & 0xFFC0_0000) == 0x9100_0000
                    && inst::rn(w2) == rd
                    && inst::add_sub_imm12(w2) == target_lo
                {
                    refs.push(off);
                    break;
                }
            }
        }
        off += 4;
    }
    refs
}

// Local AArch64 encodings needed only by the framebuffer stub.

fn adr(rd: u32, pc: i64, target: i64) -> Option<[u8; 4]> {
    let delta = target - pc;
    if !(-(1 << 20)..(1 << 20)).contains(&delta) {
        return None;
    }
    let imm21 = (delta as u32) & 0x1F_FFFF;
    let immlo = imm21 & 0x3;
    let immhi = (imm21 >> 2) & 0x7_FFFF;
    Some(arm64::encode_u32(
        0x1000_0000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F),
    ))
}

fn ldp_x(rt1: u32, rt2: u32, rn: u32, offset: i32) -> Option<[u8; 4]> {
    if offset % 8 != 0 {
        return None;
    }
    let imm7 = offset / 8;
    if !(-64..=63).contains(&imm7) {
        return None;
    }
    Some(arm64::encode_u32(
        0xA940_0000
            | (((imm7 as u32) & 0x7F) << 15)
            | ((rt2 & 0x1F) << 10)
            | ((rn & 0x1F) << 5)
            | (rt1 & 0x1F),
    ))
}

fn stp_x_post_inc(rt1: u32, rt2: u32, rn: u32, offset: i32) -> Option<[u8; 4]> {
    if offset % 8 != 0 {
        return None;
    }
    let imm7 = offset / 8;
    if !(-64..=63).contains(&imm7) {
        return None;
    }
    Some(arm64::encode_u32(
        0xA880_0000
            | (((imm7 as u32) & 0x7F) << 15)
            | ((rt2 & 0x1F) << 10)
            | ((rn & 0x1F) << 5)
            | (rt1 & 0x1F),
    ))
}

fn str_w_post_inc(rt: u32, rn: u32, offset: i32) -> Option<[u8; 4]> {
    if !(-256..=255).contains(&offset) {
        return None;
    }
    Some(arm64::encode_u32(
        0xB800_0400 | (((offset as u32) & 0x1FF) << 12) | ((rn & 0x1F) << 5) | (rt & 0x1F),
    ))
}

fn ldrh_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    if !offset.is_multiple_of(2) || offset / 2 >= 4096 {
        return None;
    }
    Some(arm64::encode_u32(
        0x7940_0000 | ((offset / 2) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F),
    ))
}

fn ldrsh_w_unsigned(rt: u32, rn: u32, offset: u32) -> Option<[u8; 4]> {
    if !offset.is_multiple_of(2) || offset / 2 >= 4096 {
        return None;
    }
    Some(arm64::encode_u32(
        0x7980_0000 | ((offset / 2) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F),
    ))
}

fn lsr_w(rd: u32, rn: u32, shift: u32) -> [u8; 4] {
    arm64::encode_u32(0x5300_7C00 | ((shift & 31) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn lsl_w(rd: u32, rn: u32, shift: u32) -> [u8; 4] {
    let immr = (32 - (shift & 31)) & 31;
    let imms = 31 - (shift & 31);
    arm64::encode_u32(0x5300_0000 | (immr << 16) | (imms << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn lsr_x(rd: u32, rn: u32, shift: u32) -> [u8; 4] {
    arm64::encode_u32(0xD340_FC00 | ((shift & 63) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn lsl_x(rd: u32, rn: u32, shift: u32) -> [u8; 4] {
    let immr = (64 - (shift & 63)) & 63;
    let imms = 63 - (shift & 63);
    arm64::encode_u32(0xD340_0000 | (immr << 16) | (imms << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn uxth(rd: u32, rn: u32) -> [u8; 4] {
    arm64::encode_u32(0x5300_3C00 | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn orr_w_lsl(rd: u32, rn: u32, rm: u32, shift: u32) -> [u8; 4] {
    arm64::encode_u32(
        0x2A00_0000 | ((rm & 0x1F) << 16) | ((shift & 31) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F),
    )
}

fn add_w(rd: u32, rn: u32, rm: u32) -> [u8; 4] {
    arm64::encode_u32(0x0B00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn sub_w(rd: u32, rn: u32, rm: u32) -> [u8; 4] {
    arm64::encode_u32(0x4B00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn sub_w_imm12(rd: u32, rn: u32, imm12: u32) -> Option<[u8; 4]> {
    (imm12 < 4096)
        .then(|| arm64::encode_u32(0x5100_0000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)))
}

fn mul_w(rd: u32, rn: u32, rm: u32) -> [u8; 4] {
    arm64::encode_u32(0x1B00_7C00 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn umull(rd: u32, rn: u32, rm: u32) -> [u8; 4] {
    arm64::encode_u32(0x9BA0_7C00 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F))
}

fn compare_w_reg(rn: u32, rm: u32) -> [u8; 4] {
    arm64::encode_u32(0x6B00_001F | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5))
}

fn csel_w(rd: u32, rn: u32, rm: u32, cond: Condition) -> [u8; 4] {
    arm64::encode_u32(
        0x1A80_0000 | ((rm & 0x1F) << 16) | (cond.raw() << 12) | ((rn & 0x1F) << 5) | (rd & 0x1F),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64::Disassembler;
    use crate::context::{Context, Gate};
    use crate::iboot::{self, Mode, Settings};

    fn write_u32(buf: &mut [u8], off: usize, word: u32) {
        buf[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }

    fn build_synthetic_iboot(struct_v27: bool) -> Vec<u8> {
        let mut data = vec![0xD5u8; 0x30000];
        // Fill cave 0x20000..0x20800 with zeroes up to 2 KiB-aligned VBAR_EL1 at 0x20800.
        data[0x20000..0x20800].fill(0);

        // Minimal non-patchable header/strings for base patcher compatibility (`IBootBase::run`):
        // place `====` banners so serial label patch doesn't error, leave other base patterns absent (Ok).
        let mut pos = 0x28000usize;
        data[pos - 1] = 0;
        let sv = b"-s\0-v\0";
        data[pos..pos + sv.len()].copy_from_slice(sv);
        let sv_off = pos;
        pos += 0x20;
        data[pos - 1] = 0;
        let rec = b"Entering recovery mode, starting command prompt\0";
        data[pos..pos + rec.len()].copy_from_slice(rec);
        let rec_off = pos;

        // VBAR_EL1 setup around 0x14000 -> points to 0x20800.
        write_u32(
            &mut data,
            0x14000,
            u32::from_le_bytes(encoder::adrp(0, 0x14000, 0x20800).unwrap()),
        );
        write_u32(
            &mut data,
            0x14004,
            u32::from_le_bytes(encoder::add_imm12(0, 0, 0x800).unwrap()),
        );
        write_u32(&mut data, 0x14008, 0xD518_C000); // msr VBAR_EL1, x0

        // Recovery site at 0x3C00 (`adrp + add` -> rec_off, `bl printf` at 0x3C08 -> 0x18000).
        write_u32(
            &mut data,
            0x3C00,
            u32::from_le_bytes(encoder::adrp(0, 0x3C00, rec_off as u64).unwrap()),
        );
        write_u32(
            &mut data,
            0x3C04,
            u32::from_le_bytes(encoder::add_imm12(0, 0, (rec_off & 0xFFF) as u32).unwrap()),
        );
        write_u32(
            &mut data,
            0x3C08,
            u32::from_le_bytes(encoder::bl(0x3C08, 0x18000).unwrap()),
        );

        // Boot video site at 0x12000.
        if struct_v27 {
            // add x0, sp, #0x38
            write_u32(
                &mut data,
                0x12000,
                u32::from_le_bytes(encoder::add_imm12(0, SP, 0x38).unwrap()),
            );
            // bl paint_get_display_info (0x19000)
            write_u32(
                &mut data,
                0x12004,
                u32::from_le_bytes(encoder::bl(0x12004, 0x19000).unwrap()),
            );
            // ldp w8, w9, [sp, #0x48]
            write_u32(&mut data, 0x12008, 0x2940_03E0 | (18 << 15) | (9 << 10) | 8);
            // ldp w10, w11, [sp, #0x50]
            write_u32(
                &mut data,
                0x1200C,
                0x2940_03E0 | (20 << 15) | (11 << 10) | 10,
            );
            // stp x10, x8, [x19, #0x38]
            write_u32(
                &mut data,
                0x12010,
                u32::from_le_bytes(encoder::stp_x(10, 8, 19, 0x38).unwrap()),
            );
            // stp x9, x11, [x19, #0x48]
            write_u32(
                &mut data,
                0x12014,
                u32::from_le_bytes(encoder::stp_x(9, 11, 19, 0x48).unwrap()),
            );
            // ldr x8, [sp, #0x40]
            write_u32(
                &mut data,
                0x12018,
                u32::from_le_bytes(encoder::ldr_x_unsigned(8, SP, 0x40).unwrap()),
            );
            // stp x8, x9, [x19, #0x28]
            write_u32(
                &mut data,
                0x1201C,
                u32::from_le_bytes(encoder::stp_x(8, 9, 19, 0x28).unwrap()),
            );
            // adrp+add -> "-s"
            write_u32(
                &mut data,
                0x12020,
                u32::from_le_bytes(encoder::adrp(4, 0x12020, sv_off as u64).unwrap()),
            );
            write_u32(
                &mut data,
                0x12024,
                u32::from_le_bytes(encoder::add_imm12(4, 4, (sv_off & 0xFFF) as u32).unwrap()),
            );
        } else {
            // 26.x layout (0x18 struct at sp+0x38)
            write_u32(
                &mut data,
                0x12000,
                u32::from_le_bytes(encoder::add_imm12(0, SP, 0x38).unwrap()),
            );
            write_u32(
                &mut data,
                0x12004,
                u32::from_le_bytes(encoder::bl(0x12004, 0x19000).unwrap()),
            );
            // ldp w8, w9, [sp, #0x40]
            write_u32(&mut data, 0x12008, 0x2940_03E0 | (16 << 15) | (9 << 10) | 8);
            // ldp w10, w11, [sp, #0x48]
            write_u32(
                &mut data,
                0x1200C,
                0x2940_03E0 | (18 << 15) | (11 << 10) | 10,
            );
            write_u32(
                &mut data,
                0x12010,
                u32::from_le_bytes(encoder::stp_x(10, 8, 19, 0x38).unwrap()),
            );
            write_u32(
                &mut data,
                0x12014,
                u32::from_le_bytes(encoder::stp_x(9, 11, 19, 0x48).unwrap()),
            );
            write_u32(
                &mut data,
                0x12018,
                u32::from_le_bytes(encoder::ldr_x_unsigned(8, SP, 0x38).unwrap()),
            );
            write_u32(
                &mut data,
                0x1201C,
                u32::from_le_bytes(encoder::stp_x(8, 9, 19, 0x28).unwrap()),
            );
            write_u32(
                &mut data,
                0x12020,
                u32::from_le_bytes(encoder::adrp(4, 0x12020, sv_off as u64).unwrap()),
            );
            write_u32(
                &mut data,
                0x12024,
                u32::from_le_bytes(encoder::add_imm12(4, 4, (sv_off & 0xFFF) as u32).unwrap()),
            );
        }

        data
    }

    #[test]
    fn discovers_26x_and_27x_sites_and_emits_valid_arm64_instructions() {
        let disasm = Disassembler::new().unwrap();

        for (is_27, exp_size, exp_base, exp_w, exp_row) in [
            (false, 0x18u32, 0x00u32, 0x08u32, 0x10u32),
            (true, 0x20u32, 0x08u32, 0x10u32, 0x18u32),
        ] {
            let raw = build_synthetic_iboot(is_27);
            let cave = find_code_cave(&raw, MIN_CAVE_BYTES).unwrap();
            assert_eq!(cave, 0x20010);

            let bv = find_boot_video_site(&raw).unwrap();
            assert_eq!(bv.stp_offset, 0x1201C);
            assert_eq!(bv.base_reg, 19);
            let info = bv.display_info.unwrap();
            assert_eq!(
                (
                    info.fn_offset,
                    info.struct_size,
                    info.rel_base,
                    info.rel_w,
                    info.rel_row
                ),
                (0x19000, exp_size, exp_base, exp_w, exp_row)
            );

            let rec = find_recovery_site(&raw).unwrap();
            assert_eq!((rec.bl_offset, rec.orig_printf_target), (0x3C08, 0x18000));

            let mut buf = Buffer::new(raw.clone());
            let base = IBootBase::new(Mode::Llb);
            let ctx = Context {
                gate: Gate::Unrestricted,
                ..Context::unrestricted()
            };
            let mut records = Records::new("llb", &ctx);
            patch(&base, &mut buf, &mut records).unwrap();
            let recs = records.finish();
            assert_eq!(recs.len(), 3);

            // Disassemble executable code in the cave (up to the trailing rect table).
            let code_end = recs[0].patched_bytes.len() - RECOVERY_RECTS.len() * 8;
            let insns = disasm.disassemble(&recs[0].patched_bytes[..code_end], cave as u64, 0);
            assert_eq!(insns.len() * 4, code_end, "every emitted word must decode");
            assert!(
                insns.iter().all(|i| i.is_decoded && i.mnemonic != "udf"),
                "no undecodable/udf instructions allowed"
            );

            // Verify first instruction of boot_video_hook reproduces original STP verbatim.
            let boot_target = encoder::decode_branch_target(
                u32::from_le_bytes(buf.bytes(0x1201C, 4).unwrap().try_into().unwrap()),
                0x1201C,
            )
            .unwrap() as usize;
            assert_eq!(
                read_u32(&buf.data, boot_target),
                bv.orig_stp_word,
                "boot hook must replay replaced stp verbatim"
            );

            // Verify recovery hook branches back to original printf and paint_get_display_info.
            let rec_target = encoder::decode_branch_target(
                u32::from_le_bytes(buf.bytes(0x3C08, 4).unwrap().try_into().unwrap()),
                0x3C08,
            )
            .unwrap() as usize;
            let rec_insns = disasm.disassemble(
                &recs[0].patched_bytes[(rec_target - cave)..code_end],
                rec_target as u64,
                0,
            );
            let calls: Vec<u64> = rec_insns
                .iter()
                .filter(|i| i.mnemonic == "bl")
                .filter_map(|i| i.detail.as_ref()?.operands.first().map(|o| o.imm as u64))
                .collect();
            assert_eq!(calls, vec![0x18000, 0x19000, cave as u64]);

            // Verify EfiDisplay register write sequence (+0x00, +0x10, +0x14, +0x18, +0x28, +0x1c).
            let str_disps: Vec<i32> = insns
                .iter()
                .take_while(|i| i.mnemonic != "ret")
                .filter(|i| i.mnemonic == "str")
                .filter_map(|i| i.detail.as_ref()?.operands.get(1).map(|o| o.mem.disp))
                .collect();
            assert_eq!(str_disps, vec![0x00, 0x10, 0x14, 0x18, 0x28, 0x1C]);
        }
    }

    #[test]
    fn disabled_efi_display_setting_leaves_buffer_untouched() {
        let raw = build_synthetic_iboot(true);
        let mut buf = Buffer::new(raw.clone());
        let ctx = Context::unrestricted();
        let records = iboot::patch(&mut buf, &ctx, Mode::Llb, &Settings::default()).unwrap();
        assert!(records.is_empty());
        assert_eq!(buf.data, raw);
    }

    #[test]
    fn does_not_overwrite_earlier_boot_args_string_in_cave() {
        let mut buf = Buffer::new(build_synthetic_iboot(true));
        let boot_args = b"serial=3 -v debug=0x2014e %s\0";
        let string_off = 0x20010usize;
        buf.write_bytes(string_off, boot_args).unwrap();

        let base = IBootBase::new(Mode::Ibec);
        let ctx = Context::unrestricted();
        let mut records = Records::new("ibec", &ctx);
        patch(&base, &mut buf, &mut records).unwrap();

        let recs = records.finish();
        assert_eq!(recs.len(), 3);
        assert!(recs[0].file_offset >= string_off + boot_args.len() + 16);
        assert_eq!(
            &buf.data[string_off..string_off + boot_args.len()],
            boot_args
        );
    }
}
