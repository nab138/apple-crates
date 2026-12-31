// Ports FirmwarePatcher/IBoot/IBootPatcher.swift: the iBoot-family patcher (iBSS/iBEC/LLB/iBoot),
// which runs the base patches and, for a custom firmware, the CFW patches.
//
// Unlike the single-shape components, an iBoot image comes in three modes (iBSS, iBEC, LLB) that
// share no in-band discriminator, so `patch` takes the mode and the per-image settings the
// pipeline resolves (`IBootPatcher`'s `mode`, `extraBootArgs`, `displayScale`, and whether the
// custom-firmware extension runs).

pub mod base;
pub mod cfw;
pub mod efi_display;

pub use base::{BOOT_ARGS, IBootBase, Mode};

use crate::binary::Buffer;
use crate::component::{Patches, Records};
use crate::context::Context;

/// The per-image settings the pipeline resolves for an iBoot patch, upstream's `IBootPatcher`
/// properties plus whether the custom-firmware extension runs.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Run the custom-firmware extension (the iBSS boot-nonce skip). Set for the jb/exp variants.
    pub custom_firmware: bool,
    /// Extra boot-args token(s) inserted before the trailing `%s` (iBEC/LLB).
    pub extra_boot_args: String,
    /// The `/chosen/display-scale` LLB writes for an iPad guest whose scale is not 3.
    pub display_scale: Option<u16>,
    /// Expose LLB/iBEC's linear VRAM framebuffer via apple-gfx-mmio's EfiDisplay registers.
    pub efi_display: bool,
}

/// Patch an iBoot-family image of `mode`: the base patches, then, for a custom firmware, the
/// iBSS boot-nonce skip.
pub fn patch(buffer: &mut Buffer, context: &Context, mode: Mode, settings: &Settings) -> Patches {
    let mut base = IBootBase::new(mode);
    base.extra_boot_args = settings.extra_boot_args.clone();
    base.display_scale = settings.display_scale;
    base.efi_display = settings.efi_display;

    let mut records = Records::new(mode.component(), context);
    base.run(buffer, &mut records)?;
    if settings.custom_firmware && mode == Mode::Ibss {
        cfw::patch_skip_generate_nonce(buffer, &mut records)?;
    }
    Ok(records.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Gate;
    use crate::im4p::IM4P;
    use crate::oracle::{OracleDiff, load_records, oracle_directory};
    use std::path::Path;

    /// The standard preset's gate, built from the oracle catalog (every declared patch, with the
    /// enabled ones on).
    fn standard_gate(oracle: &Path) -> Gate {
        let catalog: serde_json::Value =
            serde_json::from_slice(&std::fs::read(oracle.join("catalog.json")).unwrap()).unwrap();
        let patches = catalog["patches"].as_array().unwrap();
        let identifier =
            |patch: &serde_json::Value| patch["identifier"].as_str().unwrap().to_string();
        Gate::plan(
            patches.iter().map(identifier),
            patches
                .iter()
                .filter(|patch| patch["enabled"].as_bool() == Some(true))
                .map(identifier),
        )
    }

    fn payload(path: &Path) -> Vec<u8> {
        let bytes = std::fs::read(path).expect("the pristine image should be readable");
        IM4P::parse(bytes)
            .expect("the image is an IM4P")
            .payload()
            .expect("the payload decodes")
    }

    /// Patch one mode's pristine image under the standard gate and compare every record of its
    /// component against vphone-cli's. The standard preset is the jb variant, so iBSS also runs
    /// the boot-nonce skip; iBEC/LLB are base only. The guest is a phone (iPhone17,3), so there
    /// is no display-scale record and no extra boot-args.
    fn run_mode(oracle: &Path, mode: Mode, relative: &str, settings: Settings) {
        let context = Context {
            gate: standard_gate(oracle),
            ..Context::unrestricted()
        };
        let mut buffer = Buffer::new(payload(&oracle.join(relative)));
        let ours = patch(&mut buffer, &context, mode, &settings).unwrap();

        let expected: Vec<_> = load_records(&oracle.join("records-standard-26.6.2.json"))
            .unwrap()
            .into_iter()
            .filter(|record| record.component == mode.component())
            .collect();

        let diff = OracleDiff::compare(&expected, &ours);
        assert!(
            diff.is_match(),
            "{} records:\n{}",
            mode.component(),
            diff.report()
        );
    }

    #[test]
    fn matches_vphone_cli_on_iphone17_3() {
        let oracle = match oracle_directory() {
            Some(oracle) => oracle,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping the iBoot oracle");
                return;
            }
        };
        run_mode(
            &oracle,
            Mode::Ibss,
            "pristine/Firmware/dfu/iBSS.vresearch101.RELEASE.im4p",
            Settings {
                custom_firmware: true,
                ..Settings::default()
            },
        );
        run_mode(
            &oracle,
            Mode::Ibec,
            "pristine/Firmware/dfu/iBEC.vresearch101.RELEASE.im4p",
            Settings::default(),
        );
        run_mode(
            &oracle,
            Mode::Llb,
            "pristine/Firmware/all_flash/LLB.vresearch101.RELEASE.im4p",
            Settings::default(),
        );
    }
}
