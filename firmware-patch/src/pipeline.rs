// Ports FirmwarePatcher/Pipeline/FirmwarePipeline.swift (+ Components / Discovery / Originals): the
// "fw patch" orchestrator. It discovers a restore tree's components, keeps each one's pristine copy
// aside in `FirmwareOriginals/` and patches that, so a re-run reproduces the same files, then loads,
// unwraps, patches, re-wraps and writes back each component in upstream's order, collecting every
// record.
//
// Upstream resolves a preset into a plan here; this port takes the already-resolved `Context` (gate +
// iOS/cloudOS versions + guest board), so the plan machinery stays out of the crate. A component
// whose port is unfinished is reported per-component and does not abort the run.

use crate::binary::Buffer;
use crate::component::{PatchError, Patches};
use crate::context::{Context, Version};
use crate::device_tree::{self, DeviceTreePatcher, GuestDevice, TreeRole};
use crate::iboot::{self, Mode, Settings};
use crate::manifest;
use crate::record::PatchRecord;
use crate::{im4p, kernel, txm};
use std::path::{Path, PathBuf};

/// The internal patcher selection, as `FirmwarePipeline.Variant`: `regular`/`dev` run base patchers
/// only; `jb`/`exp` run the custom-firmware patchers (the public CFW firmware is `jb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Regular,
    Dev,
    Jb,
    Exp,
}

impl Variant {
    fn is_custom_firmware(self) -> bool {
        matches!(self, Variant::Jb | Variant::Exp)
    }
}

/// One `fw patch` run: the VM directory, the resolved plan (as a `Context`), and the guest.
pub struct Pipeline<'a> {
    /// The VM bundle directory: it holds the `*_Restore` tree and the `FirmwareOriginals/` stash.
    pub vm_directory: &'a Path,
    /// The resolved plan: the gate, and the iOS base and cloudOS versions.
    pub context: &'a Context,
    pub variant: Variant,
    pub guest: GuestDevice,
    /// The LLB `/chosen/display-scale` for an iPad guest whose scale is not 3; `None` for a phone.
    pub display_scale: Option<u16>,
    /// Expose LLB/iBEC's linear VRAM framebuffer via apple-gfx-mmio's EfiDisplay registers.
    pub efi_display: bool,
    /// Write each patched image back into the restore tree (a real `fw patch`). Off for a
    /// records-only run, which reads the pristine inputs and writes nothing.
    pub write_back: bool,
}

/// What a component's patch produced, reported alongside its records so an unfinished port is visible.
#[derive(Debug, Clone)]
pub struct ComponentOutcome {
    pub name: String,
    /// `Ok(record count)`, or the reason the component was skipped (`NotPorted`, a missing file).
    pub result: std::result::Result<usize, String>,
}

/// Every record the run wrote, plus a per-component outcome for diagnostics.
pub struct RunReport {
    pub records: Vec<PatchRecord>,
    pub components: Vec<ComponentOutcome>,
}

/// Run the whole pipeline, returning the records in upstream's component order. A component whose
/// port is unfinished, or whose file is absent, is skipped and noted, not fatal — see [`run_report`].
pub fn run(pipeline: &Pipeline) -> Patches {
    Ok(run_report(pipeline)?.records)
}

/// The full run with its per-component outcomes.
pub fn run_report(pipeline: &Pipeline) -> std::result::Result<RunReport, PatchError> {
    let restore_dir = manifest::find_restore_directory(pipeline.vm_directory)
        .map_err(|error| message(error.to_string()))?;
    let mut run = Run {
        pipeline,
        restore_dir,
        records: Vec::new(),
        components: Vec::new(),
    };
    run.patch_all()?;
    Ok(RunReport {
        records: run.records,
        components: run.components,
    })
}

struct Run<'a> {
    pipeline: &'a Pipeline<'a>,
    restore_dir: PathBuf,
    records: Vec<PatchRecord>,
    components: Vec<ComponentOutcome>,
}

impl Run<'_> {
    fn context(&self) -> &Context {
        self.pipeline.context
    }

    fn ios_major(&self) -> Option<u32> {
        self.context().ios_major()
    }

    fn cloud_os(&self) -> Option<Version> {
        self.context().cloud_os
    }

    /// Whether the restore tree boots the research board's device tree (`researchBoardStandsIn`).
    fn research_board_stands_in(&self) -> bool {
        manifest::manifest_component_path("RestoreDeviceTree", &self.restore_dir)
            .map(|path| path.contains(".vresearch101"))
            .unwrap_or(false)
    }

    fn has_guest_tree(&self) -> bool {
        self.pipeline.guest.presents_board()
            && self
                .restore_dir
                .join(manifest::GUEST_DEVICE_TREE_PATH)
                .exists()
    }

    fn patch_all(&mut self) -> std::result::Result<(), PatchError> {
        let variant = self.pipeline.variant;
        let custom_firmware = variant.is_custom_firmware();
        let extra_boot_args = self.extra_boot_arguments();

        // 1. AVPBooter — Apple's ROM in the VM root. A machine booting OpenAVB has none to patch.
        if let Some(rom) = self.apple_rom() {
            self.run_raw("AVPBooter", &rom, crate::avpbooter::patch);
        }

        // 2. iBSS — base, then (jb/exp) the boot-nonce skip extension.
        self.run_iboot(
            "iBSS",
            "Firmware/dfu/iBSS.vresearch101.RELEASE.im4p",
            Mode::Ibss,
            Settings {
                custom_firmware,
                ..Settings::default()
            },
        );
        // 3. iBEC
        let efi_display = self.pipeline.efi_display;
        self.run_iboot(
            "iBEC",
            "Firmware/dfu/iBEC.vresearch101.RELEASE.im4p",
            Mode::Ibec,
            Settings {
                extra_boot_args: extra_boot_args.clone(),
                efi_display,
                ..Settings::default()
            },
        );
        // 4. LLB
        self.run_iboot(
            "LLB",
            "Firmware/all_flash/LLB.vresearch101.RELEASE.im4p",
            Mode::Llb,
            Settings {
                extra_boot_args,
                display_scale: if self.has_guest_tree() {
                    self.pipeline.display_scale
                } else {
                    None
                },
                efi_display,
                ..Settings::default()
            },
        );

        // 5. TXM — dev/jb/exp use the dev patcher (entitlements, debugger, dev-mode).
        let txm_patch: fn(&mut Buffer, &Context) -> Patches = match variant {
            Variant::Regular => txm::base::patch,
            Variant::Dev | Variant::Jb | Variant::Exp => txm::patch,
        };
        self.run_component("TXM", "Firmware/txm.iphoneos.research.im4p", txm_patch);

        // 5b. SPTM — cloudOS 18 only.
        if self.cloud_os().map(|version| version.major) == Some(18)
            && let Ok(path) = manifest::manifest_component_path(
                "Ap,RestoreSecurePageTableMonitor",
                &self.restore_dir,
            )
        {
            self.run_component("sptm", &path, crate::sptm::patch);
        }

        // 6. Restore ramdisk and trust cache (iOS 27 APFS seal) — not exercised by the standard
        //    preset (iPhone base, or a SHA-256 SystemVolume hash). The seal porter owns the pair;
        //    this run reports them as unported rather than guessing.
        if self.seal_applies() {
            self.note_unported(
                "RestoreRamDisk",
                "the iOS 27 APFS seal is not driven by the pipeline",
            );
            self.note_unported(
                "RestoreTrustCache",
                "the iOS 27 APFS seal is not driven by the pipeline",
            );
        }

        // 7. kernelcache — base, CFW and (gated) experimental patches.
        let kernel_path = manifest::manifest_component_path("KernelCache", &self.restore_dir)
            .unwrap_or_else(|_| "kernelcache.research.vphone600".to_string());
        let kernel_patch: fn(&mut Buffer, &Context) -> Patches = match variant {
            Variant::Regular | Variant::Dev => kernel::base::patch,
            Variant::Jb | Variant::Exp => kernel::patch,
        };
        self.run_component("kernelcache", &kernel_path, kernel_patch);

        // 8. DeviceTree — the shared/restore tree, then the board's installed tree when present.
        self.run_device_trees();

        // 8c. SEP — the research board's, on a cloudOS without vphone600 components.
        if self.research_board_stands_in()
            && let Ok(path) = manifest::manifest_component_path("RestoreSEP", &self.restore_dir)
        {
            self.run_component("sep", &path, crate::sep::patch);
        }

        // 9/10. Filesystem and Manifest (restore-image preset) are off in the standard preset; the
        //       digest rehash is driven by `manifest::patch_with_dir` when a caller enables it.
        Ok(())
    }

    /// The `if_attach_nx` / `ool_port_array_enforced` token the iBEC/LLB boot-args carry
    /// (`FirmwarePipeline.extraBootArguments`); empty for the iOS-26 iPhone base the oracle uses.
    fn extra_boot_arguments(&self) -> String {
        if matches!(self.ios_major(), Some(16..=18)) {
            return "if_attach_nx=0x3".to_string();
        }
        let tested = Version::new(26, 4, 0);
        if self.pipeline.guest.family == device_tree::Family::Vision
            && self.context().ios_base == Some(tested)
            && self.cloud_os() == Some(tested)
        {
            return "ool_port_array_enforced=0".to_string();
        }
        String::new()
    }

    /// Whether the iOS 27 seal pair is selected (`FirmwarePipeline` seal gate). The SystemVolume
    /// hash-type refinement needs the restore tree, which this records-only port does not reach.
    fn seal_applies(&self) -> bool {
        self.ios_major() == Some(27)
            && self.cloud_os() == Some(Version::new(26, 4, 0))
            && self
                .context()
                .is_enabled("restoreramdisk-boot-apfs_sha3_hash")
    }

    /// The Apple ROM to patch: an `AVPBooter*.bin` in the VM root, unless the machine boots OpenAVB.
    fn apple_rom(&self) -> Option<PathBuf> {
        if self.pipeline.vm_directory.join("OpenAVB.bin").exists() {
            return None;
        }
        std::fs::read_dir(self.pipeline.vm_directory)
            .ok()?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("AVPBooter") && name.ends_with(".bin"))
            })
            .min()
    }

    // MARK: - Component drivers

    /// A raw-image component (the ROM): patched bytes with no IM4P wrapper.
    fn run_raw(&mut self, name: &str, file: &Path, patch: fn(&mut Buffer, &Context) -> Patches) {
        let outcome = self.try_component(name, file, |payload| {
            let mut buffer = Buffer::new(payload);
            let records = patch(&mut buffer, self.pipeline.context)?;
            Ok((buffer.data, records))
        });
        self.record_outcome(name, outcome);
    }

    /// A Mach-O/image component carried in an IM4P (TXM, kernelcache): unwrap, patch, re-wrap.
    fn run_component(
        &mut self,
        name: &str,
        relative: &str,
        patch: fn(&mut Buffer, &Context) -> Patches,
    ) {
        let file = self.restore_dir.join(relative);
        let outcome = self.try_component(name, &file, |payload| {
            let mut buffer = Buffer::new(payload);
            let records = patch(&mut buffer, self.pipeline.context)?;
            Ok((buffer.data, records))
        });
        self.record_outcome(name, outcome);
    }

    /// An iBoot-family component, with its mode and per-image settings.
    fn run_iboot(&mut self, name: &str, relative: &str, mode: Mode, settings: Settings) {
        let file = self.restore_dir.join(relative);
        let outcome = self.try_component(name, &file, |payload| {
            let mut buffer = Buffer::new(payload);
            let records = iboot::patch(&mut buffer, self.pipeline.context, mode, &settings)?;
            Ok((buffer.data, records))
        });
        self.record_outcome(name, outcome);
    }

    /// The device tree(s): the restore/shared tree, and the board's installed tree when present.
    fn run_device_trees(&mut self) {
        let converts_research_board = self.research_board_stands_in();
        let include_identity = self.pipeline.variant.is_custom_firmware();
        let has_guest_tree = self.has_guest_tree();

        // The restore (or shared) device tree. No board source, no DriverKit on a restore tree.
        let restore_path =
            manifest::manifest_component_path("RestoreDeviceTree", &self.restore_dir)
                .unwrap_or_else(|_| "Firmware/all_flash/DeviceTree.vphone600ap.im4p".to_string());
        let restore_file = self.restore_dir.join(&restore_path);
        let role = if has_guest_tree {
            TreeRole::Restore
        } else {
            TreeRole::Shared
        };
        let device = self.pipeline.guest.clone();
        let context = self.pipeline.context;
        let outcome = self.try_component("DeviceTree", &restore_file, |payload| {
            let patcher = DeviceTreePatcher {
                context,
                include_identity_patches: include_identity,
                device: device.clone(),
                role,
                source_tree: None,
                converts_research_board,
            };
            let patched = patcher
                .patch(&payload)
                .map_err(|error| message(error.to_string()))?;
            Ok((patched.data, patched.records))
        });
        self.record_outcome("DeviceTree", outcome);

        // The board's installed tree, which carries the board identity through restore.
        if !has_guest_tree {
            return;
        }
        let board_relative = self.pipeline.guest.board_device_tree_path();
        let board_tree = match self.read_pristine(&self.restore_dir.join(&board_relative)) {
            Ok(bytes) => im4p::load(bytes).map(|loaded| loaded.payload),
            Err(error) => {
                self.record_outcome(
                    "GuestDeviceTree",
                    Err(format!(
                        "the board tree {board_relative} is unavailable: {error}"
                    )),
                );
                return;
            }
        };
        let board_payload = match board_tree {
            Ok(payload) => payload,
            Err(error) => {
                self.record_outcome(
                    "GuestDeviceTree",
                    Err(format!(
                        "the board tree {board_relative} is not an IM4P: {error}"
                    )),
                );
                return;
            }
        };
        let guest_file = self.restore_dir.join(manifest::GUEST_DEVICE_TREE_PATH);
        let device = self.pipeline.guest.clone();
        let outcome = self.try_component("GuestDeviceTree", &guest_file, |payload| {
            let patcher = DeviceTreePatcher {
                context,
                include_identity_patches: include_identity,
                device: device.clone(),
                role: TreeRole::Installed,
                source_tree: Some(&board_payload),
                converts_research_board,
            };
            let patched = patcher
                .patch(&payload)
                .map_err(|error| message(error.to_string()))?;
            Ok((patched.data, patched.records))
        });
        self.record_outcome("GuestDeviceTree", outcome);
    }

    /// Load a component's pristine IM4P payload, run `patch`, re-wrap into its container, and (when
    /// `write_back`) save it. Returns the records, or a per-component skip reason.
    fn try_component(
        &self,
        _name: &str,
        file: &Path,
        patch: impl FnOnce(Vec<u8>) -> std::result::Result<(Vec<u8>, Vec<PatchRecord>), PatchError>,
    ) -> std::result::Result<Vec<PatchRecord>, String> {
        let raw = self
            .read_pristine(file)
            .map_err(|error| error.to_string())?;
        let loaded = im4p::load(raw).map_err(|error| error.to_string())?;
        let (patched, records) = match patch(loaded.payload) {
            Ok(result) => result,
            Err(PatchError::NotPorted { component, unit }) => {
                return Err(format!("{component}: {unit} is not ported yet"));
            }
            Err(error) => return Err(error.to_string()),
        };
        if self.pipeline.write_back && !records.is_empty() {
            let rewrapped =
                im4p::save(&patched, loaded.im4p.as_ref()).map_err(|error| error.to_string())?;
            std::fs::write(file, rewrapped).map_err(|error| error.to_string())?;
        }
        Ok(records)
    }

    /// The pristine bytes of `file`: the copy kept in `FirmwareOriginals/`, or, when `write_back`
    /// and none is kept, the live file after stashing a copy. Read-only runs never write a stash.
    fn read_pristine(&self, file: &Path) -> std::io::Result<Vec<u8>> {
        if let Some(stash) = self.original_url(file) {
            if stash.exists() {
                return std::fs::read(stash);
            }
            if self.pipeline.write_back && file.exists() {
                if let Some(parent) = stash.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(file, &stash)?;
                return std::fs::read(&stash);
            }
        }
        std::fs::read(file)
    }

    /// Where `file`'s untouched bytes belong: the same relative path, re-rooted under
    /// `FirmwareOriginals/` (`FirmwarePipelineOriginals.originalURL`). `None` outside the VM tree.
    fn original_url(&self, file: &Path) -> Option<PathBuf> {
        let root = self.pipeline.vm_directory;
        let relative = file.strip_prefix(root).ok()?;
        let first = relative.components().next()?;
        if first.as_os_str() == "FirmwareOriginals" {
            return None;
        }
        Some(root.join("FirmwareOriginals").join(relative))
    }

    fn record_outcome(
        &mut self,
        name: &str,
        outcome: std::result::Result<Vec<PatchRecord>, String>,
    ) {
        match outcome {
            Ok(records) => {
                self.components.push(ComponentOutcome {
                    name: name.to_string(),
                    result: Ok(records.len()),
                });
                self.records.extend(records);
            }
            Err(reason) => {
                log::warn!("{name}: {reason}");
                self.components.push(ComponentOutcome {
                    name: name.to_string(),
                    result: Err(reason),
                });
            }
        }
    }

    fn note_unported(&mut self, name: &str, reason: &str) {
        self.components.push(ComponentOutcome {
            name: name.to_string(),
            result: Err(reason.to_string()),
        });
    }
}

fn message(text: String) -> PatchError {
    PatchError::Message {
        component: "pipeline",
        message: text,
    }
}

// vvv Oracle: the whole standard preset against vphone-cli's `fw patch` vvv

#[cfg(test)]
mod tests;
