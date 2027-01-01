// Ports FirmwarePatcher/TXM/TXMPatcher.swift and TXMDevPatcher.swift: the Trusted Execution
// Monitor patcher entry.
//
// The pipeline patches the TXM with the dev patcher for every non-regular variant (dev/jb/exp), so
// this entry runs TXMDevPatcher's `findAll`: the trust-cache bypass (native executable-remap form
// when enabled, else the fabricated-hit form) followed by the selector-24, get-task-allow,
// selector-42|29, debugger-entitlement and developer-mode patches, with the opt-in pre-check
// force-admit. The gate turns each record on or off; a disabled patch emits nothing. The plain base
// patcher (`base::patch`) is the regular-variant counterpart.

pub mod base;
pub mod dev;
pub mod executable_remap;
pub mod missing_profile;
pub mod restore;

pub use restore::{build_label, patch_restore_precheck, validate_native_precheck};

use crate::binary::Buffer;
use crate::component::{Patches, Records};
use crate::context::Context;

/// Patch a TXM image, as the pipeline's dev/jb/exp variants do.
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let disasm = base::disassembler()?;
    let mut records = Records::new(base::COMPONENT, context);

    // The pre-check force-admit and native classification are mutually exclusive: precheck passes
    // the selector-24 walk before classification runs, so executable_remap would be dead code
    // behind it. When both are selected, precheck wins and executable_remap is not emitted.
    let precheck_enabled = context.is_enabled("txm-exp-precheck_admission");
    if context.is_enabled("txm-cfw-executable_remap") && !precheck_enabled {
        executable_remap::patch_executable_remap(&mut records, buffer, &disasm, context)?;
    } else {
        base::patch_trustcache_bypass(&mut records, buffer, &disasm, false)?;
    }

    if precheck_enabled {
        dev::patch_precheck_force_pass(&mut records, buffer, &disasm);
    }
    dev::patch_selector24_force_pass(&mut records, buffer, &disasm);
    dev::patch_get_task_allow(&mut records, buffer, &disasm);
    dev::patch_selector42_29(&mut records, buffer, &disasm);
    dev::patch_debugger_entitlement(&mut records, buffer, &disasm);
    dev::patch_developer_mode_bypass(&mut records, buffer, &disasm);

    Ok(records.finish())
}

// vvv Oracle: vphone-cli 2.17.1's `fw patch` over Apple's own TXM vvv

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Gate;
    use crate::im4p::IM4P;
    use crate::oracle::{OracleDiff, load_records, oracle_directory};
    use std::path::Path;

    /// The standard preset's gate, from `fw patches --json`.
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

    #[test]
    fn matches_vphone_cli_on_iphone17_3() {
        let oracle = match oracle_directory() {
            Some(oracle) => oracle,
            None => {
                eprintln!("FIRMWARE_PATCH_ORACLE is not set: skipping the TXM oracle");
                return;
            }
        };
        let image =
            std::fs::read(oracle.join("pristine/Firmware/txm.iphoneos.research.im4p")).unwrap();
        let payload = IM4P::parse(image).unwrap().payload().unwrap();
        let context = Context {
            gate: standard_gate(&oracle),
            ..Context::unrestricted()
        };
        let mut buffer = Buffer::new(payload);
        let records = patch(&mut buffer, &context).unwrap();

        let expected: Vec<_> = load_records(&oracle.join("records-standard-26.6.2.json"))
            .unwrap()
            .into_iter()
            .filter(|record| record.component == base::COMPONENT)
            .collect();
        let diff = OracleDiff::compare(&expected, &records);
        eprintln!("txm oracle: {}", diff.report());
        assert!(diff.is_match(), "{}", diff.report());
    }
}
