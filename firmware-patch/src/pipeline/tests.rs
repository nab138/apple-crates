// Oracle test: run the whole standard preset over vphone-cli's prepared VM and compare every
// component's records with `records-standard-26.6.2.json`.

use super::*;
use crate::context::{Context, Gate, Version};
use crate::oracle::{OracleDiff, load_records, oracle_directory};
use crate::record::PatchRecord;
use std::collections::BTreeMap;
use std::path::Path;

/// The standard preset's gate, from `fw patches --json`.
fn standard_gate(oracle: &Path) -> Gate {
    let catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(oracle.join("catalog.json")).unwrap()).unwrap();
    let patches = catalog["patches"].as_array().unwrap();
    let identifier = |patch: &serde_json::Value| patch["identifier"].as_str().unwrap().to_string();
    Gate::plan(
        patches.iter().map(identifier),
        patches
            .iter()
            .filter(|patch| patch["enabled"].as_bool() == Some(true))
            .map(identifier),
    )
}

fn standard_context(oracle: &Path) -> Context {
    Context {
        gate: standard_gate(oracle),
        ios_base: Some(Version::new(26, 6, 2)),
        cloud_os: Some(Version::new(26, 4, 0)),
        product_type: Some("iPhone17,3".to_string()),
        board: Some("vphone600ap".to_string()),
    }
}

/// Compare the records of one component in file order, returning the human differences.
fn compare_in_order(
    component: &str,
    expected: &[PatchRecord],
    actual: &[PatchRecord],
) -> Vec<String> {
    let want: Vec<&PatchRecord> = expected
        .iter()
        .filter(|r| r.component == component)
        .collect();
    let have: Vec<&PatchRecord> = actual.iter().filter(|r| r.component == component).collect();
    let mut problems = Vec::new();
    if want.len() != have.len() {
        problems.push(format!(
            "{component}: {} records, expected {}",
            have.len(),
            want.len()
        ));
    }
    for (index, (want, have)) in want.iter().zip(&have).enumerate() {
        if want.patch_id != have.patch_id
            || want.file_offset != have.file_offset
            || want.original_bytes != have.original_bytes
            || want.patched_bytes != have.patched_bytes
        {
            problems.push(format!(
                "{component} record {index}: expected {} @ {:#x}, got {} @ {:#x}",
                want.patch_id, want.file_offset, have.patch_id, have.file_offset
            ));
        }
    }
    problems
}

/// The oracle comparison for a component, keyed by (patchID, fileOffset).
fn diff_for(component: &str, expected: &[PatchRecord], actual: &[PatchRecord]) -> OracleDiff {
    let want: Vec<PatchRecord> = expected
        .iter()
        .filter(|r| r.component == component)
        .cloned()
        .collect();
    let have: Vec<PatchRecord> = actual
        .iter()
        .filter(|r| r.component == component)
        .cloned()
        .collect();
    OracleDiff::compare(&want, &have)
}

#[test]
fn matches_vphone_cli_standard_preset() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE is not set: skipping the pipeline oracle");
            return;
        }
    };
    let vm = oracle.join("vm");
    if !vm.exists() {
        eprintln!("no prepared vm in the oracle: skipping the pipeline oracle");
        return;
    }
    let context = standard_context(&oracle);
    let pipeline = Pipeline {
        vm_directory: &vm,
        context: &context,
        variant: Variant::Jb,
        guest: GuestDevice::iphone17_3(),
        display_scale: None,
        efi_display: false,
        // Read-only: the records come from the pristine FirmwareOriginals, nothing is written.
        write_back: false,
    };
    let report = run_report(&pipeline).expect("the pipeline runs");
    let expected = load_records(&oracle.join("records-standard-26.6.2.json")).unwrap();

    let mut counts: BTreeMap<String, (usize, usize, usize, usize)> = BTreeMap::new();
    for component in ["ibss", "ibec", "llb", "txm", "kernelcache", "devicetree"] {
        counts.insert(
            component.to_string(),
            diff_for(component, &expected, &report.records).counts(),
        );
    }
    for (component, (m, d, mi, e)) in &counts {
        eprintln!("{component}: {m} match, {d} differ, {mi} missing, {e} extra");
    }
    for outcome in &report.components {
        eprintln!("component {}: {:?}", outcome.name, outcome.result);
    }

    // All six ported components must match byte-for-byte, in order.
    for component in ["ibss", "ibec", "llb", "txm", "kernelcache", "devicetree"] {
        let problems = compare_in_order(component, &expected, &report.records);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        let (_, differ, missing, extra) = counts[component];
        assert_eq!(
            (differ, missing, extra),
            (0, 0, 0),
            "{component} is not a clean match"
        );
    }
}

/// The real write-back run over a reflinked copy of the VM, confirming the pipeline also writes each
/// patched IM4P back into the restore tree. Gated on `FIRMWARE_PATCH_ORACLE_RW` so it never mutates a
/// copy by accident; it reflinks the VM into a work directory and deletes it afterwards.
#[test]
fn writes_back_on_a_reflinked_copy() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => return,
    };
    if std::env::var_os("FIRMWARE_PATCH_ORACLE_RW").is_none() {
        eprintln!("FIRMWARE_PATCH_ORACLE_RW is not set: skipping the write-back pipeline run");
        return;
    }
    // On the oracle's own (btrfs) volume, so `cp --reflink=always` shares extents and costs no space.
    let work = oracle
        .parent()
        .unwrap_or(&oracle)
        .join(format!(".fp-pipeline-rw-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let vm = work.join("vm");
    let status = std::process::Command::new("cp")
        .args(["-a", "--reflink=always"])
        .arg(oracle.join("vm"))
        .arg(&vm)
        .status()
        .expect("cp the VM");
    assert!(status.success(), "could not reflink the VM");

    let context = standard_context(&oracle);
    let pipeline = Pipeline {
        vm_directory: &vm,
        context: &context,
        variant: Variant::Jb,
        guest: GuestDevice::iphone17_3(),
        display_scale: None,
        efi_display: false,
        write_back: true,
    };
    let report = run_report(&pipeline).expect("the write-back pipeline runs");
    let expected = load_records(&oracle.join("records-standard-26.6.2.json")).unwrap();
    for component in ["ibss", "ibec", "llb", "txm", "devicetree"] {
        let problems = compare_in_order(component, &expected, &report.records);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
    // The patched images were written back into the restore tree (iBSS as the sample).
    let restore = manifest::find_restore_directory(&vm).unwrap();
    let ibss = restore.join("Firmware/dfu/iBSS.vresearch101.RELEASE.im4p");
    let pristine = vm
        .join("FirmwareOriginals")
        .join(ibss.strip_prefix(&vm).unwrap());
    assert_ne!(
        std::fs::read(&ibss).unwrap(),
        std::fs::read(&pristine).unwrap(),
        "the patched iBSS should differ from its pristine original"
    );
    let _ = std::fs::remove_dir_all(&work);
}
