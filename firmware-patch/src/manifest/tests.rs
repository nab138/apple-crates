// Golden tests for the hybrid manifest writer against vphone-cli's own `fw manifest` outputs,
// kept under `work-manifest-pipeline/` in the oracle directory.

use super::*;
use crate::device_tree::GuestDevice;
use crate::oracle::oracle_directory;
use std::path::Path;

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Rebuild the pre-generate iPhone tree (the merged Firmware with the source iPhone plists) in a work
/// directory, run `generate`, and return whether its BuildManifest and Restore match the oracle's.
fn reproduces(oracle: &Path, case: &str, ios_src: &str, work: &Path) -> bool {
    let iphone_oracle = oracle.join(format!("work-manifest-pipeline/oracle/{case}/iphone"));
    let cloud = oracle.join(format!("work-manifest-pipeline/oracle/{case}/cloud"));
    let source = oracle.join(format!("work-manifest-pipeline/src/{ios_src}"));
    if !iphone_oracle.exists() || !cloud.exists() || !source.exists() {
        return false;
    }
    let tree = work.join(format!("{case}-{ios_src}"));
    let _ = std::fs::remove_dir_all(&tree);
    // The post-generate iPhone tree carries the merged Firmware; its plists stand in for the merge.
    copy_dir(&iphone_oracle, &tree);
    std::fs::copy(
        source.join("BuildManifest.plist"),
        tree.join("BuildManifest.plist"),
    )
    .unwrap();
    std::fs::copy(source.join("Restore.plist"), tree.join("Restore.plist")).unwrap();

    if generate(&tree, &cloud, &GuestDevice::iphone17_3()).is_err() {
        return false;
    }
    let build_ok = std::fs::read(tree.join("BuildManifest.plist")).unwrap()
        == std::fs::read(iphone_oracle.join("BuildManifest.plist")).unwrap();
    let restore_ok = std::fs::read(tree.join("Restore.plist")).unwrap()
        == std::fs::read(iphone_oracle.join("Restore.plist")).unwrap();
    build_ok && restore_ok
}

#[test]
fn generates_the_hybrid_manifest_like_vphone_cli() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE is not set: skipping the manifest oracle");
            return;
        }
    };
    if !oracle.join("work-manifest-pipeline").exists() {
        eprintln!("no work-manifest-pipeline in the oracle: skipping");
        return;
    }
    let work = std::env::temp_dir().join(format!("fp-manifest-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();

    // The two 26.4 cases (a, c) are iPhone17,3 over cloudOS 26.4, one from each iOS 26.x source.
    // b is iPhone18,1 over 27.2, which this crate has no GuestDevice for, so it is left to the
    // pipeline port rather than tested here.
    for case in ["a", "c"] {
        let matched = ["ios265", "ios266"]
            .iter()
            .any(|ios| reproduces(&oracle, case, ios, &work));
        assert!(
            matched,
            "neither iOS 26.x source reproduces vphone-cli's manifest for case {case}"
        );
    }
    let _ = std::fs::remove_dir_all(&work);
}
