// Golden oracle check for kernel-cfw-paravirt_gpu_task3.
//
// task3 allocates code caves, so its two cave records (.identity_code, .features_code) must land at
// vphone-cli's offsets as well as carry its bytes. In the standard findAll pass the only caves
// allocated before task3 (Group B) are Group A's `paravirt_user_clients` and `aks_unlock_bag`;
// those subsystems are not ported here, so this test pre-writes their bytes from the oracle to
// reproduce the cave-allocation state task3 sees, then runs the drivers subsystem and compares all
// five task3 records byte-for-byte.

use crate::binary::Buffer;
use crate::context::{Context, Gate, Version};
use crate::im4p::IM4P;
use crate::kernel::cfw::drivers;
use crate::oracle::{self, OracleDiff, load_records};
use crate::record::PatchRecord;
use std::path::Path;

const PATCH_ID: &str = "kernel-cfw-paravirt_gpu_task3";

fn pristine(dir: &Path) -> Buffer {
    let path = dir.join("pristine/kernelcache.research.vphone600");
    let bytes = std::fs::read(&path).expect("the pristine kernelcache is readable");
    let payload = IM4P::parse(bytes)
        .expect("the kernelcache is an IM4P")
        .payload()
        .expect("the IM4P payload decompresses");
    Buffer::new(payload)
}

fn catalog_ids(dir: &Path) -> Vec<String> {
    let catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("catalog.json")).unwrap()).unwrap();
    catalog["patches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["identifier"].as_str().unwrap().to_string())
        .collect()
}

/// A gate enabling exactly the declarations that produced records in the oracle run.
fn gate_from_records(dir: &Path, oracle_records: &[PatchRecord]) -> Gate {
    let declared = catalog_ids(dir);
    let enabled: Vec<String> = declared
        .iter()
        .filter(|d| {
            oracle_records
                .iter()
                .any(|r| oracle::covers(d, &r.patch_id))
        })
        .cloned()
        .collect();
    Gate::plan(declared, enabled)
}

/// Pre-write each oracle record whose id is covered by any of `ids` (reproducing its cave/site).
fn replay(buffer: &mut Buffer, oracle_records: &[PatchRecord], ids: &[&str]) {
    for record in oracle_records {
        if ids.iter().any(|id| oracle::covers(id, &record.patch_id)) {
            buffer
                .write_bytes(record.file_offset, &record.patched_bytes)
                .expect("replayed record fits in the image");
        }
    }
}

fn kernelcache(dir: &Path, file: &str) -> Vec<PatchRecord> {
    load_records(&dir.join(file))
        .unwrap()
        .into_iter()
        .filter(|r| r.component == "kernelcache")
        .collect()
}

#[test]
fn matches_standard_26_6_2() {
    let dir = match oracle::oracle_directory() {
        Some(dir) => dir,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping paravirt_gpu_task3 oracle");
            return;
        }
    };
    let expected = kernelcache(&dir, "records-standard-26.6.2.json");
    let gate = gate_from_records(&dir, &expected);
    let ctx = Context {
        gate,
        ios_base: Some(Version::new(26, 6, 2)),
        cloud_os: Some(Version::new(26, 4, 0)),
        product_type: Some("iPhone17,3".to_string()),
        board: Some("vphone600ap".to_string()),
    };

    let mut buffer = pristine(&dir);
    // Group A caves land before task3 (Group B); reproduce them so task3's cave lands where
    // vphone-cli put it.
    replay(
        &mut buffer,
        &expected,
        &[
            "kernel-cfw-paravirt_user_clients",
            "kernel-cfw-aks_unlock_bag",
        ],
    );
    let ours = drivers::patch(&mut buffer, &ctx).expect("drivers subsystem patches");

    let diff = OracleDiff::compare(&expected, &ours).for_patch(PATCH_ID);
    let (matched, differs, missing, extra) = diff.counts();
    eprintln!(
        "paravirt_gpu_task3: {matched} match, {differs} differ, {missing} missing, {extra} extra"
    );
    assert_eq!(matched, 5, "all five task3 records present and matching");
    assert!(
        differs == 0 && missing == 0 && extra == 0,
        "{}",
        diff.report()
    );
}
