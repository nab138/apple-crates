// Oracle checks for the kernel custom-firmware patches owned by the kernel-cfw-b task:
// process, memory, drivers (and the iOS-27 process patches). The sibling subsystems
// (code_signing, sandbox, keystore, storage, frida) stay NotPorted here; their cave records are
// replayed from the oracle only to reproduce the code-cave allocation state my cave patches see.
//
// vphone-cli allocates code caves in one `findAll` pass across every subsystem, so a cave patch's
// file offset depends on which caves were allocated before it. The aggregator runs subsystems in a
// fixed order instead, so to compare a cave patch against vphone-cli's bytes *and* offset this test
// reproduces the `findAll` cave sequence: it pre-writes each preceding cave's bytes (from the
// oracle) and runs the owning subsystem patches in `findAll` order.

use crate::binary::Buffer;
use crate::context::{Context, Gate, Version};
use crate::im4p::IM4P;
use crate::kernel::cfw::{drivers, memory, process};
use crate::oracle::{self, OracleDiff, load_records};
use crate::record::PatchRecord;
use std::path::Path;

/// The declared identifiers this task owns, across its four subsystems.
const MINE: &[&str] = &[
    "kernel-boot-task_conversion_eval",
    "kernel-cfw-proc_pidinfo",
    "kernel-boot-spawn_validate_persona",
    "kernel-cfw-task_for_pid",
    "kernel-boot-thid_should_crash",
    "kernel-boot-kcall10",
    "kernel-boot-syscallmask",
    "kernel-boot-arm64e_x1",
    "kernel-boot-cssc_emulation",
    "kernel-boot-port_to_map",
    "kernel-boot-shared_region_map",
    "kernel-boot-shared_region_size",
    "kernel-boot-vm_fault_enter_prepare",
    "kernel-boot-vm_map_protect",
    "kernel-exp-tv_tpro_pagers",
    "kernel-cfw-nvram_verify_permission",
    "kernel-cfw-display_promotion",
    "kernel-cfw-paravirt_gpu_task3",
    "kernel-cfw-paravirt_gles_renderer",
    "kernel-boot-iomfb_swapend",
];

fn pristine(dir: &Path) -> Buffer {
    let path = dir.join("pristine/kernelcache.research.vphone600");
    let bytes = std::fs::read(&path).expect("the pristine kernelcache is readable");
    let payload = IM4P::parse(bytes)
        .expect("the kernelcache is an IM4P")
        .payload()
        .expect("the IM4P payload decompresses");
    Buffer::new(payload)
}

/// Every declared patch id in the catalog, for the gate's `covers` resolution.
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

/// A gate that enables exactly the declarations that produced records in `oracle_records`. This
/// reproduces whichever apply-flags the run used (a `patch-component` run has no preset), so my
/// subsystems emit the same set vphone-cli did.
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

/// Replay the oracle's bytes for the records whose patch id is covered by any of `ids`, writing
/// each `patched_bytes` at its `file_offset` — reproducing those caves/sites in `buffer.data`.
fn replay(buffer: &mut Buffer, oracle_records: &[PatchRecord], ids: &[&str]) {
    for record in oracle_records {
        if ids.iter().any(|id| oracle::covers(id, &record.patch_id)) {
            buffer
                .write_bytes(record.file_offset, &record.patched_bytes)
                .expect("replayed record fits in the image");
        }
    }
}

fn context(gate: Gate, ios: Version, cloud: Version) -> Context {
    Context {
        gate,
        ios_base: Some(ios),
        cloud_os: Some(cloud),
        product_type: Some("iPhone17,3".to_string()),
        board: Some("vphone600ap".to_string()),
    }
}

/// Compare `ours` to the oracle, restricted to the ids this task owns. No site may differ or be
/// extra; a record may be missing only for a declared still-unported patch (`unported`).
fn check(oracle_records: &[PatchRecord], ours: &[PatchRecord], label: &str, unported: &[&str]) {
    let diff = OracleDiff::compare(oracle_records, ours);
    let mut mine = OracleDiff::default();
    for id in MINE {
        if unported.iter().any(|u| oracle::covers(u, id)) {
            continue;
        }
        for (key, value) in diff.for_patch(id).sites {
            mine.sites.insert(key, value);
        }
    }
    let (matched, differs, missing, extra) = mine.counts();
    eprintln!(
        "{label}: {matched} match, {differs} differ, {missing} missing, {extra} extra (unported: {unported:?})"
    );
    assert!(
        differs == 0 && missing == 0 && extra == 0,
        "{label}\n{}",
        mine.report()
    );
}

fn kernelcache(dir: &Path, file: &str) -> Vec<PatchRecord> {
    load_records(&dir.join(file))
        .unwrap()
        .into_iter()
        .filter(|r| r.component == "kernelcache")
        .collect()
}

/// records-kernel-cfw-26.6.json: the `patch-component` CFW run on a 26.6 base, cloudOS 26.4.
/// Cave order (findAll): paravirt_user_clients, cred_label, hook_cred_label, kcall10, syscallmask.
#[test]
fn matches_cfw_26_6() {
    let dir = match oracle::oracle_directory() {
        Some(dir) => dir,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel-cfw-b 26.6 oracle");
            return;
        }
    };
    let expected = kernelcache(&dir, "records-kernel-cfw-26.6.json");
    let gate = gate_from_records(&dir, &expected);
    let ctx = context(gate, Version::new(26, 6, 2), Version::new(26, 4, 0));

    let mut buffer = pristine(&dir);
    // Pre-write the caves allocated before kcall10/syscallmask in findAll.
    replay(
        &mut buffer,
        &expected,
        &[
            "kernel-cfw-paravirt_user_clients",
            "kernel-boot-cred_label_update_execve",
            "kernel-boot-hook_cred_label",
        ],
    );
    let mut ours = Vec::new();
    ours.extend(process::patch(&mut buffer, &ctx).unwrap());
    ours.extend(memory::patch(&mut buffer, &ctx).unwrap_or_default());
    ours.extend(drivers::patch(&mut buffer, &ctx).unwrap_or_default());
    check(&expected, &ours, "cfw-26.6", &[]);
}

/// records-standard-26.6.2.json: the full standard-preset pipeline on iPhone17,3 26.6.2.
/// Cave order (findAll): user_clients, aks, task3, cred_label, hook_cred_label, kcall10, syscallmask.
#[test]
fn matches_standard_26_6_2() {
    let dir = match oracle::oracle_directory() {
        Some(dir) => dir,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel-cfw-b standard oracle");
            return;
        }
    };
    let expected = kernelcache(&dir, "records-standard-26.6.2.json");
    let gate = gate_from_records(&dir, &expected);
    let ctx = context(gate, Version::new(26, 6, 2), Version::new(26, 4, 0));

    let mut buffer = pristine(&dir);
    let mut ours = Vec::new();
    // Group A caves, then drivers' task3 (Group B) lands after them.
    replay(
        &mut buffer,
        &expected,
        &[
            "kernel-cfw-paravirt_user_clients",
            "kernel-cfw-aks_unlock_bag",
        ],
    );
    ours.extend(drivers::patch(&mut buffer, &ctx).unwrap_or_default());
    // task3's own caves (Group B) are not yet ported; replay them so the Group C caves land where
    // vphone-cli put them. (task3's records themselves are reported unported.)
    replay(&mut buffer, &expected, &["kernel-cfw-paravirt_gpu_task3"]);
    // Group C caves preceding kcall10, then the process caves.
    replay(
        &mut buffer,
        &expected,
        &[
            "kernel-boot-cred_label_update_execve",
            "kernel-boot-hook_cred_label",
        ],
    );
    ours.extend(process::patch(&mut buffer, &ctx).unwrap());
    ours.extend(memory::patch(&mut buffer, &ctx).unwrap_or_default());
    check(
        &expected,
        &ours,
        "standard-26.6.2",
        &["kernel-cfw-paravirt_gpu_task3"],
    );
}

/// records-kernel-cfw-27.2.json: the `patch-component` CFW run with `--target-os 27.2` (applyIOS27).
/// Cave order (findAll): arm64e_x1 (3), cssc.handler, cred_label, hook_cred_label, kcall10,
/// syscallmask. ARM64E_X1 and CSSC now emit for real; only the later cred/hook caves are replayed.
#[test]
fn matches_cfw_27_2() {
    let dir = match oracle::oracle_directory() {
        Some(dir) => dir,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel-cfw-b 27.2 oracle");
            return;
        }
    };
    let expected = kernelcache(&dir, "records-kernel-cfw-27.2.json");
    let gate = gate_from_records(&dir, &expected);
    let ctx = context(gate, Version::new(27, 2, 0), Version::new(26, 4, 0));

    let mut buffer = pristine(&dir);
    // ARM64E_X1's three caves and CSSC's handler now emit for real (they are the first Group-A
    // caves), so only the later cred/hook caves preceding kcall10 are replayed.
    replay(
        &mut buffer,
        &expected,
        &[
            "kernel-boot-cred_label_update_execve",
            "kernel-boot-hook_cred_label",
        ],
    );
    let mut ours = Vec::new();
    ours.extend(process::patch(&mut buffer, &ctx).unwrap());
    ours.extend(memory::patch(&mut buffer, &ctx).unwrap_or_default());
    ours.extend(drivers::patch(&mut buffer, &ctx).unwrap_or_default());
    check(&expected, &ours, "cfw-27.2", &[]);
}
