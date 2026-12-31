// Oracle check for the kernel custom-firmware patches owned by the kernel-cfw-a task: code_signing,
// sandbox, keystore and storage. The sibling subsystems (process/memory/drivers/frida) are still
// NotPorted stubs and are filtered out, as are the code-cave patches whose emitted offsets depend on
// the global cave-allocation order those siblings take part in.

use crate::binary::Buffer;
use crate::context::{Context, Gate, Version};
use crate::im4p::IM4P;
use crate::oracle;
use crate::record::PatchRecord;
use std::collections::BTreeMap;

fn pristine_kernelcache() -> Option<Buffer> {
    let directory = oracle::oracle_directory()?;
    let path = directory.join("pristine/kernelcache.research.vphone600");
    let bytes = std::fs::read(&path).expect("the pristine kernelcache should be readable");
    let payload = IM4P::parse(bytes)
        .expect("the kernelcache is an IM4P")
        .payload()
        .expect("the IM4P payload decompresses");
    Some(Buffer::new(payload))
}

/// The declared-id prefixes this task owns, across its four subsystems.
const MINE: [&str; 19] = [
    "kernel-boot-fpfs_scoped_open",
    "kernel-boot-amfi_trustcache",
    "kernel-boot-post_validation_unsigned",
    "kernel-boot-load_dylinker",
    "kernel-boot-cred_label_update_execve",
    "kernel-boot-hook_cred_label",
    "kernel-boot-proc_security_policy",
    "kernel-boot-iouc_macf_gate",
    "kernel-boot-iouc_sandbox_gate",
    "kernel-boot-mac_mount",
    "kernel-boot-sandbox_ext",
    "kernel-boot-exec_security_policy_kill",
    "kernel-boot-container_manager_upcall_force_success",
    "kernel-cfw-paravirt_user_clients",
    "kernel-cfw-aks_unlock_bag",
    "kernel-boot-bsd_init_auth",
    "kernel-boot-di2",
    "kernel-boot-dounmount",
    "kernel-boot-io_secure_bsd_root",
];

fn is_mine(pid: &str) -> bool {
    MINE.iter()
        .any(|p| pid == *p || pid.starts_with(&format!("{p}.")))
}

/// Whether a record's offset is order-independent (an in-place patch, or the stable 8-byte deny
/// cave) and so must reproduce the oracle now.
fn is_matchable(pid: &str) -> bool {
    if pid.starts_with("kernel-boot-hook_cred_label")
        || pid.starts_with("kernel-boot-fpfs_scoped_open")
        || pid.starts_with("kernel-cfw-paravirt_user_clients")
        || pid.starts_with("kernel-cfw-aks_unlock_bag")
    {
        return false;
    }
    if pid.starts_with("kernel-boot-cred_label_update_execve") {
        return pid.contains("deny");
    }
    is_mine(pid)
}

fn keyed(records: &[PatchRecord]) -> BTreeMap<(String, usize), Vec<u8>> {
    records
        .iter()
        .map(|r| ((r.patch_id.clone(), r.file_offset), r.patched_bytes.clone()))
        .collect()
}

fn run(ios: Version, records_file: &str) {
    let mut buffer = match pristine_kernelcache() {
        Some(buffer) => buffer,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE unset; skipping kernel-cfw oracle check");
            return;
        }
    };
    let context = Context {
        gate: Gate::Unrestricted,
        ios_base: Some(ios),
        cloud_os: None,
        product_type: None,
        board: None,
    };
    let actual = super::patch(&mut buffer, &context).expect("cfw patch runs");
    let actual_map = keyed(&actual);

    let expected = oracle::load_records(&oracle::oracle_directory().unwrap().join(records_file))
        .expect("oracle records load");
    let expected_map = keyed(&expected);

    // Every matchable oracle record must be reproduced byte-for-byte.
    let mut differ = Vec::new();
    let mut missing = Vec::new();
    for ((pid, off), bytes) in &expected_map {
        if !is_mine(pid) || !is_matchable(pid) {
            continue;
        }
        match actual_map.get(&(pid.clone(), *off)) {
            Some(actual_bytes) if actual_bytes == bytes => {}
            Some(_) => differ.push((pid.clone(), *off)),
            None => missing.push((pid.clone(), *off)),
        }
    }
    // And no matchable record we emit may be absent from the oracle (extra).
    let mut extra = Vec::new();
    for (pid, off) in actual_map.keys() {
        if is_mine(pid) && is_matchable(pid) && !expected_map.contains_key(&(pid.clone(), *off)) {
            extra.push((pid.clone(), *off));
        }
    }

    assert!(
        differ.is_empty() && missing.is_empty() && extra.is_empty(),
        "{records_file}: differ={differ:?} missing={missing:?} extra={extra:?}"
    );

    // Every declared id the oracle carries for this task — including the code-cave patches whose
    // offsets shift with the global allocation order — must still be located and emitted (by id),
    // proving the search logic finds the site even where the cave bytes cannot match yet.
    let expected_ids: std::collections::BTreeSet<&str> = expected
        .iter()
        .map(|r| r.patch_id.as_str())
        .filter(|id| is_mine(id))
        .collect();
    let actual_ids: std::collections::BTreeSet<&str> =
        actual.iter().map(|r| r.patch_id.as_str()).collect();
    let unlocated: Vec<&str> = expected_ids
        .iter()
        .copied()
        .filter(|id| !actual_ids.contains(id))
        .collect();
    assert!(
        unlocated.is_empty(),
        "{records_file}: declared ids not located/emitted: {unlocated:?}"
    );
}

#[test]
fn matches_the_cfw_oracle_26_6() {
    run(Version::new(26, 6, 2), "records-kernel-cfw-26.6.json");
}

#[test]
fn matches_the_cfw_oracle_27_2() {
    run(Version::new(27, 2, 0), "records-kernel-cfw-27.2.json");
}
