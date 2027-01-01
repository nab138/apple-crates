// The synthetic container with a snapshot metadata tree appended, for the snapshot rename.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::checksum::{seal_object, verify_object};
use crate::image::synthetic::{BLOCK, Memory, container, header, key, name_key, put};
use crate::image::*;
use crate::snapshot::{DISABLED_PREFIX, ROOT_SNAPSHOT_PREFIX};

const HASH: &str = "49DD8C37DA08768092C44C20AD961B3CBCDE0E26BDFF69D74CC4EF00339E85B8";
const OTHER_HASH: &str = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";
// The name records are keyed on this id, which sorts after every snapshot's transaction id.
const NAME_ID: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const ROOT_FLAG: u16 = 0x0001;
const LEAF_FLAG: u16 = 0x0002;

fn root_name(hash: &str) -> String {
    format!("{ROOT_SNAPSHOT_PREFIX}{hash}")
}

fn disabled_name(hash: &str) -> String {
    format!("{DISABLED_PREFIX}{hash}")
}

// A variable-layout node of the snapshot tree. A root carries the 40 bytes of btree_info.
fn node(flags: u16, records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; BLOCK];
    header(&mut block, 2);
    put(&mut block, 32, &flags.to_le_bytes());
    put(&mut block, 36, &(records.len() as u32).to_le_bytes());
    let toc_len = records.len() * 8;
    put(&mut block, 42, &(toc_len as u16).to_le_bytes());
    let end = if flags & ROOT_FLAG != 0 {
        BLOCK - 40
    } else {
        BLOCK
    };
    let (mut key_at, mut value_back) = (0, 0);
    for (index, (key, value)) in records.iter().enumerate() {
        value_back += value.len();
        put(&mut block, 56 + toc_len + key_at, key);
        put(&mut block, end - value_back, value);
        let at = 56 + index * 8;
        put(&mut block, at, &(key_at as u16).to_le_bytes());
        put(&mut block, at + 2, &(key.len() as u16).to_le_bytes());
        put(&mut block, at + 4, &(value_back as u16).to_le_bytes());
        put(&mut block, at + 6, &(value.len() as u16).to_le_bytes());
        key_at += key.len();
    }
    seal_object(&mut block);
    block
}

fn metadata(xid: u64, name: &str) -> (Vec<u8>, Vec<u8>) {
    let name = [name.as_bytes(), &[0]].concat();
    let mut value = vec![0u8; 50];
    put(&mut value, 48, &(name.len() as u16).to_le_bytes());
    value.extend(name);
    (key(xid, 1, &[]), value)
}

fn name_record(xid: u64, name: &str) -> (Vec<u8>, Vec<u8>) {
    (name_key(NAME_ID, 11, name), xid.to_le_bytes().to_vec())
}

// The container with `tree` appended from block 9, the first of which is the tree's root, and the
// volume pointing at it as a physical tree.
fn with_tree(tree: Vec<Vec<u8>>) -> Vec<u8> {
    let mut bytes = container();
    let mut volume = bytes[3 * BLOCK..4 * BLOCK].to_vec();
    put(&mut volume, 124, &0x4000_0002u32.to_le_bytes());
    put(&mut volume, 152, &9u64.to_le_bytes());
    seal_object(&mut volume);
    bytes[3 * BLOCK..4 * BLOCK].copy_from_slice(&volume);
    bytes.extend(tree.concat());
    bytes
}

// One root leaf: the metadata records by transaction id, then the name records by name.
fn flat(snapshots: &[(u64, String)]) -> Vec<u8> {
    let mut names: Vec<&(u64, String)> = snapshots.iter().collect();
    names.sort_by(|left, right| left.1.cmp(&right.1));
    let records: Vec<(Vec<u8>, Vec<u8>)> = snapshots
        .iter()
        .map(|(xid, name)| metadata(*xid, name))
        .chain(names.iter().map(|(xid, name)| name_record(*xid, name)))
        .collect();
    with_tree(vec![node(ROOT_FLAG | LEAF_FLAG, &records)])
}

// A root index over two leaves: block 10 holds the metadata records, block 11 the name records, so
// the root's second entry is a copy of the first name key.
fn two_levels(snapshots: &[(u64, String)]) -> Vec<u8> {
    let mut names: Vec<&(u64, String)> = snapshots.iter().collect();
    names.sort_by(|left, right| left.1.cmp(&right.1));
    let metadata: Vec<_> = snapshots
        .iter()
        .map(|(xid, name)| metadata(*xid, name))
        .collect();
    let names: Vec<_> = names
        .iter()
        .map(|(xid, name)| name_record(*xid, name))
        .collect();
    let index = [
        (metadata[0].0.clone(), 10u64.to_le_bytes().to_vec()),
        (names[0].0.clone(), 11u64.to_le_bytes().to_vec()),
    ];
    with_tree(vec![
        node(ROOT_FLAG, &index),
        node(LEAF_FLAG, &metadata),
        node(LEAF_FLAG, &names),
    ])
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str, bytes: &[u8]) -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "apfs-patch-{name}-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).unwrap();
        Scratch(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.0).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

fn names_of(path: &Path) -> Vec<(u64, String)> {
    ApfsImage::open_volume_read_only(path, 0)
        .unwrap()
        .snapshots()
        .unwrap()
        .into_iter()
        .map(|snapshot| (snapshot.xid, snapshot.name))
        .collect()
}

// Every block that differs, by number.
fn changed(before: &[u8], after: &[u8]) -> Vec<u64> {
    assert_eq!(before.len(), after.len());
    (0..before.len() / BLOCK)
        .filter(|index| before[index * BLOCK..][..BLOCK] != after[index * BLOCK..][..BLOCK])
        .map(|index| index as u64)
        .collect()
}

#[test]
fn a_volume_without_a_tree_has_no_snapshots() {
    let mut image = ApfsImage::open_volume_read_only_with(Memory::new(container()), 0).unwrap();
    assert!(image.snapshots().unwrap().is_empty());
    let scratch = Scratch::new("snap-none", &container());
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    assert!(renamed.snapshots.is_empty() && renamed.blocks.is_empty());
    assert_eq!(scratch.bytes(), container());
}

#[test]
fn snapshots_are_listed_by_transaction_id() {
    let bytes = flat(&[(9, "later".to_string()), (4, root_name(HASH))]);
    let mut image = ApfsImage::open_volume_read_only_with(Memory::new(bytes), 0).unwrap();
    let snapshots = image.snapshots().unwrap();
    assert_eq!(snapshots[0].xid, 4);
    assert_eq!(snapshots[0].name, root_name(HASH));
    assert_eq!((snapshots[1].xid, snapshots[1].name.as_str()), (9, "later"));
    let nodes = image.snapshot_tree_nodes().unwrap();
    assert_eq!(nodes.len(), 1);
    assert!(nodes[0].leaf && nodes[0].entries == 4);
}

#[test]
fn a_dry_run_reports_and_writes_nothing() {
    let bytes = flat(&[(4, root_name(HASH))]);
    let scratch = Scratch::new("snap-dry", &bytes);
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, true).unwrap();
    assert_eq!(renamed.snapshots, [root_name(HASH)]);
    assert_eq!(renamed.blocks, [9]);
    assert_eq!(scratch.bytes(), bytes);
}

#[test]
fn the_rename_changes_both_records_and_only_their_block() {
    let bytes = flat(&[(4, root_name(HASH))]);
    let scratch = Scratch::new("snap-real", &bytes);
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    assert_eq!(renamed.snapshots, [root_name(HASH)]);
    assert_eq!(renamed.blocks, [9]);

    let after = scratch.bytes();
    assert_eq!(changed(&bytes, &after), [9]);
    assert!(verify_object(&after[9 * BLOCK..10 * BLOCK]));
    // The name was in the block twice, as the metadata value and as the name key.
    let old = root_name(HASH);
    let new = disabled_name(HASH);
    let count = |haystack: &[u8], needle: &str| {
        haystack
            .windows(needle.len())
            .filter(|window| *window == needle.as_bytes())
            .count()
    };
    assert_eq!(count(&bytes[9 * BLOCK..10 * BLOCK], &old), 2);
    assert_eq!(count(&after[9 * BLOCK..10 * BLOCK], &old), 0);
    assert_eq!(count(&after[9 * BLOCK..10 * BLOCK], &new), 2);
    assert_eq!(names_of(scratch.path()), [(4, new)]);

    // The volume still reads, and a second run finds nothing to do.
    let again = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    assert!(again.snapshots.is_empty() && again.blocks.is_empty());
    assert_eq!(scratch.bytes(), after);
}

#[test]
fn two_snapshots_rename_only_the_root_ones() {
    let bytes = flat(&[
        (3, root_name(HASH)),
        (5, "zzz".to_string()),
        (8, root_name(OTHER_HASH)),
    ]);
    let scratch = Scratch::new("snap-two", &bytes);
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    assert_eq!(renamed.snapshots, [root_name(OTHER_HASH), root_name(HASH)]);
    assert_eq!(renamed.blocks, [9]);
    assert_eq!(
        names_of(scratch.path()),
        [
            (3, disabled_name(HASH)),
            (5, "zzz".to_string()),
            (8, disabled_name(OTHER_HASH)),
        ]
    );
}

#[test]
fn an_index_copy_of_the_name_key_is_renamed_too() {
    let bytes = two_levels(&[(4, root_name(HASH)), (6, "zebra".to_string())]);
    let mut image = ApfsImage::open_volume_read_only_with(Memory::new(bytes.clone()), 0).unwrap();
    assert_eq!(image.snapshot_tree_nodes().unwrap().len(), 3);
    let scratch = Scratch::new("snap-levels", &bytes);
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    // The root holds the key copy, block 10 the metadata record and block 11 the name record.
    assert_eq!(renamed.blocks, [9, 10, 11]);
    let after = scratch.bytes();
    assert_eq!(changed(&bytes, &after), [9, 10, 11]);
    for block in [9, 10, 11] {
        assert!(verify_object(&after[block * BLOCK..][..BLOCK]));
    }
    assert_eq!(
        names_of(scratch.path()),
        [(4, disabled_name(HASH)), (6, "zebra".to_string())]
    );
}

fn refused(bytes: Vec<u8>) -> ApfsError {
    let scratch = Scratch::new("snap-refuse", &bytes);
    let error = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap_err();
    assert_eq!(scratch.bytes(), bytes, "a refusal must write nothing");
    error
}

#[test]
fn a_name_that_sorts_between_is_refused() {
    // The new name would sort after this one, which now sorts after the old name.
    let between = format!("{DISABLED_PREFIX}00");
    let error = refused(flat(&[(4, root_name(HASH)), (6, between)]));
    assert!(matches!(error, ApfsError::SnapshotOrder { .. }), "{error}");
}

#[test]
fn a_taken_new_name_is_refused() {
    let error = refused(flat(&[(4, root_name(HASH)), (6, disabled_name(HASH))]));
    assert!(matches!(error, ApfsError::SnapshotExists(_)), "{error}");
}

#[test]
fn records_that_disagree_are_refused() {
    // A metadata record whose name record is missing.
    let records = [metadata(4, &root_name(HASH))];
    let error = refused(with_tree(vec![node(ROOT_FLAG | LEAF_FLAG, &records)]));
    assert!(matches!(error, ApfsError::SnapshotRecords(_)), "{error}");
    // A name record that points at another transaction.
    let records = [
        metadata(4, &root_name(HASH)),
        name_record(5, &root_name(HASH)),
    ];
    let error = refused(with_tree(vec![node(ROOT_FLAG | LEAF_FLAG, &records)]));
    assert!(matches!(error, ApfsError::SnapshotRecords(_)), "{error}");
}

#[test]
fn other_update_snapshots_are_left_alone() {
    // Not 64 hex digits after the prefix: not the sealed root snapshot.
    let odd = format!("{ROOT_SNAPSHOT_PREFIX}MSUPrepareUpdate");
    let bytes = flat(&[(4, odd)]);
    let scratch = Scratch::new("snap-odd", &bytes);
    let renamed = rename_root_snapshot(scratch.path(), 0, 0, false).unwrap();
    assert!(renamed.snapshots.is_empty());
    assert_eq!(scratch.bytes(), bytes);
}

#[test]
fn a_corrupt_node_is_refused() {
    let mut bytes = flat(&[(4, root_name(HASH))]);
    bytes[9 * BLOCK + 3000] ^= 0xFF;
    let error = refused(bytes);
    assert!(matches!(error, ApfsError::Checksum { .. }), "{error}");
}

#[test]
fn a_fixed_layout_node_is_refused() {
    let mut node = node(ROOT_FLAG | LEAF_FLAG, &[metadata(4, &root_name(HASH))]);
    put(
        &mut node,
        32,
        &(ROOT_FLAG | LEAF_FLAG | 0x0004).to_le_bytes(),
    );
    seal_object(&mut node);
    let error = refused(with_tree(vec![node]));
    assert!(matches!(error, ApfsError::Btree(_)), "{error}");
}

// Reads the guest disk named by APFS_IMAGE (container offset APFS_BASE) and prints its snapshot
// tree. Run with `-- --ignored --nocapture`; it never opens the file for writing.
#[test]
#[ignore]
fn real_image_snapshot_tree() {
    let path = std::path::PathBuf::from(std::env::var("APFS_IMAGE").unwrap());
    let base: u64 = std::env::var("APFS_BASE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut image = ApfsImage::open_volume_read_only_at(&path, base, 0).unwrap();
    for snapshot in image.snapshots().unwrap() {
        println!("{snapshot:?}");
    }
    for node in image.snapshot_tree_nodes().unwrap() {
        println!("{node:?}");
    }
    println!("{:?}", rename_root_snapshot(&path, base, 0, true).unwrap());
}
