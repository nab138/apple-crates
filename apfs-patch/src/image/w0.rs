// Read-only checks of the write path's assumptions against a real container. Run with
// `APFS_IMAGE=/path/img APFS_BASE=20480 cargo test -p apfs-patch --lib w0 -- --ignored --nocapture`.
// Nothing here opens the image for writing.
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::*;
use crate::btree::walk;
use crate::fsrec::{TYPE_DIR_REC, TYPE_FILE_EXTENT, drec_hash, key_head};

fn open() -> (ApfsImage, usize) {
    let path = PathBuf::from(std::env::var("APFS_IMAGE").expect("APFS_IMAGE"));
    let base: u64 = std::env::var("APFS_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let index = std::env::var("APFS_VOLUME")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    (
        ApfsImage::open_volume_read_only_at(&path, base, index).unwrap(),
        index,
    )
}

fn volume_block(image: &mut ApfsImage, index: usize) -> (Vec<u8>, container::Superblock) {
    let (block_size, superblock, omap) = load_container(&mut image.reader).unwrap();
    let paddr = omap.lookup(superblock.fs_oids[index]).unwrap();
    (
        checked_block(&mut image.reader, paddr, block_size).unwrap(),
        superblock,
    )
}

#[test]
#[ignore]
fn w0_name_hash_matches_every_directory_record() {
    let (mut image, index) = open();
    let (volume, _) = volume_block(&mut image, index);
    let incompat = u64::from_le_bytes(volume[56..64].try_into().unwrap());
    println!(
        "volume {index}: incompat {incompat:#x}, sealed {}",
        image.sealed
    );
    let mut total = 0u64;
    let mut plain = 0u64;
    // Mismatches for [case-sensitive, case-insensitive] hashing, and a few examples.
    let mut bad = [0u64; 2];
    let mut examples: Vec<String> = Vec::new();
    let mut length_bad = 0u64;
    image
        .walk_fs(&mut |key, _| {
            if u64_at(key, 0)? >> 60 != TYPE_DIR_REC {
                return Ok(());
            }
            total += 1;
            let packed = crate::bytes::u32_at(key, 8)?;
            let length = (packed & 0x3FF) as usize;
            if 12 + length != key.len() {
                plain += 1;
                return Ok(());
            }
            let name = String::from_utf8_lossy(&key[12..key.len() - 1]).into_owned();
            if key[key.len() - 1] != 0 {
                length_bad += 1;
            }
            for (slot, ci) in [false, true].into_iter().enumerate() {
                if drec_hash(&name, ci) != packed >> 10 {
                    bad[slot] += 1;
                    if slot == 0 && examples.len() < 8 {
                        examples.push(name.clone());
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    println!("{total} directory records, {plain} plain-layout, {length_bad} without a final NUL");
    println!(
        "hash mismatches: case-sensitive {}, case-insensitive {}",
        bad[0], bad[1]
    );
    println!("examples (case-sensitive): {examples:?}");
    assert!(total > 0);
}

#[test]
#[ignore]
fn w0_extent_reference_layout() {
    let (mut image, index) = open();
    let (volume, _) = volume_block(&mut image, index);
    let block_size = image.block_size;
    let u64v = |at: usize| u64::from_le_bytes(volume[at..at + 8].try_into().unwrap());
    let kind = u32::from_le_bytes(volume[120..124].try_into().unwrap());
    let oid = u64v(144);
    println!(
        "extentref tree oid {oid:#x}, type {kind:#x}, sealed {}, fext oid {:#x}",
        image.sealed,
        u64v(1032)
    );
    let root = if kind & 0xC000_0000 == 0x4000_0000 {
        oid
    } else {
        image.volume_omap.lookup(oid).unwrap()
    };
    // Physical extents: paddr -> (blocks, kind, owner, refcnt).
    let mut physical: BTreeMap<u64, (u64, u64, u64, i32)> = BTreeMap::new();
    let mut odd = 0u64;
    {
        let reader = &mut image.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        walk(
            &mut read_block,
            root,
            0,
            &mut |value, _| u64_at(value, 0),
            &mut |key, value| {
                let head = u64_at(key, 0)?;
                if head >> 60 != 2 || key.len() != 8 || value.len() != 20 {
                    odd += 1;
                    if odd <= 6 {
                        println!(
                            "  other: kind {} key {:02x?} value {:02x?}",
                            head >> 60,
                            key,
                            value
                        );
                    }
                    return Ok(());
                }
                let packed = u64_at(value, 0)?;
                physical.insert(
                    head & 0x0FFF_FFFF_FFFF_FFFF,
                    (
                        packed & 0x0FFF_FFFF_FFFF_FFFF,
                        packed >> 60,
                        u64_at(value, 8)?,
                        crate::bytes::u32_at(value, 16)? as i32,
                    ),
                );
                Ok(())
            },
        )
        .unwrap();
    }
    println!(
        "{} physical-extent records, {odd} of another shape",
        physical.len()
    );
    for (paddr, record) in physical.iter().take(5) {
        println!("  paddr {paddr:#x}: {record:?}");
    }
    // Every file extent should lie inside a physical-extent record, owned by its file.
    let (mut extents, mut covered, mut owned, mut aligned) = (0u64, 0u64, 0u64, 0u64);
    let mut missing: Vec<(u64, u64)> = Vec::new();
    let mut catalog = Catalog::new();
    image.walk_fs(&mut |k, v| catalog.insert(k, v)).unwrap();
    image.walk_fext(&mut catalog).unwrap();
    let mut ids = Vec::new();
    image
        .walk_fs(&mut |key, _| {
            let head = u64_at(key, 0)?;
            if head >> 60 == 3 {
                ids.push(head & 0x0FFF_FFFF_FFFF_FFFF);
            }
            Ok(())
        })
        .unwrap();
    let _ = TYPE_FILE_EXTENT;
    for id in ids {
        for (_, physical_block, length) in catalog.runs(id) {
            extents += 1;
            if length % u64::from(block_size) == 0 {
                aligned += 1;
            }
            if physical_block == 0 {
                continue;
            }
            match physical.range(..=physical_block).next_back() {
                Some((start, (blocks, _, owner, _))) if physical_block < start + blocks => {
                    covered += 1;
                    if *owner == id {
                        owned += 1;
                    }
                }
                _ => {
                    if missing.len() < 5 {
                        missing.push((id, physical_block));
                    }
                }
            }
        }
    }
    println!(
        "{extents} file extents: {aligned} block-aligned, {covered} inside a physical-extent record, {owned} with that record owned by the file"
    );
    println!("not covered (id, block): {missing:?}");
}

#[test]
#[ignore]
fn w0_space_manager_counts_against_bitmaps() {
    let (mut image, _) = open();
    let (block_size, superblock, _) = load_container(&mut image.reader).unwrap();
    let reader = &mut image.reader;
    let mut raw = |paddr: u64| raw_block(reader, paddr, block_size);
    let (paddr, size) = crate::spaceman::find_spaceman(&superblock, &mut raw).unwrap();
    let mut spaceman = crate::spaceman::Spaceman::load(&mut raw, paddr, size).unwrap();
    let (reported, rows) = spaceman.audit(&mut raw).unwrap();
    let from_chunks: u64 = rows.iter().map(|row| u64::from(row.2)).sum();
    let from_bitmaps: u64 = rows.iter().map(|row| u64::from(row.3)).sum();
    let blocks: u64 = rows.iter().map(|row| u64::from(row.1)).sum();
    let disagree: Vec<_> = rows.iter().filter(|row| row.2 != row.3).take(8).collect();
    println!(
        "spaceman at {paddr:#x} ({size} bytes), {} chunks, {blocks} blocks",
        rows.len()
    );
    println!("free: space manager {reported}, chunk infos {from_chunks}, bitmaps {from_bitmaps}");
    println!(
        "chunks whose info and bitmap disagree: {} first {disagree:?}",
        rows.iter().filter(|row| row.2 != row.3).count()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Every omap mapping of the volume: (oid, xid) -> (flags, size, paddr).
fn omap_all(image: &mut ApfsImage, volume: &[u8]) -> BTreeMap<(u64, u64), (u32, u32, u64)> {
    let block_size = image.block_size;
    let omap_phys = u64_at(volume, 128).unwrap();
    let reader = &mut image.reader;
    let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
    let header = read_block(omap_phys).unwrap();
    println!(
        "omap_phys: flags {:#x} snap_count {} tree_type {:#x} snapshot_tree_type {:#x} tree {:#x} snapshot_tree {:#x} most_recent_snap {}",
        crate::bytes::u32_at(&header, 32).unwrap(),
        crate::bytes::u32_at(&header, 36).unwrap(),
        crate::bytes::u32_at(&header, 40).unwrap(),
        crate::bytes::u32_at(&header, 44).unwrap(),
        u64_at(&header, 48).unwrap(),
        u64_at(&header, 56).unwrap(),
        u64_at(&header, 64).unwrap()
    );
    let mut all = BTreeMap::new();
    walk(
        &mut read_block,
        u64_at(&header, 48).unwrap(),
        16,
        &mut |v, _| u64_at(v, 0),
        &mut |key, value| {
            all.insert(
                (u64_at(key, 0)?, u64_at(key, 8)?),
                (
                    crate::bytes::u32_at(value, 0)?,
                    crate::bytes::u32_at(value, 4)?,
                    u64_at(value, 8)?,
                ),
            );
            Ok(())
        },
    )
    .unwrap();
    all
}

fn integrity(image: &mut ApfsImage, label: &str, paddr: u64) {
    let block_size = image.block_size;
    let block = raw_block(&mut image.reader, paddr, block_size).unwrap();
    println!(
        "{label} integrity meta @{paddr:#x}: type {:#x} version {} flags {:#x} hash_type {:#x} root_hash_offset {} broken_xid {} hash {}",
        crate::bytes::u32_at(&block, 24).unwrap(),
        crate::bytes::u32_at(&block, 32).unwrap(),
        crate::bytes::u32_at(&block, 36).unwrap(),
        crate::bytes::u32_at(&block, 40).unwrap(),
        crate::bytes::u32_at(&block, 44).unwrap(),
        u64_at(&block, 48).unwrap(),
        hex(&block[crate::bytes::u32_at(&block, 44).unwrap() as usize..][..32]),
    );
}

fn apsb_summary(label: &str, v: &[u8]) {
    let u = |at: usize| u64_at(v, at).unwrap();
    println!(
        "{label}: features {:#x} ro {:#x} incompat {:#x} root_tree {:#x} extentref {:#x} snap_meta {:#x} next_obj {} files {} dirs {} syms {} snaps {} integrity {:#x} fext {:#x} fext_type {:#x} xid {}",
        u(40),
        u(48),
        u(56),
        u(136),
        u(144),
        u(152),
        u(176),
        u(184),
        u(192),
        u(200),
        u(216),
        u(1024),
        u(1032),
        crate::bytes::u32_at(v, 1040).unwrap(),
        u(16)
    );
}

#[test]
#[ignore]
fn w0_seal_dump() {
    let (mut image, index) = open();
    let block_size = image.block_size;
    let (volume, _) = volume_block(&mut image, index);
    apsb_summary("live APSB", &volume);
    let omap = omap_all(&mut image, &volume);
    println!("omap mappings {}", omap.len());
    let live_root_oid = u64_at(&volume, 136).unwrap();
    for ((oid, xid), value) in omap.range((live_root_oid, 0)..=(live_root_oid, u64::MAX)) {
        println!("fs root oid {oid:#x} xid {xid}: {value:?}");
    }
    let oid = u64_at(&volume, 1024).unwrap();
    for ((_, xid), value) in omap.range((oid, 0)..=(oid, u64::MAX)) {
        println!("integrity oid {oid:#x} xid {xid}: {value:?}");
        integrity(&mut image, &format!("live@{xid}"), value.2);
    }
    // Snapshots.
    let snap_root = u64_at(&volume, 152).unwrap();
    println!(
        "snap meta tree {snap_root:#x} type {:#x}",
        crate::bytes::u32_at(&volume, 124).unwrap()
    );
    let mut snapshots = Vec::new();
    {
        let reader = &mut image.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        walk(
            &mut read_block,
            snap_root,
            0,
            &mut |v, _| u64_at(v, 0),
            &mut |key, value| {
                if u64_at(key, 0)? >> 60 == 1 {
                    let name_len = u16_at_(value, 48) as usize;
                    let name = String::from_utf8_lossy(&value[50..50 + name_len - 1]).into_owned();
                    snapshots.push((
                        u64_at(key, 0)? & 0x0FFF_FFFF_FFFF_FFFF,
                        u64_at(value, 8)?,
                        name,
                        u64_at(value, 0)?,
                    ));
                }
                Ok(())
            },
        )
        .unwrap();
    }
    for (xid, sblock, name, extentref) in snapshots {
        println!("snapshot xid {xid} sblock {sblock:#x} extentref {extentref:#x} name {name}");
        let block = checked_block(&mut image.reader, sblock, block_size).unwrap();
        apsb_summary("  snapshot APSB", &block);
        let root_oid = u64_at(&block, 136).unwrap();
        let at = omap.range((root_oid, 0)..=(root_oid, xid)).next_back();
        println!("  fs root as of snapshot: {at:?}");
    }
}

fn u16_at_(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

#[test]
#[ignore]
fn w0_seal_tree() {
    use crate::node::Node;
    use sha2::{Digest, Sha256};
    let (mut image, index) = open();
    let block_size = image.block_size;
    let (volume, _) = volume_block(&mut image, index);
    let omap = omap_all(&mut image, &volume);
    let root_oid = u64_at(&volume, 136).unwrap();
    for (label, xid) in [("snapshot", 247u64), ("live", 515)] {
        let root = omap
            .range((root_oid, 0)..=(root_oid, xid))
            .next_back()
            .unwrap()
            .1
            .2;
        println!("== {label}: root oid {root_oid:#x} at {root:#x}");
        let mut stack = vec![(root, 0usize)];
        let mut nodes = 0u64;
        let (mut index_nodes, mut leaves) = (0u64, 0u64);
        let (mut hash_ok, mut hash_bad, mut flagged) = (0u64, 0u64, BTreeMap::new());
        let mut printed = 0;
        while let Some((paddr, depth)) = stack.pop() {
            let block = raw_block(&mut image.reader, paddr, block_size).unwrap();
            let node = Node::parse(&block, None).unwrap();
            nodes += 1;
            *flagged
                .entry((
                    node.flags,
                    node.level,
                    crate::checksum::verify_object(&block),
                ))
                .or_insert(0u64) += 1;
            if node.is_leaf() {
                leaves += 1;
                continue;
            }
            index_nodes += 1;
            for (key, value) in &node.entries {
                if printed < 4 {
                    println!(
                        "  index depth {depth} key {} value {}",
                        hex(key),
                        hex(value)
                    );
                    printed += 1;
                }
                let child_oid = u64_at(value, 0).unwrap();
                let lookup = if node.is_hashed() {
                    root_oid + child_oid
                } else {
                    child_oid
                };
                let child = omap
                    .range((lookup, 0)..=(lookup, xid))
                    .next_back()
                    .unwrap()
                    .1
                    .2;
                let cblock = raw_block(&mut image.reader, child, block_size).unwrap();
                if value.len() >= 40 {
                    let stored = &value[8..40];
                    if Sha256::digest(&cblock).as_slice() == stored {
                        hash_ok += 1;
                    } else {
                        hash_bad += 1;
                    }
                }
                stack.push((child, depth + 1));
            }
        }
        println!(
            "{nodes} nodes ({index_nodes} index, {leaves} leaves); child hashes: {hash_ok} match SHA-256(block), {hash_bad} do not"
        );
        println!("(flags, level, checksum valid) -> count: {flagged:?}");
        let root_block = raw_block(&mut image.reader, root, block_size).unwrap();
        println!(
            "SHA-256(root block) = {}",
            hex(&Sha256::digest(&root_block))
        );
    }
}

// Every leaf record of the tree rooted at `root_oid` as of `xid`, and the set of its node blocks.
type Records = BTreeMap<Vec<u8>, Vec<u8>>;

fn collect_tree(
    image: &mut ApfsImage,
    omap: &BTreeMap<(u64, u64), (u32, u32, u64)>,
    root_oid: u64,
    xid: u64,
) -> (Records, BTreeMap<u64, Vec<u8>>) {
    use crate::node::Node;
    let block_size = image.block_size;
    let root = omap
        .range((root_oid, 0)..=(root_oid, xid))
        .next_back()
        .unwrap()
        .1
        .2;
    let (mut records, mut nodes) = (Records::new(), BTreeMap::new());
    let mut stack = vec![root];
    while let Some(paddr) = stack.pop() {
        let block = raw_block(&mut image.reader, paddr, block_size).unwrap();
        let node = Node::parse(&block, None).unwrap();
        nodes.insert(paddr, block);
        for (key, value) in node.entries {
            if node.flags & 2 != 0 {
                records.insert(key, value);
            } else {
                let oid = root_oid + u64_at(&value, 0).unwrap();
                stack.push(omap.range((oid, 0)..=(oid, xid)).next_back().unwrap().1.2);
            }
        }
    }
    (records, nodes)
}

#[test]
#[ignore]
fn w0_seal_diff() {
    use sha2::{Digest, Sha256};
    let (mut image, index) = open();
    let (volume, _) = volume_block(&mut image, index);
    let omap = omap_all(&mut image, &volume);
    let root_oid = u64_at(&volume, 136).unwrap();
    let (old, old_nodes) = collect_tree(&mut image, &omap, root_oid, 247);
    let (new, new_nodes) = collect_tree(&mut image, &omap, root_oid, 515);
    println!("records: snapshot {} live {}", old.len(), new.len());
    let mut by_kind: BTreeMap<u64, [u64; 3]> = BTreeMap::new();
    let mut examples: BTreeMap<(u64, usize), String> = BTreeMap::new();
    for (key, value) in &new {
        let kind = u64_at(key, 0).unwrap() >> 60;
        let slot = match old.get(key) {
            None => 0,
            Some(before) if before != value => 1,
            _ => continue,
        };
        by_kind.entry(kind).or_default()[slot] += 1;
        examples.entry((kind, slot)).or_insert_with(|| {
            format!(
                "key {} value {}",
                hex(key),
                hex(&value[..value.len().min(40)])
            )
        });
    }
    for key in old.keys() {
        if !new.contains_key(key) {
            by_kind.entry(u64_at(key, 0).unwrap() >> 60).or_default()[2] += 1;
        }
    }
    println!("per record type [added, changed, removed]: {by_kind:?}");
    for (what, example) in &examples {
        println!("  example {what:?}: {example}");
    }
    // Nodes: new blocks, and what their parents record.
    let fresh: Vec<_> = new_nodes
        .keys()
        .filter(|paddr| !old_nodes.contains_key(paddr))
        .collect();
    println!(
        "live nodes {} (new blocks {}), snapshot nodes {}",
        new_nodes.len(),
        fresh.len(),
        old_nodes.len()
    );
    let (mut stale, mut zero, mut fresh_match, mut total) = (0u64, 0u64, 0u64, 0u64);
    let mut shown = 0;
    for block in new_nodes.values() {
        let node = crate::node::Node::parse(block, None).unwrap();
        if node.flags & 2 != 0 {
            continue;
        }
        for (key, value) in &node.entries {
            let oid = root_oid + u64_at(value, 0).unwrap();
            let child = omap.range((oid, 0)..=(oid, 515)).next_back().unwrap().1.2;
            let actual = Sha256::digest(&new_nodes[&child]);
            total += 1;
            if value[8..40] == actual[..] {
                fresh_match += 1;
            } else if value[8..40].iter().all(|b| *b == 0) {
                zero += 1;
            } else {
                stale += 1;
                if shown < 3 {
                    shown += 1;
                    println!(
                        "  stale: child oid {oid:#x} at {child:#x} (new block: {}) key {}",
                        !old_nodes.contains_key(&child),
                        hex(&key[..key.len().min(12)])
                    );
                }
            }
        }
    }
    println!(
        "index entries: {total}; hash current {fresh_match}; hash zero {zero}; hash stale {stale}"
    );
    // File extents: where do new files keep theirs?
    let fext_oid = u64_at(&volume, 1032).unwrap();
    println!("live fext tree root {fext_oid:#x}");
}

#[test]
#[ignore]
fn w0_new_file_records() {
    let (mut image, index) = open();
    let (volume, _) = volume_block(&mut image, index);
    let omap = omap_all(&mut image, &volume);
    let root_oid = u64_at(&volume, 136).unwrap();
    let (old, _) = collect_tree(&mut image, &omap, root_oid, 247);
    let (new, _) = collect_tree(&mut image, &omap, root_oid, 515);
    let mut modes: BTreeMap<(u16, bool), u64> = BTreeMap::new();
    let mut dirs_with_stats = 0;
    let mut sample_regular: Option<u64> = None;
    let mut sample_dir: Option<u64> = None;
    let mut sample_link: Option<u64> = None;
    for (key, value) in &new {
        if u64_at(key, 0).unwrap() >> 60 == 3 && !old.contains_key(key) {
            let mode = crate::bytes::u16_at(value, 80).unwrap();
            let id = u64_at(key, 0).unwrap() & 0x0FFF_FFFF_FFFF_FFFF;
            let has_stream = value.len() > 92;
            *modes.entry((mode & 0o170000, has_stream)).or_default() += 1;
            match mode & 0o170000 {
                0o100000 if has_stream && sample_regular.is_none() => sample_regular = Some(id),
                0o040000 if sample_dir.is_none() => sample_dir = Some(id),
                0o120000 if sample_link.is_none() => sample_link = Some(id),
                _ => {}
            }
        }
        if u64_at(key, 0).unwrap() >> 60 == 10 {
            dirs_with_stats += 1;
        }
    }
    println!("new inodes by (type, has xfields): {modes:?}; dir-stats records {dirs_with_stats}");
    for (label, sample) in [
        ("regular", sample_regular),
        ("directory", sample_dir),
        ("symlink", sample_link),
    ] {
        let Some(id) = sample else { continue };
        println!("== a new {label}: id {id:#x}");
        let inode = &new[&key_head(id, 3).to_vec()];
        let u = |at| u64_at(inode, at).unwrap();
        println!(
            "  inode: parent {:#x} private {:#x} times {} {} {} {} internal_flags {:#x} nlink {} prot {} wgc {} bsd {:#x} uid {} gid {} mode {:#o} pad {} usize {}",
            u(0),
            u(8),
            u(16),
            u(24),
            u(32),
            u(40),
            u(48),
            crate::bytes::u32_at(inode, 56).unwrap(),
            crate::bytes::u32_at(inode, 60).unwrap(),
            crate::bytes::u32_at(inode, 64).unwrap(),
            crate::bytes::u32_at(inode, 68).unwrap(),
            crate::bytes::u32_at(inode, 72).unwrap(),
            crate::bytes::u32_at(inode, 76).unwrap(),
            crate::bytes::u16_at(inode, 80).unwrap(),
            crate::bytes::u16_at(inode, 82).unwrap(),
            u(84)
        );
        println!("  xfields: {}", hex(&inode[92..]));
        for (key, value) in new.range(key_head(id, 0).to_vec()..key_head(id + 1, 0).to_vec()) {
            println!(
                "  record type {} key {} value {}",
                u64_at(key, 0).unwrap() >> 60,
                hex(key),
                hex(&value[..value.len().min(60)])
            );
        }
        // Sibling records and the directory record.
        let parent = u64_at(inode, 0).unwrap();
        for (key, value) in new
            .range(key_head(parent, 9).to_vec()..key_head(parent, 10).to_vec())
            .take(400)
        {
            if u64_at(value, 0).unwrap() == id {
                println!("  drec key {} value {}", hex(key), hex(value));
            }
        }
    }
    // The fext tree: new records.
    let fext_oid = u64_at(&volume, 1032).unwrap();
    let block_size = image.block_size;
    let mut count = 0u64;
    let mut sample: Vec<String> = Vec::new();
    {
        let reader = &mut image.reader;
        let mut read_block = |paddr: u64| checked_block(reader, paddr, block_size);
        walk(
            &mut read_block,
            fext_oid,
            16,
            &mut |v, _| u64_at(v, 0),
            &mut |key, value| {
                count += 1;
                if Some(u64_at(key, 0)? & 0x0FFF_FFFF_FFFF_FFFF) == sample_regular
                    && sample.len() < 3
                {
                    sample.push(format!("key {} value {}", hex(key), hex(value)));
                }
                Ok(())
            },
        )
        .unwrap();
    }
    println!("live fext tree: {count} records; the sample file's: {sample:?}");
}

#[test]
#[ignore]
fn w0_fext_and_extentref_nodes() {
    use crate::node::Node;
    let (mut image, index) = open();
    let block_size = image.block_size;
    let (volume, _) = volume_block(&mut image, index);
    for (label, root) in [
        ("live fext", u64_at(&volume, 1032).unwrap()),
        ("live extentref", u64_at(&volume, 144).unwrap()),
        ("snapshot fext", 0xfc0001),
    ] {
        let mut flags: BTreeMap<(u16, u16), u64> = BTreeMap::new();
        let mut stack = vec![root];
        let mut shown = false;
        let mut hashed_values = BTreeMap::new();
        while let Some(paddr) = stack.pop() {
            let block = raw_block(&mut image.reader, paddr, block_size).unwrap();
            let node =
                Node::parse(&block, Some(crate::node::FixedSizes { key: 16, value: 16 })).ok();
            let node = match node {
                Some(node) => node,
                None => Node::parse(&block, None).unwrap(),
            };
            *flags.entry((node.flags, node.level)).or_default() += 1;
            if !shown {
                shown = true;
                println!(
                    "{label}: root flags {:#x} level {} info {:?}",
                    node.flags, node.level, node.info
                );
            }
            if !node.is_leaf() {
                for (_, value) in &node.entries {
                    *hashed_values.entry(value.len()).or_insert(0u64) += 1;
                    stack.push(u64_at(value, 0).unwrap());
                }
            }
        }
        println!(
            "{label}: (flags, level) -> nodes {flags:?}; index value lengths {hashed_values:?}"
        );
    }
}

#[test]
#[ignore]
fn w0_sibling_records_per_volume() {
    let path = PathBuf::from(std::env::var("APFS_IMAGE").expect("APFS_IMAGE"));
    let base: u64 = std::env::var("APFS_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    for info in ApfsImage::volumes_at(&path, base).unwrap() {
        let Ok(mut image) = ApfsImage::open_volume_read_only_at(&path, base, info.index) else {
            println!(
                "volume {} {:?}: not readable (encrypted)",
                info.index, info.role
            );
            continue;
        };
        let mut counts = [0u64; 5];
        image
            .walk_fs(&mut |key, value| {
                let head = u64_at(key, 0)?;
                match head >> 60 {
                    3 if crate::bytes::u16_at(value, 80)? & 0o170000 == 0o100000 => {
                        counts[0] += 1;
                        if value.len() > 92 {
                            counts[1] += 1;
                        }
                    }
                    5 => counts[2] += 1,
                    6 => counts[3] += 1,
                    12 => counts[4] += 1,
                    _ => {}
                }
                Ok(())
            })
            .unwrap();
        println!(
            "volume {} {:?} sealed {}: regular files {} (with xfields {}), sibling links {}, dstream ids {}, sibling maps {}",
            info.index,
            info.role,
            image.sealed,
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            counts[4]
        );
    }
}

// The shape of a regular file's inode: its fixed fields that do not depend on the file, and its
// extended fields (type, flags, data length).
type InodeShape = (u64, u32, u32, u32, u32, u32, Vec<(u8, u8, usize)>);

fn inode_shape(value: &[u8]) -> InodeShape {
    let (fixed, fields) = crate::fsrec::parse_inode(value).unwrap();
    let u32v = |at: usize| u32::from_le_bytes(fixed[at..at + 4].try_into().unwrap());
    (
        u64::from_le_bytes(fixed[48..56].try_into().unwrap()),
        u32v(56),
        u32v(64),
        u32v(68),
        u32v(72),
        u32v(76),
        fields
            .iter()
            .map(|f| (f.kind, f.flags, f.data.len()))
            .collect(),
    )
}

// Writes ONLY to the copy named by APFS_SCRATCH (its name must contain "scratch"). APFS_IMAGE is
// read-only and gives the kernel-written files the new ones are compared with.
#[test]
#[ignore]
fn w4_write_a_scratch_copy() {
    use crate::ApfsWriter;
    let scratch = PathBuf::from(std::env::var("APFS_SCRATCH").expect("APFS_SCRATCH"));
    assert!(scratch.to_string_lossy().contains("scratch"));
    let sample = PathBuf::from(std::env::var("APFS_IMAGE").expect("APFS_IMAGE"));
    let base: u64 = std::env::var("APFS_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    // A kernel-written file from the sample: two extended fields, no resource fork.
    let mut kernel = None;
    {
        let mut image = ApfsImage::open_volume_read_only_at(&sample, base, 0).unwrap();
        image
            .walk_fs(&mut |key, value| {
                if kernel.is_none()
                    && u64_at(key, 0)? >> 60 == 3
                    && value.len() > 92
                    && crate::bytes::u16_at(value, 80)? & 0o170000 == 0o100000
                {
                    let shape = inode_shape(value);
                    if shape.0 == 0x8000 && shape.2 == 2 && shape.6.len() == 2 {
                        kernel = Some(shape);
                    }
                }
                Ok(())
            })
            .unwrap();
    }
    let kernel = kernel.expect("a kernel-written file");
    println!("kernel inode shape: {kernel:?}");

    let mut writer = ApfsWriter::open(&scratch, base, 0).unwrap();
    writer.create_directory("w4test", 0o755).unwrap();
    writer.create_directory("w4test/sub", 0o755).unwrap();
    writer.create_directory("w4test/many", 0o755).unwrap();
    writer
        .create_file("w4test/hello.txt", b"hello from route B", 0o644)
        .unwrap();
    let big: Vec<u8> = (0..300_000u32).map(|n| (n % 253) as u8).collect();
    writer
        .create_file("w4test/sub/big.bin", &big, 0o755)
        .unwrap();
    writer.symlink("w4test/link", "hello.txt").unwrap();
    for n in 0..400 {
        writer
            .create_file(
                &format!("w4test/many/f{n:03}"),
                format!("file {n}").as_bytes(),
                0o644,
            )
            .unwrap();
    }
    writer
        .create_file("w4test/hello.txt", b"replaced", 0o644)
        .unwrap();
    writer
        .rename("w4test/sub/big.bin", "w4test/big-moved.bin")
        .unwrap();
    assert!(writer.remove("w4test/many/f007").unwrap());
    // Replace a file the restore made, which has a data hash on the sealed volume.
    writer.commit().unwrap();
    drop(writer);

    let mut image = ApfsImage::open_volume_read_only_at(&scratch, base, 0).unwrap();
    assert_eq!(image.read_file("w4test/hello.txt").unwrap(), b"replaced");
    assert_eq!(image.read_file("w4test/big-moved.bin").unwrap(), big);
    assert_eq!(image.read_link("w4test/link").unwrap(), "hello.txt");
    assert_eq!(image.read_dir("w4test/many").unwrap().len(), 399);
    assert_eq!(image.read_file("w4test/many/f399").unwrap(), b"file 399");
    assert!(image.stat("w4test/many/f007").is_err());
    assert_eq!(image.read_dir("w4test/sub").unwrap().len(), 0);
    // The rest of the volume still reads.
    assert!(image.read_dir("usr/lib").unwrap().len() > 10);

    let report = image.verify_seal(None).unwrap();
    println!("after the write: {report:?}");
    assert!(report.seal_broken);
    assert_eq!(
        report
            .recorded_root_hash
            .map(|hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        Some("dc1635c8289631b78da554af3647b8f62703058d85fcd2349213198f9de6a918".to_string())
    );

    // Shape of the new records against the kernel's.
    let mut mine = None;
    let mut counts: BTreeMap<u64, u64> = BTreeMap::new();
    image
        .walk_fs(&mut |key, value| {
            let kind = u64_at(key, 0)? >> 60;
            if kind == 3
                && value.len() > 92
                && crate::bytes::u16_at(value, 80)? & 0o170000 == 0o100000
            {
                let (_, fields) = crate::fsrec::parse_inode(value).unwrap();
                if fields
                    .iter()
                    .any(|f| f.kind == 4 && f.data.starts_with(b"f123\0"))
                {
                    mine = Some(inode_shape(value));
                }
            }
            *counts.entry(kind).or_default() += 0;
            Ok(())
        })
        .unwrap();
    let mine = mine.expect("a new file");
    println!("new inode shape:    {mine:?}");
    // Everything but the length of the name.
    let (mut mine, mut kernel) = (mine, kernel);
    mine.6[0].2 = 0;
    kernel.6[0].2 = 0;
    assert_eq!(mine, kernel);
}
