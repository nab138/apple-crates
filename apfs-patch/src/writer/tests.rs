use std::sync::Mutex;

use super::fixture::{BLOCK, Memory, USED, container, sealed_container};
use super::*;
use crate::bytes::u64_at;
use crate::image::{ApfsImage, FileKind};
use crate::node::Node;

fn writer() -> ApfsWriter<Memory> {
    ApfsWriter::open_with(Memory(Mutex::new(container())), 0, 0).unwrap()
}

fn reader(memory: &Memory) -> ApfsImage<&Memory> {
    ApfsImage::open_volume_read_only_with(memory, 0).unwrap()
}

fn extentref_count(memory: &Memory) -> u64 {
    let bytes = memory.bytes();
    let block = &bytes[13 * BLOCK..14 * BLOCK];
    Node::parse(block, None).unwrap().info.unwrap().key_count
}

#[test]
fn a_fresh_container_opens_and_commits_unchanged_in_effect() {
    let mut writer = writer();
    writer.commit().unwrap();
    let mut image = reader(writer.source());
    assert!(image.read_dir("/").unwrap().is_empty());
}

#[test]
fn files_directories_and_links_read_back() {
    let mut writer = writer();
    writer.create_directory("usr", 0o755).unwrap();
    writer.create_directory("usr/bin", 0o755).unwrap();
    writer.create_file("usr/bin/tool", b"hello", 0o755).unwrap();
    let big: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8).collect();
    writer.create_file("usr/big", &big, 0o644).unwrap();
    writer.create_file("empty", b"", 0o600).unwrap();
    writer.symlink("usr/link", "bin/tool").unwrap();
    writer.commit().unwrap();

    let mut image = reader(writer.source());
    let names: Vec<_> = image
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["empty", "usr"]);
    assert_eq!(image.read_file("usr/bin/tool").unwrap(), b"hello");
    assert_eq!(image.read_file("usr/big").unwrap(), big);
    assert_eq!(
        image.read_file_range("usr/big", 4090, 20).unwrap(),
        big[4090..4110]
    );
    assert!(image.read_file("empty").unwrap().is_empty());
    assert_eq!(image.read_link("usr/link").unwrap(), "bin/tool");
    let stat = image.stat("usr/bin/tool").unwrap();
    assert_eq!(
        (stat.kind, stat.size, stat.mode & 0o777),
        (FileKind::File, 5, 0o755)
    );
    assert_eq!(image.stat("usr").unwrap().kind, FileKind::Directory);
    // The directory's child count follows.
    assert_eq!(image.stat("usr").unwrap().nlink, 3);
    assert_eq!(extentref_count(writer.source()), 2);
}

#[test]
fn allocation_is_recorded_in_the_bitmap_and_the_counters() {
    let mut writer = writer();
    writer.create_file("a", &[1u8; 9000], 0o644).unwrap();
    writer.commit().unwrap();
    let memory = writer.into_source();
    // Re-opening reads the committed space manager: 3 data blocks were taken.
    let again = ApfsWriter::open_with(Memory(Mutex::new(memory.bytes())), 0, 0).unwrap();
    assert_eq!(
        again.spaceman.free_blocks().unwrap(),
        (256 - USED - 3) as u64
    );
    let volume = &again.volume;
    assert_eq!(u64::from_le_bytes(volume[88..96].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(volume[184..192].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(volume[176..184].try_into().unwrap()), 17);
}

#[test]
fn many_files_split_the_tree_and_every_one_reads_back() {
    let mut writer = writer();
    writer.create_directory("d", 0o755).unwrap();
    for n in 0..120 {
        writer
            .create_file(
                &format!("d/file-{n:03}"),
                format!("contents {n}").as_bytes(),
                0o644,
            )
            .unwrap();
    }
    writer.commit().unwrap();
    let next_oid = writer.next_oid;
    assert!(next_oid > 2000, "the tree grew nodes");
    let mut image = reader(writer.source());
    assert_eq!(image.read_dir("d").unwrap().len(), 120);
    for n in [0, 57, 119] {
        let expected = format!("contents {n}");
        assert_eq!(
            image.read_file(&format!("d/file-{n:03}")).unwrap(),
            expected.as_bytes()
        );
    }
    assert_eq!(extentref_count(writer.source()), 120);
}

#[test]
fn replace_remove_and_rename() {
    let mut writer = writer();
    writer.create_directory("a", 0o755).unwrap();
    writer.create_directory("b", 0o755).unwrap();
    writer.create_file("a/f", b"one", 0o644).unwrap();
    writer.create_file("a/f", b"second", 0o600).unwrap();
    writer.create_file("a/g", b"gee", 0o644).unwrap();
    writer.symlink("a/l", "g").unwrap();
    writer.rename("a/f", "b/moved").unwrap();
    writer.rename("a/g", "b/moved").unwrap();
    assert!(writer.remove("a/l").unwrap());
    assert!(!writer.remove("a/l").unwrap());
    writer.commit().unwrap();

    let mut image = reader(writer.source());
    assert!(image.read_dir("a").unwrap().is_empty());
    assert_eq!(image.read_file("b/moved").unwrap(), b"gee");
    assert_eq!(image.stat("a").unwrap().nlink, 0);
    assert_eq!(image.stat("b").unwrap().nlink, 1);
    assert_eq!(extentref_count(writer.source()), 1);

    // A directory moves, and a rename keeps the content.
    writer.rename("b", "a/b").unwrap();
    writer.commit().unwrap();
    let mut image = reader(writer.source());
    assert_eq!(image.read_file("a/b/moved").unwrap(), b"gee");
    assert!(image.stat("b").is_err());
}

#[test]
fn refusals_leave_the_image_alone() {
    let mut writer = writer();
    writer.create_directory("d", 0o755).unwrap();
    writer.create_file("d/f", b"x", 0o644).unwrap();
    assert!(writer.create_directory("d", 0o755).is_err());
    assert!(writer.remove("d").is_err(), "not empty");
    assert!(writer.create_file("d/../x", b"", 0o644).is_err());
    assert!(writer.create_file("missing/x", b"", 0o644).is_err());
    assert!(
        writer.create_file("d", b"", 0o644).is_err(),
        "a directory is in the way"
    );
    assert!(writer.rename("d", "d/inside").is_err());
}

fn sealed_writer() -> ApfsWriter<Memory> {
    ApfsWriter::open_with(Memory(Mutex::new(sealed_container())), 0, 0).unwrap()
}

#[test]
fn a_sealed_volume_takes_files_the_way_the_kernel_writes_them() {
    let mut writer = sealed_writer();
    writer.create_directory("usr", 0o755).unwrap();
    writer.create_directory("usr/lib", 0o755).unwrap();
    let big: Vec<u8> = (0..9000u32).map(|n| (n % 241) as u8).collect();
    writer
        .create_file("usr/lib/hook.dylib", &big, 0o755)
        .unwrap();
    writer.symlink("usr/lib/link", "hook.dylib").unwrap();
    writer.commit().unwrap();

    let mut image = reader(writer.source());
    assert_eq!(image.read_file("usr/lib/hook.dylib").unwrap(), big);
    assert_eq!(image.read_link("usr/lib/link").unwrap(), "hook.dylib");
    // The extents are in the file-extent tree: the file-system tree has none.
    let mut extent_records = 0;
    image
        .walk_fs(&mut |key, _| {
            extent_records += usize::from(u64_at(key, 0)? >> 60 == 8);
            Ok(())
        })
        .unwrap();
    assert_eq!(extent_records, 0);
    let bytes = writer.source().bytes();
    let fext = Node::parse(&bytes[14 * BLOCK..15 * BLOCK], None).unwrap();
    assert_eq!(fext.info.as_ref().unwrap().key_count, 1);
    assert_eq!(fext.entries[0].1.len(), 16);

    // The records of the file: inode, data-stream id, a sibling link and map; the seal is marked
    // broken, with its recorded root hash kept.
    let report = image.verify_seal(None).unwrap();
    assert!(report.seal_broken);
    assert_eq!(report.broken_xid, 5);
    assert_eq!(report.recorded_root_hash, Some([0xAA; 32]));
    let mut kinds = std::collections::BTreeMap::new();
    image
        .walk_fs(&mut |key, _| {
            *kinds.entry(u64_at(key, 0)? >> 60).or_insert(0u32) += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(kinds.get(&5), Some(&1), "one sibling link");
    assert_eq!(kinds.get(&12), Some(&1), "one sibling map");
    assert_eq!(kinds.get(&6), Some(&1), "one data-stream id");
    assert_eq!(extentref_count(writer.source()), 1);
}

#[test]
fn a_sealed_tree_splits_headerless_with_zero_hashes_and_reads_back() {
    let mut writer = sealed_writer();
    writer.create_directory("d", 0o755).unwrap();
    for n in 0..60 {
        writer
            .create_file(
                &format!("d/file-{n:02}"),
                format!("body {n}").as_bytes(),
                0o644,
            )
            .unwrap();
    }
    writer.commit().unwrap();
    let mut image = reader(writer.source());
    assert_eq!(image.read_dir("d").unwrap().len(), 60);
    assert_eq!(image.read_file("d/file-42").unwrap(), b"body 42");
    let report = image.verify_seal(None).unwrap();
    assert!(report.nodes > 1 && report.hashes_checked >= 1);
    // New children carry a zero hash, as the kernel leaves them.
    assert_eq!(report.hashes_wrong, report.hashes_checked);
    let bytes = writer.source().bytes();
    let root = Node::parse(&bytes[9 * BLOCK..10 * BLOCK], None).unwrap();
    assert_eq!(
        root.flags & 0x19,
        0x19,
        "the root is still hashed and headerless"
    );
    assert!(root.entries.iter().all(|(_, value)| value.len() == 40));
}

#[test]
fn removing_and_renaming_on_a_sealed_volume_keep_the_siblings_in_step() {
    let mut writer = sealed_writer();
    writer.create_directory("a", 0o755).unwrap();
    writer.create_directory("b", 0o755).unwrap();
    writer.create_file("a/f", &[1u8; 5000], 0o644).unwrap();
    writer.create_file("a/g", b"gee", 0o644).unwrap();
    writer.rename("a/f", "b/moved").unwrap();
    assert!(writer.remove("a/g").unwrap());
    writer.commit().unwrap();
    let mut image = reader(writer.source());
    assert_eq!(image.read_file("b/moved").unwrap(), vec![1u8; 5000]);
    let mut siblings = Vec::new();
    image
        .walk_fs(&mut |key, value| {
            if u64_at(key, 0)? >> 60 == 5 {
                siblings.push(String::from_utf8_lossy(&value[10..value.len() - 1]).into_owned());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(siblings, ["moved"]);
    let bytes = writer.source().bytes();
    let fext = Node::parse(&bytes[14 * BLOCK..15 * BLOCK], None).unwrap();
    assert_eq!(
        fext.info.unwrap().key_count,
        1,
        "the removed file's extents are gone"
    );
}

#[test]
fn a_full_container_reports_no_space() {
    let mut writer = writer();
    let result = writer.create_file("huge", &vec![0u8; BLOCK * 300], 0o644);
    assert!(matches!(result, Err(ApfsError::NoSpace(_))));
}

#[test]
fn overwriting_a_file_in_place_can_forget_its_data_hashes() {
    let mut writer = sealed_writer();
    writer.create_file("bin", &[7u8; 5000], 0o755).unwrap();
    let id = writer.child(2, "bin").unwrap().unwrap().id;
    let key = [(id | 13 << 60).to_le_bytes(), (1u64 << 56).to_le_bytes()].concat();
    writer.fs_put(key.clone(), vec![1, 0, 32]).unwrap();
    assert!(writer.fs_get(&key).unwrap().is_some());
    assert!(writer.drop_data_hashes("bin").unwrap());
    assert!(writer.fs_get(&key).unwrap().is_none());
    assert!(!writer.drop_data_hashes("bin").unwrap());
    assert!(writer.drop_data_hashes("missing").is_err());
}

fn nx_block_count(bytes: &[u8], block: usize) -> u64 {
    u64::from_le_bytes(
        bytes[block * BLOCK + 40..block * BLOCK + 48]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn growing_extends_the_container_and_its_free_space() {
    let mut writer = writer();
    writer.grow(300).unwrap();
    writer.commit().unwrap();
    let bytes = writer.source().bytes();
    assert_eq!(bytes.len(), 556 * BLOCK);
    assert_eq!(nx_block_count(&bytes, 0), 556);
    assert_eq!(nx_block_count(&bytes, 1), 556);

    // Two new chunks (256 and 44 blocks) have a bitmap each, the first blocks of the new range.
    let mut again = ApfsWriter::open_with(Memory(Mutex::new(bytes)), 0, 0).unwrap();
    assert_eq!(again.spaceman.block_count().unwrap(), 556);
    assert_eq!(
        again.spaceman.free_blocks().unwrap(),
        (256 - USED + 300 - 2) as u64
    );
    let (reported, rows) = {
        let stage = &again.stage;
        again
            .spaceman
            .audit(&mut |block| stage.read(block))
            .unwrap()
    };
    assert_eq!(reported, (256 - USED + 300 - 2) as u64);
    assert_eq!(
        rows.iter()
            .map(|row| (row.1, row.2, row.3))
            .collect::<Vec<_>>(),
        [
            (256, (256 - USED) as u32, (256 - USED) as u32),
            (256, 254, 254),
            (44, 44, 44)
        ]
    );
    // The new bitmaps are blocks 256 and 257, in chunk 1, so the first has two bits set.
    let bytes = again.source().bytes();
    let used = |block: usize| {
        bytes[block * BLOCK..(block + 1) * BLOCK]
            .iter()
            .map(|b| b.count_ones())
            .sum::<u32>()
    };
    assert_eq!((used(256), used(257)), (2, 0));

    // The volume still reads, and files fill the old chunk and run into the new one.
    let big: Vec<u8> = (0..(250 * BLOCK) as u32).map(|n| (n % 253) as u8).collect();
    again.create_file("big", &big, 0o644).unwrap();
    again.commit().unwrap();
    let mut image = reader(again.source());
    assert_eq!(image.read_file("big").unwrap(), big);
    assert_eq!(
        again
            .volume_add(88, 0)
            .and_then(|()| u64_at(&again.volume, 88))
            .unwrap(),
        250
    );
}

#[test]
fn growing_twice_and_refusing_a_trailing_image() {
    let mut writer = writer();
    writer.grow(10).unwrap();
    writer.grow(10).unwrap();
    writer.commit().unwrap();
    assert_eq!(nx_block_count(&writer.source().bytes(), 0), 276);

    let mut trailing = container();
    trailing.extend(vec![1u8; BLOCK]);
    let mut writer = ApfsWriter::open_with(Memory(Mutex::new(trailing)), 0, 0).unwrap();
    assert!(matches!(writer.grow(10), Err(ApfsError::WriteRefused(_))));
    assert_eq!(writer.spaceman.block_count().unwrap(), 256);
}

// A restored iPhone disk, which keeps no bitmap for an entirely free chunk. Work on a copy only:
// `cp --reflink=always Disk.img scratch.img`, then
// `APFS_SCRATCH_IMAGE=scratch.img APFS_BASE=20480 cargo test -p apfs-patch real_image_allocation -- --ignored --nocapture`.
// A file bigger than the free blocks of the chunks that have bitmaps takes blocks from chunks
// that have none.
#[test]
#[ignore]
fn real_image_allocation_from_chunks_with_no_bitmap() {
    use crate::image::VolumeRole;

    let path =
        std::path::PathBuf::from(std::env::var("APFS_SCRATCH_IMAGE").expect("a scratch copy"));
    let base: u64 = std::env::var("APFS_BASE")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20480);
    let index = ApfsImage::volumes_at(&path, base)
        .unwrap()
        .iter()
        .find(|volume| volume.role == VolumeRole::System)
        .map(|volume| volume.index)
        .expect("a System volume");

    // Every chunk's (blocks, free, bitmap address), before and after.
    fn chunks(writer: &mut ApfsWriter<std::fs::File>) -> Vec<(u32, u32, u64)> {
        let stage = &writer.stage;
        let mut read = |block| stage.read(block);
        writer.spaceman.chunk_table(&mut read).unwrap()
    }
    fn audit(writer: &mut ApfsWriter<std::fs::File>) -> (u64, u64, u64) {
        let stage = &writer.stage;
        let (reported, rows) = writer
            .spaceman
            .audit(&mut |block| stage.read(block))
            .unwrap();
        let info = rows.iter().map(|row| u64::from(row.2)).sum();
        let shown = rows.iter().map(|row| u64::from(row.3)).sum();
        (reported, info, shown)
    }

    let mut writer = ApfsWriter::open(&path, base, index).unwrap();
    let before = chunks(&mut writer);
    let (reported, info, shown) = audit(&mut writer);
    assert_eq!((reported, info), (reported, reported));
    assert_eq!(shown, reported);
    let bare = before
        .iter()
        .filter(|chunk| chunk.2 == 0 && chunk.1 == chunk.0)
        .count();
    println!(
        "{} chunks, {bare} entirely free with no bitmap, {reported} blocks free",
        before.len()
    );
    assert!(bare > 0, "this image has chunks with no bitmap");
    let with_bitmap_free: u64 = before
        .iter()
        .filter(|chunk| chunk.2 != 0)
        .map(|chunk| u64::from(chunk.1))
        .sum();

    let blocks = with_bitmap_free + 70_000;
    let contents: Vec<u8> = (0..blocks * BLOCK as u64)
        .map(|n| (n.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    writer
        .create_file("antarctic-spaceman-probe", &contents, 0o644)
        .unwrap();
    writer.commit().unwrap();
    drop(writer);

    let mut again = ApfsWriter::open(&path, base, index).unwrap();
    let after = chunks(&mut again);
    let made: Vec<_> = before
        .iter()
        .zip(&after)
        .enumerate()
        .filter(|(_, (was, now))| was.2 == 0 && now.2 != 0)
        .map(|(chunk, (_, now))| (chunk, *now))
        .collect();
    println!("{} bitmaps made, first {:?}", made.len(), made.first());
    assert!(!made.is_empty());
    let (reported_after, info_after, shown_after) = audit(&mut again);
    assert_eq!(info_after, reported_after);
    assert_eq!(shown_after, reported_after);
    assert!(reported_after < reported - blocks + 1000);
    assert!(reported - reported_after >= blocks);
    // The new bitmaps are blocks of the internal pool that its bitmap names.
    let ip = again
        .spaceman
        .ip_blocks(&mut |block| again.stage.read(block))
        .unwrap();
    for (_, now) in &made {
        assert!(ip.contains(&now.2), "bitmap {} is in the pool", now.2);
    }
    drop(again);

    let mut image = ApfsImage::open_volume_read_only_at(&path, base, index).unwrap();
    assert_eq!(
        image.stat("antarctic-spaceman-probe").unwrap().size,
        contents.len() as u64
    );
    let read = image.read_file("antarctic-spaceman-probe").unwrap();
    assert!(read == contents, "the file reads back");
}

// The records of the volume's object map (block 8) for `oid`: `(xid, flags, block)`.
fn omap_records(memory: &Memory, oid: u64) -> Vec<(u64, u32, u64)> {
    let bytes = memory.bytes();
    let node = Node::parse(
        &bytes[8 * BLOCK..9 * BLOCK],
        Some(crate::node::FixedSizes { key: 16, value: 16 }),
    )
    .unwrap();
    node.entries
        .iter()
        .filter(|(key, _)| u64_at(key, 0).unwrap() == oid)
        .map(|(key, value)| {
            (
                u64_at(key, 8).unwrap(),
                u32::from_le_bytes(value[..4].try_into().unwrap()),
                u64_at(value, 8).unwrap(),
            )
        })
        .collect()
}

#[test]
fn a_hashed_node_edited_in_place_is_mapped_again_at_the_containers_transaction() {
    let mut writer = sealed_writer();
    // The root of the file-system tree (object 1027, block 9) was sealed in transaction 3.
    assert_eq!(omap_records(writer.source(), 1027), [(3, 8, 9)]);
    writer.create_file("a", b"one", 0o644).unwrap();
    writer.create_file("b", b"two", 0o644).unwrap();
    writer.commit().unwrap();
    // Same block, the same flags (no header), and the writer's transaction (5), once.
    assert_eq!(omap_records(writer.source(), 1027), [(3, 8, 9), (5, 8, 9)]);
    let mut image = reader(writer.source());
    assert_eq!(image.read_file("a").unwrap(), b"one");
    assert_eq!(image.read_file("b").unwrap(), b"two");

    // A writer that opens it again sees a node newer than the seal, and adds nothing.
    let memory = writer.into_source();
    let mut again = ApfsWriter::open_with(Memory(Mutex::new(memory.bytes())), 0, 0).unwrap();
    again.create_file("c", b"three", 0o644).unwrap();
    again.commit().unwrap();
    assert_eq!(omap_records(again.source(), 1027), [(3, 8, 9), (5, 8, 9)]);
}

#[test]
fn a_tree_that_is_not_hashed_gets_no_new_mappings() {
    let mut writer = writer();
    writer.create_file("a", b"one", 0o644).unwrap();
    writer.commit().unwrap();
    assert_eq!(omap_records(writer.source(), 1027), [(5, 0, 9)]);
}

#[test]
fn every_hashed_node_a_split_edits_stays_newer_than_the_seal() {
    let mut writer = sealed_writer();
    for n in 0..150 {
        writer
            .create_file(&format!("file-{n:03}"), b"x", 0o644)
            .unwrap();
    }
    writer.commit().unwrap();
    let bytes = writer.source().bytes();
    let node = Node::parse(
        &bytes[8 * BLOCK..9 * BLOCK],
        Some(crate::node::FixedSizes { key: 16, value: 16 }),
    )
    .unwrap();
    // The omap root may itself have split; the fixture's stays one leaf for this many nodes.
    let mut latest = std::collections::BTreeMap::new();
    for (key, _) in &node.entries {
        let (oid, xid) = (u64_at(key, 0).unwrap(), u64_at(key, 8).unwrap());
        latest
            .entry(oid)
            .and_modify(|seen: &mut u64| *seen = (*seen).max(xid))
            .or_insert(xid);
    }
    for (oid, xid) in latest.range(1027..2000) {
        assert!(
            *xid > 3,
            "object {oid} resolves at {xid}, which is not newer than the seal"
        );
    }
}
