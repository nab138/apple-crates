use crate::bytes::{sub, u16_at, u32_at, u64_at};
use crate::error::{ApfsError, Result};

// apfs_superblock (APSB). 'APSB' little-endian.
const APSB_MAGIC: u32 = 0x4253_5041;
// apfs_incompatible_features bit: the volume carries a sealed (read-only, hash-sealed) tree.
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;
// apfs_fs_flags bit: the volume's file contents are not encrypted.
const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;

// Object storage bits of a tree's type: the root id is a physical address when this is set.
const OBJ_PHYSICAL: u32 = 0x4000_0000;
const OBJ_STORAGE_MASK: u32 = 0xC000_0000;

pub(crate) struct Volume {
    pub omap_phys: u64,     // apfs_omap_oid, a physical address
    pub root_tree_oid: u64, // apfs_root_tree_oid, a virtual id resolved through the volume omap
    pub integrity_oid: u64, // apfs_integrity_meta_oid, a virtual id; zero on an unsealed volume
    pub fext_tree_oid: u64, // apfs_fext_tree_oid, where a sealed volume keeps its file extents
    pub fext_tree_physical: bool,
    pub snap_meta_tree_oid: u64, // apfs_snap_meta_tree_oid, zero when the volume has no snapshots
    pub snap_meta_tree_physical: bool,
    pub name: String,
    pub role: u16,
    pub sealed: bool,
    pub encrypted: bool,
}

pub(crate) fn parse(block: &[u8]) -> Result<Volume> {
    let magic = u32_at(block, 32)?;
    if magic != APSB_MAGIC {
        return Err(ApfsError::NotAVolume(magic));
    }
    let incompat = u64_at(block, 56)?;
    let omap_phys = u64_at(block, 128)?;
    let root_tree_oid = u64_at(block, 136)?;
    let fs_flags = u64_at(block, 264)?;
    // apfs_volname at 704 is 256 bytes, NUL-terminated; apfs_role at 964; the fext tree id and type
    // follow the integrity metadata id at 1024.
    let name_bytes = sub(block, 704, 256)?;
    let name_end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    Ok(Volume {
        omap_phys,
        root_tree_oid,
        integrity_oid: u64_at(block, 1024)?,
        fext_tree_oid: u64_at(block, 1032)?,
        fext_tree_physical: u32_at(block, 1040)? & OBJ_STORAGE_MASK == OBJ_PHYSICAL,
        snap_meta_tree_oid: u64_at(block, 152)?,
        snap_meta_tree_physical: u32_at(block, 124)? & OBJ_STORAGE_MASK == OBJ_PHYSICAL,
        name: String::from_utf8_lossy(&name_bytes[..name_end]).into_owned(),
        role: u16_at(block, 964)?,
        sealed: incompat & APFS_INCOMPAT_SEALED_VOLUME != 0,
        encrypted: fs_flags & APFS_FS_UNENCRYPTED == 0,
    })
}
