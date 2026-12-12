use crate::bytes::{u32_at, u64_at};
use crate::error::{ApfsError, Result};

// apfs_superblock (APSB). 'APSB' little-endian.
const APSB_MAGIC: u32 = 0x4253_5041;
// apfs_incompatible_features bit: the volume carries a sealed (read-only, hash-sealed) tree.
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;
// apfs_fs_flags bit: the volume's file contents are not encrypted.
const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;

pub(crate) struct Volume {
    pub omap_phys: u64,     // apfs_omap_oid, a physical address
    pub root_tree_oid: u64, // apfs_root_tree_oid, a virtual id resolved through the volume omap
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
    Ok(Volume {
        omap_phys,
        root_tree_oid,
        sealed: incompat & APFS_INCOMPAT_SEALED_VOLUME != 0,
        encrypted: fs_flags & APFS_FS_UNENCRYPTED == 0,
    })
}
