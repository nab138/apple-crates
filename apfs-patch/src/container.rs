use crate::bytes::{u32_at, u64_at};
use crate::checksum::verify_object;
use crate::error::{ApfsError, Result};
use crate::object::{OBJECT_TYPE_NX_SUPERBLOCK, ObjPhys};

// nx_superblock. 'NXSB' little-endian.
const NX_MAGIC: u32 = 0x4253_584E;
const NX_MAX_FILE_SYSTEMS: usize = 100;

pub(crate) struct Superblock {
    pub omap_phys: u64,
    pub fs_oids: Vec<u64>,
}

/// The container block size, read from the working superblock at block 0.
pub(crate) fn block_size(first_block: &[u8]) -> Result<u32> {
    let magic = u32_at(first_block, 32)?;
    if magic != NX_MAGIC {
        return Err(ApfsError::NotAContainer(magic));
    }
    let size = u32_at(first_block, 36)?;
    if !(512..=65536).contains(&size) || !size.is_power_of_two() {
        return Err(ApfsError::BlockSize(size));
    }
    Ok(size)
}

fn parse(block: &[u8]) -> Result<Superblock> {
    // nx_omap_oid at 160 (a physical address), nx_fs_oid[] at 184 (virtual ids, zero = empty slot).
    let omap_phys = u64_at(block, 160)?;
    let mut fs_oids = Vec::new();
    for index in 0..NX_MAX_FILE_SYSTEMS {
        let oid = u64_at(block, 184 + index * 8)?;
        if oid != 0 {
            fs_oids.push(oid);
        }
    }
    Ok(Superblock { omap_phys, fs_oids })
}

/// Resolve the container to the latest checkpoint superblock.
///
/// Block 0 is the working copy; the checkpoint descriptor area holds one superblock per committed
/// transaction. We take the highest-xid superblock whose checksum is valid, falling back to block 0
/// (a cleanly written image usually has them agree).
pub(crate) fn latest(
    block_zero: &[u8],
    read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
) -> Result<Superblock> {
    let desc_base = u64_at(block_zero, 112)?;
    // nx_xp_desc_blocks: the high bit flags a tree-shaped descriptor area, which a restore ramdisk
    // never uses; mask it off and treat the area as contiguous.
    let desc_blocks = u32_at(block_zero, 104)? & 0x7FFF_FFFF;

    let mut best_xid = ObjPhys::parse(block_zero)?.xid;
    let mut best = parse(block_zero)?;
    let mut saw_valid = verify_object(block_zero);

    for index in 0..u64::from(desc_blocks) {
        let address = match desc_base.checked_add(index) {
            Some(address) => address,
            None => break,
        };
        let block = read_block(address)?;
        if !verify_object(&block) {
            continue;
        }
        let header = ObjPhys::parse(&block)?;
        if header.kind() != OBJECT_TYPE_NX_SUPERBLOCK || u32_at(&block, 32)? != NX_MAGIC {
            continue;
        }
        if !saw_valid || header.xid >= best_xid {
            best_xid = header.xid;
            best = parse(&block)?;
            saw_valid = true;
        }
    }

    if saw_valid {
        Ok(best)
    } else {
        Err(ApfsError::NoCheckpoint)
    }
}
