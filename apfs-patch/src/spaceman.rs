//! The space manager: which blocks of the container are in use, and taking more of them.
//!
//! The container's blocks are split into chunks. Each chunk has a `chunk_info` (in a chunk-info
//! block) with a free count and the address of a bitmap, one bit per block, 1 for in use. The
//! space manager object itself is ephemeral: it sits in the checkpoint data area, found through
//! the checkpoint map of the latest checkpoint.
//!
//! This only takes blocks. Nothing is ever given back, since freed blocks go through a free queue
//! that only makes sense inside a running transaction, and what an offline writer replaces may
//! still belong to a snapshot. A chunk that is entirely free has no bitmap on a restored image;
//! taking from it makes one, in a block of the internal pool. A container with chunk-info address
//! blocks (those start beyond several terabytes) is refused rather than guessed at.

use std::collections::{BTreeMap, BTreeSet};

use crate::bytes::{u16_at, u32_at, u64_at};
use crate::checksum::{seal_object, verify_object};
use crate::container::Superblock;
use crate::error::{ApfsError, Result};
use crate::object::ObjPhys;

const OBJECT_TYPE_CHECKPOINT_MAP: u16 = 0x000c;
const OBJECT_TYPE_SPACEMAN: u16 = 0x0005;

// spaceman_phys_t, main device only.
const SM_BLOCK_SIZE: usize = 32;
const SM_BLOCKS_PER_CHUNK: usize = 36;
const SM_CHUNKS_PER_CIB: usize = 40;
const SM_MAIN: usize = 48;
const SM_MAIN_BLOCK_COUNT: usize = SM_MAIN;
const SM_MAIN_CHUNK_COUNT: usize = SM_MAIN + 8;
const SM_MAIN_CIB_COUNT: usize = SM_MAIN + 16;
const SM_MAIN_CAB_COUNT: usize = SM_MAIN + 20;
const SM_MAIN_FREE_COUNT: usize = SM_MAIN + 24;
const SM_MAIN_ADDR_OFFSET: usize = SM_MAIN + 32;
// The second device (a fusion drive's slow tier) follows the main one, 48 bytes on.
const SM_TIER2: usize = SM_MAIN + 48;

// The internal pool, where the kernel keeps chunk-info blocks and bitmaps, and the ring of
// bitmaps that say which of its blocks are in use. Offsets checked against a restored iPhone
// image: the bitmap at ring slot `current` was exactly the pool blocks its chunk-info blocks and
// bitmaps and its free queue name.
const SM_IP_BLOCK_COUNT: usize = 152;
const SM_IP_BM_SIZE_BLOCKS: usize = 160;
const SM_IP_BM_BLOCK_COUNT: usize = 164;
const SM_IP_BM_BASE: usize = 168;
const SM_IP_BASE: usize = 176;
// The ring's free list (head and tail slots), then offsets in this object: the current slot's
// number, and the array of next-free slots (0xffff ends the list).
const SM_IP_BM_FREE_HEAD: usize = 320;
const SM_IP_BM_FREE_TAIL: usize = 322;
const SM_IP_BITMAP_OFFSET: usize = 328;
const SM_IP_BM_FREE_NEXT_OFFSET: usize = 332;
const SM_IP_END: usize = 344;

// chunk_info_block_t: an object header, the block's index, the entry count, then 32-byte entries.
const CIB_INDEX: usize = 32;
const CIB_COUNT: usize = 36;
const CIB_ENTRIES: usize = 40;
const CHUNK_INFO_SIZE: usize = 32;
const CI_XID: usize = 0;
const CI_ADDR: usize = 8;
const CI_BLOCK_COUNT: usize = 16;
const CI_FREE_COUNT: usize = 20;
const CI_BITMAP_ADDR: usize = 24;

/// Where the latest checkpoint keeps the ephemeral object `oid` of type `kind`: its address and
/// its size in bytes.
pub(crate) fn find_ephemeral(
    superblock: &Superblock,
    read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
    oid: u64,
    kind: u16,
) -> Result<(u64, u32)> {
    let mut best: Option<(u64, u64, u32)> = None;
    for index in 0..u64::from(superblock.desc_blocks) {
        let Some(address) = superblock.desc_base.checked_add(index) else {
            break;
        };
        let block = read_block(address)?;
        if !verify_object(&block) {
            continue;
        }
        let header = ObjPhys::parse(&block)?;
        if header.kind() != OBJECT_TYPE_CHECKPOINT_MAP || header.xid > superblock.xid {
            continue;
        }
        let count = u32_at(&block, 36)? as usize;
        for entry in 0..count {
            let at = 40 + entry * 40;
            let (cpm_type, size) = (u32_at(&block, at)?, u32_at(&block, at + 8)?);
            if u64_at(&block, at + 24)? == oid && (cpm_type & 0xFFFF) as u16 == kind {
                let paddr = u64_at(&block, at + 32)?;
                if best.is_none_or(|(xid, _, _)| header.xid >= xid) {
                    best = Some((header.xid, paddr, size));
                }
            }
        }
    }
    best.map(|(_, paddr, size)| (paddr, size))
        .ok_or(ApfsError::Btree(
            "the checkpoint map has no entry for the space manager",
        ))
}

/// Where the space manager is, for [`Spaceman::load`].
pub(crate) fn find_spaceman(
    superblock: &Superblock,
    read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
) -> Result<(u64, u32)> {
    find_ephemeral(
        superblock,
        read_block,
        superblock.spaceman_oid,
        OBJECT_TYPE_SPACEMAN,
    )
}

struct Cib {
    paddr: u64,
    block: Vec<u8>,
}

/// The internal pool's bitmap as the ring holds it now: one bit per pool block, 1 in use.
struct IpBitmap {
    paddr: u64,
    bits: Vec<u8>,
    base: u64,
    blocks: u64,
    dirty: bool,
}

/// The space manager of a container, with the allocations made since it was loaded.
pub(crate) struct Spaceman {
    paddr: u64,
    object: Vec<u8>,
    block_size: usize,
    blocks_per_chunk: u64,
    chunks_per_cib: u64,
    chunk_count: u64,
    cib_count: u32,
    addr_offset: usize,
    cibs: BTreeMap<u32, Cib>,
    bitmaps: BTreeMap<u64, Vec<u8>>,
    dirty_cibs: BTreeSet<u32>,
    dirty_bitmaps: BTreeSet<u64>,
    ip: Option<IpBitmap>,
    cursor: u64,
}

impl Spaceman {
    /// Read the space manager object at `paddr` (`size` bytes). `read_block` reads a block with no
    /// checksum check, since bitmaps have none.
    pub fn load(
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        paddr: u64,
        size: u32,
    ) -> Result<Spaceman> {
        let first = read_block(paddr)?;
        let block_size = first.len();
        let blocks = (size as usize).div_ceil(block_size).max(1);
        let mut object = first;
        for extra in 1..blocks as u64 {
            object.extend(read_block(paddr + extra)?);
        }
        if !verify_object(&object) || ObjPhys::parse(&object)?.kind() != OBJECT_TYPE_SPACEMAN {
            return Err(ApfsError::Checksum {
                what: "space manager",
                block: paddr,
            });
        }
        if u32_at(&object, SM_BLOCK_SIZE)? as usize != block_size {
            return Err(ApfsError::Btree(
                "the space manager block size differs from the container's",
            ));
        }
        if u32_at(&object, SM_MAIN_CAB_COUNT)? != 0 {
            return Err(ApfsError::WriteRefused(
                "the space manager uses chunk-info address blocks, which this writer does not read",
            ));
        }
        let blocks_per_chunk = u64::from(u32_at(&object, SM_BLOCKS_PER_CHUNK)?);
        if blocks_per_chunk == 0 || blocks_per_chunk.div_ceil(8) > block_size as u64 {
            return Err(ApfsError::Btree("the space manager chunk size is unusable"));
        }
        Ok(Spaceman {
            paddr,
            block_size,
            blocks_per_chunk,
            chunks_per_cib: u64::from(u32_at(&object, SM_CHUNKS_PER_CIB)?).max(1),
            chunk_count: u64_at(&object, SM_MAIN_CHUNK_COUNT)?,
            cib_count: u32_at(&object, SM_MAIN_CIB_COUNT)?,
            addr_offset: u32_at(&object, SM_MAIN_ADDR_OFFSET)? as usize,
            object,
            cibs: BTreeMap::new(),
            bitmaps: BTreeMap::new(),
            dirty_cibs: BTreeSet::new(),
            dirty_bitmaps: BTreeSet::new(),
            ip: None,
            cursor: 0,
        })
    }

    /// The blocks the space manager covers.
    pub fn block_count(&self) -> Result<u64> {
        u64_at(&self.object, SM_MAIN_BLOCK_COUNT)
    }

    /// The free blocks the space manager reports.
    pub fn free_blocks(&self) -> Result<u64> {
        u64_at(&self.object, SM_MAIN_FREE_COUNT)
    }

    fn cib(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        index: u32,
    ) -> Result<&mut Cib> {
        if !self.cibs.contains_key(&index) {
            if index >= self.cib_count {
                return Err(ApfsError::Btree(
                    "a chunk lies beyond the chunk-info blocks",
                ));
            }
            let slot = self.addr_offset + index as usize * 8;
            let paddr = u64_at(&self.object, slot)?;
            let block = read_block(paddr)?;
            if !verify_object(&block) {
                return Err(ApfsError::Checksum {
                    what: "chunk-info block",
                    block: paddr,
                });
            }
            self.cibs.insert(index, Cib { paddr, block });
        }
        self.cibs
            .get_mut(&index)
            .ok_or(ApfsError::Btree("a chunk-info block was not kept"))
    }

    // The chunk's entry: (its cib, the entry's offset in it).
    fn chunk(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        chunk: u64,
    ) -> Result<(u32, usize)> {
        let index = (chunk / self.chunks_per_cib) as u32;
        let within = (chunk % self.chunks_per_cib) as usize;
        let cib = self.cib(read_block, index)?;
        if within >= u32_at(&cib.block, CIB_COUNT)? as usize {
            return Err(ApfsError::Btree(
                "a chunk is missing from its chunk-info block",
            ));
        }
        Ok((index, CIB_ENTRIES + within * CHUNK_INFO_SIZE))
    }

    /// Whether `block` is in use.
    #[allow(dead_code)]
    pub fn is_allocated(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        block: u64,
    ) -> Result<bool> {
        let chunk = block / self.blocks_per_chunk;
        if chunk >= self.chunk_count {
            return Err(ApfsError::Btree("a block lies beyond the last chunk"));
        }
        let (index, at) = self.chunk(read_block, chunk)?;
        let bitmap_addr = u64_at(&self.cibs[&index].block, at + CI_BITMAP_ADDR)?;
        if bitmap_addr == 0 {
            return Ok(false);
        }
        let bit = (block % self.blocks_per_chunk) as usize;
        let bitmap = self.bitmap(read_block, bitmap_addr)?;
        Ok(bitmap[bit / 8] & (1 << (bit % 8)) != 0)
    }

    fn bitmap(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        paddr: u64,
    ) -> Result<&mut Vec<u8>> {
        match self.bitmaps.entry(paddr) {
            std::collections::btree_map::Entry::Occupied(slot) => Ok(slot.into_mut()),
            std::collections::btree_map::Entry::Vacant(slot) => Ok(slot.insert(read_block(paddr)?)),
        }
    }

    /// Give a chunk that has no bitmap one. The kernel leaves the bitmap out of a chunk that is
    /// entirely free, and one has to be there before a block of it can be taken. Its block is
    /// taken from the internal pool, as the kernel does, with the pool's bitmap changed in place
    /// like the chunk bitmaps are. Returns the bitmap's address. A chunk that is only partly free
    /// without a bitmap is refused, since which blocks are in use is then unknown.
    fn materialize(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        index: u32,
        at: usize,
    ) -> Result<u64> {
        let block = &self.cibs[&index].block;
        let (blocks, free) = (
            u32_at(block, at + CI_BLOCK_COUNT)?,
            u32_at(block, at + CI_FREE_COUNT)?,
        );
        if free != blocks {
            return Err(ApfsError::WriteRefused(
                "a chunk with no bitmap is partly in use, so its bitmap cannot be made",
            ));
        }
        let paddr = self.ip_take(read_block)?;
        self.bitmaps.insert(paddr, vec![0u8; self.block_size]);
        self.dirty_bitmaps.insert(paddr);
        let cib = self.cib(read_block, index)?;
        cib.block[at + CI_BITMAP_ADDR..at + CI_BITMAP_ADDR + 8]
            .copy_from_slice(&paddr.to_le_bytes());
        self.dirty_cibs.insert(index);
        Ok(paddr)
    }

    // The ring slot that holds the internal pool's current bitmap, read and checked: the slots
    // the free list names, and the current one, must be the whole ring.
    fn ip_load(&mut self, read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>) -> Result<()> {
        if self.ip.is_some() {
            return Ok(());
        }
        let refused = |why| ApfsError::WriteRefused(why);
        let blocks = u64_at(&self.object, SM_IP_BLOCK_COUNT)?;
        if blocks == 0 || self.object.len() < SM_IP_END {
            return Err(refused(
                "the space manager has no internal pool to take a bitmap block from",
            ));
        }
        let (size, ring) = (
            u32_at(&self.object, SM_IP_BM_SIZE_BLOCKS)?,
            u32_at(&self.object, SM_IP_BM_BLOCK_COUNT)? as usize,
        );
        let unusual =
            refused("the internal pool's bitmap ring is not in a layout this writer reads");
        if size != 1 || ring < 2 || blocks > self.block_size as u64 * 8 {
            return Err(unusual);
        }
        let next_at = u32_at(&self.object, SM_IP_BM_FREE_NEXT_OFFSET)? as usize;
        let current_at = u32_at(&self.object, SM_IP_BITMAP_OFFSET)? as usize;
        let current = u32_at(&self.object, current_at)? as usize;
        if current >= ring || next_at + ring * 2 > self.object.len() {
            return Err(unusual);
        }
        let mut seen = vec![false; ring];
        seen[current] = true;
        let mut slot = usize::from(u16_at(&self.object, SM_IP_BM_FREE_HEAD)?);
        let tail = usize::from(u16_at(&self.object, SM_IP_BM_FREE_TAIL)?);
        for _ in 0..ring - 1 {
            if slot >= ring || seen[slot] {
                return Err(unusual);
            }
            seen[slot] = true;
            let next = usize::from(u16_at(&self.object, next_at + slot * 2)?);
            if next == 0xFFFF {
                if slot != tail {
                    return Err(unusual);
                }
                break;
            }
            slot = next;
        }
        if seen.contains(&false) {
            return Err(unusual);
        }
        let paddr = u64_at(&self.object, SM_IP_BM_BASE)? + current as u64;
        let bits = read_block(paddr)?;
        self.ip = Some(IpBitmap {
            paddr,
            bits,
            base: u64_at(&self.object, SM_IP_BASE)?,
            blocks,
            dirty: false,
        });
        Ok(())
    }

    // Take the first free block of the internal pool.
    fn ip_take(&mut self, read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>) -> Result<u64> {
        self.ip_load(read_block)?;
        let ip = self
            .ip
            .as_mut()
            .ok_or(ApfsError::Btree("the internal pool bitmap was not kept"))?;
        let free = (0..ip.blocks).find(|bit| ip.bits[(bit / 8) as usize] & (1 << (bit % 8)) == 0);
        let bit = free.ok_or(ApfsError::NoSpace(1))?;
        ip.bits[(bit / 8) as usize] |= 1 << (bit % 8);
        ip.dirty = true;
        Ok(ip.base + bit)
    }

    /// Take a run of free blocks: the first free block from where the last allocation ended, and
    /// as many after it as are free, up to `wanted` and the end of its chunk. Returns the first
    /// block and the length (at least 1). [`ApfsError::NoSpace`] when nothing is free.
    pub fn allocate(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        wanted: u64,
    ) -> Result<(u64, u64)> {
        if wanted == 0 {
            return Err(ApfsError::WriteRefused("an allocation of no blocks"));
        }
        for step in 0..self.chunk_count {
            let chunk = (self.cursor + step) % self.chunk_count;
            let (index, at) = self.chunk(read_block, chunk)?;
            let block = &self.cibs[&index].block;
            let (blocks, free, bitmap_addr) = (
                u64::from(u32_at(block, at + CI_BLOCK_COUNT)?),
                u32_at(block, at + CI_FREE_COUNT)?,
                u64_at(block, at + CI_BITMAP_ADDR)?,
            );
            if free == 0 {
                continue;
            }
            let bitmap_addr = if bitmap_addr == 0 {
                self.materialize(read_block, index, at)?
            } else {
                bitmap_addr
            };
            let bitmap = self.bitmap(read_block, bitmap_addr)?;
            let used = |bit: u64| bitmap[(bit / 8) as usize] & (1 << (bit % 8)) != 0;
            let Some(first) = (0..blocks).find(|bit| !used(*bit)) else {
                continue;
            };
            let mut length = 0;
            while first + length < blocks && length < wanted && !used(first + length) {
                length += 1;
            }
            for bit in first..first + length {
                bitmap[(bit / 8) as usize] |= 1 << (bit % 8);
            }
            self.dirty_bitmaps.insert(bitmap_addr);

            let cib = self.cib(read_block, index)?;
            let remaining = free - length as u32;
            cib.block[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4]
                .copy_from_slice(&remaining.to_le_bytes());
            self.dirty_cibs.insert(index);
            let total = self.free_blocks()?.saturating_sub(length);
            self.object[SM_MAIN_FREE_COUNT..SM_MAIN_FREE_COUNT + 8]
                .copy_from_slice(&total.to_le_bytes());
            self.cursor = chunk;
            return Ok((chunk * self.blocks_per_chunk + first, length));
        }
        Err(ApfsError::NoSpace(wanted))
    }

    /// Mark `block` in use, which must be free: the same bookkeeping as [`Spaceman::allocate`],
    /// for a block chosen by the caller.
    fn take(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        block: u64,
    ) -> Result<()> {
        let (index, at) = self.chunk(read_block, block / self.blocks_per_chunk)?;
        let entry = &self.cibs[&index].block;
        let (free, mut bitmap_addr) = (
            u32_at(entry, at + CI_FREE_COUNT)?,
            u64_at(entry, at + CI_BITMAP_ADDR)?,
        );
        if free == 0 {
            return Err(ApfsError::WriteRefused("a block to take is already in use"));
        }
        if bitmap_addr == 0 {
            bitmap_addr = self.materialize(read_block, index, at)?;
        }
        let bit = (block % self.blocks_per_chunk) as usize;
        let bitmap = self.bitmap(read_block, bitmap_addr)?;
        if bitmap[bit / 8] & (1 << (bit % 8)) != 0 {
            return Err(ApfsError::WriteRefused("a block to take is already in use"));
        }
        bitmap[bit / 8] |= 1 << (bit % 8);
        self.dirty_bitmaps.insert(bitmap_addr);
        let cib = self.cib(read_block, index)?;
        cib.block[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4]
            .copy_from_slice(&(free - 1).to_le_bytes());
        self.dirty_cibs.insert(index);
        let total = self.free_blocks()?.saturating_sub(1);
        self.object[SM_MAIN_FREE_COUNT..SM_MAIN_FREE_COUNT + 8]
            .copy_from_slice(&total.to_le_bytes());
        Ok(())
    }

    /// Extend the main device by `blocks` blocks, all free, and return the new block count.
    ///
    /// The last chunk is filled up first, then new chunks follow. The new chunks' bitmaps, and
    /// the chunk-info blocks the new chunks need beyond the last one's room, are the first blocks
    /// of the new range (taken like any allocation), so growing never needs a block that is
    /// already in use and the free count rises by `blocks` less those. Refused, with nothing
    /// changed: a fusion tier, a layout that does not agree with itself, chunk-info address
    /// blocks, no room in the address array for another chunk-info block, or a range too small
    /// for its own bitmaps. Writing the larger block count to the container superblock and
    /// making the image that long is the caller's.
    pub fn grow(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
        blocks: u64,
    ) -> Result<u64> {
        if blocks == 0 {
            return Err(ApfsError::WriteRefused("a growth of no blocks"));
        }
        if u64_at(&self.object, SM_TIER2)? != 0 || u32_at(&self.object, SM_TIER2 + 16)? != 0 {
            return Err(ApfsError::WriteRefused(
                "the space manager has a second (fusion) tier, which this writer does not grow",
            ));
        }
        let (per_chunk, per_cib) = (self.blocks_per_chunk, self.chunks_per_cib);
        if CIB_ENTRIES as u64 + per_cib * CHUNK_INFO_SIZE as u64 > self.block_size as u64 {
            return Err(ApfsError::Btree(
                "the space manager's chunk-info blocks cannot hold their entries",
            ));
        }
        let old_total = self.block_count()?;
        if self.chunk_count != old_total.div_ceil(per_chunk)
            || u64::from(self.cib_count) != self.chunk_count.div_ceil(per_cib)
        {
            return Err(ApfsError::WriteRefused(
                "the space manager's chunk and chunk-info counts do not match its block count",
            ));
        }
        let new_total = old_total
            .checked_add(blocks)
            .ok_or(ApfsError::WriteRefused(
                "the growth overflows the block count",
            ))?;
        let new_chunk_count = new_total.div_ceil(per_chunk);
        let new_cib_count = u32::try_from(new_chunk_count.div_ceil(per_cib))
            .map_err(|_| ApfsError::WriteRefused("the growth needs too many chunk-info blocks"))?;
        let (new_chunks, new_cibs) = (
            new_chunk_count - self.chunk_count,
            u64::from(new_cib_count - self.cib_count),
        );
        let slots = (self.object.len().saturating_sub(self.addr_offset) / 8) as u64;
        if u64::from(new_cib_count) > slots {
            return Err(ApfsError::WriteRefused(
                "the space manager's chunk-info address array has no room for another chunk-info block",
            ));
        }
        for slot in self.cib_count..new_cib_count {
            if u64_at(&self.object, self.addr_offset + slot as usize * 8)? != 0 {
                return Err(ApfsError::WriteRefused(
                    "the space manager's chunk-info address array is not empty past its last block",
                ));
            }
        }
        let metadata = new_chunks + new_cibs;
        if metadata > blocks {
            return Err(ApfsError::WriteRefused(
                "the new range is too small for its own chunk-info blocks and bitmaps",
            ));
        }
        // The last chunk, when it is not full, takes the first of the new blocks.
        let mut fill = 0;
        if self.chunk_count > 0 && old_total % per_chunk != 0 {
            fill = (per_chunk - old_total % per_chunk).min(blocks);
            let (index, at) = self.chunk(read_block, self.chunk_count - 1)?;
            if u64_at(&self.cibs[&index].block, at + CI_BITMAP_ADDR)? == 0 {
                return Err(ApfsError::WriteRefused(
                    "a chunk with no bitmap cannot be extended",
                ));
            }
        }
        let template = if new_cibs > 0 {
            let first = self.cib(read_block, 0)?;
            Some(first.block[..32].to_vec())
        } else {
            None
        };

        // Nothing below can refuse.
        if fill > 0 {
            let (index, at) = self.chunk(read_block, self.chunk_count - 1)?;
            let entry = &self.cibs[&index].block;
            let (count, free, bitmap_addr) = (
                u32_at(entry, at + CI_BLOCK_COUNT)?,
                u32_at(entry, at + CI_FREE_COUNT)?,
                u64_at(entry, at + CI_BITMAP_ADDR)?,
            );
            let bitmap = self.bitmap(read_block, bitmap_addr)?;
            for bit in count as usize..count as usize + fill as usize {
                bitmap[bit / 8] &= !(1 << (bit % 8));
            }
            self.dirty_bitmaps.insert(bitmap_addr);
            let cib = self.cib(read_block, index)?;
            cib.block[at + CI_BLOCK_COUNT..at + CI_BLOCK_COUNT + 4]
                .copy_from_slice(&(count + fill as u32).to_le_bytes());
            cib.block[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4]
                .copy_from_slice(&(free + fill as u32).to_le_bytes());
            self.dirty_cibs.insert(index);
        }
        let xid = match &template {
            Some(header) => u64_at(header, 16)?,
            None => 0,
        };
        // New chunk-info blocks, then bitmaps, from the first new block on.
        let old_cib_count = self.cib_count;
        self.cib_count = new_cib_count;
        for slot in 0..new_cibs {
            let paddr = old_total + slot;
            let mut block = vec![0u8; self.block_size];
            if let Some(header) = &template {
                block[..32].copy_from_slice(header);
            }
            block[8..16].copy_from_slice(&paddr.to_le_bytes());
            let index = old_cib_count + slot as u32;
            block[CIB_INDEX..CIB_INDEX + 4].copy_from_slice(&index.to_le_bytes());
            let at = self.addr_offset + index as usize * 8;
            self.object[at..at + 8].copy_from_slice(&paddr.to_le_bytes());
            self.cibs.insert(index, Cib { paddr, block });
            self.dirty_cibs.insert(index);
        }
        for k in 0..new_chunks {
            let chunk = self.chunk_count + k;
            let bitmap_addr = old_total + new_cibs + k;
            let first = chunk * per_chunk;
            let count = (new_total - first).min(per_chunk) as u32;
            let index = (chunk / per_cib) as u32;
            let within = (chunk % per_cib) as usize;
            let cib = self.cib(read_block, index)?;
            let at = CIB_ENTRIES + within * CHUNK_INFO_SIZE;
            cib.block[at + CI_XID..at + CI_XID + 8].copy_from_slice(&xid.to_le_bytes());
            cib.block[at + CI_ADDR..at + CI_ADDR + 8].copy_from_slice(&first.to_le_bytes());
            cib.block[at + CI_BLOCK_COUNT..at + CI_BLOCK_COUNT + 4]
                .copy_from_slice(&count.to_le_bytes());
            cib.block[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4]
                .copy_from_slice(&count.to_le_bytes());
            cib.block[at + CI_BITMAP_ADDR..at + CI_BITMAP_ADDR + 8]
                .copy_from_slice(&bitmap_addr.to_le_bytes());
            cib.block[CIB_COUNT..CIB_COUNT + 4].copy_from_slice(&(within as u32 + 1).to_le_bytes());
            self.dirty_cibs.insert(index);
            self.bitmaps.insert(bitmap_addr, vec![0u8; self.block_size]);
            self.dirty_bitmaps.insert(bitmap_addr);
        }
        let free = self.free_blocks()? + blocks;
        self.object[SM_MAIN_BLOCK_COUNT..SM_MAIN_BLOCK_COUNT + 8]
            .copy_from_slice(&new_total.to_le_bytes());
        self.object[SM_MAIN_CHUNK_COUNT..SM_MAIN_CHUNK_COUNT + 8]
            .copy_from_slice(&new_chunk_count.to_le_bytes());
        self.object[SM_MAIN_CIB_COUNT..SM_MAIN_CIB_COUNT + 4]
            .copy_from_slice(&new_cib_count.to_le_bytes());
        self.object[SM_MAIN_FREE_COUNT..SM_MAIN_FREE_COUNT + 8]
            .copy_from_slice(&free.to_le_bytes());
        self.chunk_count = new_chunk_count;
        for block in old_total..old_total + metadata {
            self.take(read_block, block)?;
        }
        Ok(new_total)
    }

    /// For every chunk: its number, block count, the free count its chunk-info says and the free
    /// blocks its bitmap shows; with the space manager's own free count. Diagnostics only.
    #[cfg(test)]
    pub(crate) fn audit(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
    ) -> Result<(u64, Vec<ChunkAudit>)> {
        let mut rows = Vec::new();
        for chunk in 0..self.chunk_count {
            let (index, at) = self.chunk(read_block, chunk)?;
            let block = &self.cibs[&index].block;
            let (blocks, free, addr) = (
                u32_at(block, at + CI_BLOCK_COUNT)?,
                u32_at(block, at + CI_FREE_COUNT)?,
                u64_at(block, at + CI_BITMAP_ADDR)?,
            );
            let shown = if addr == 0 {
                blocks
            } else {
                let bitmap = self.bitmap(read_block, addr)?;
                (0..blocks as usize)
                    .filter(|bit| bitmap[bit / 8] & (1 << (bit % 8)) == 0)
                    .count() as u32
            };
            rows.push((chunk, blocks, free, shown));
        }
        Ok((self.free_blocks()?, rows))
    }

    /// For every chunk: its block count, free count and bitmap address (0 for none). Tests.
    #[cfg(test)]
    pub(crate) fn chunk_table(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
    ) -> Result<Vec<(u32, u32, u64)>> {
        let mut rows = Vec::new();
        for chunk in 0..self.chunk_count {
            let (index, at) = self.chunk(read_block, chunk)?;
            let block = &self.cibs[&index].block;
            rows.push((
                u32_at(block, at + CI_BLOCK_COUNT)?,
                u32_at(block, at + CI_FREE_COUNT)?,
                u64_at(block, at + CI_BITMAP_ADDR)?,
            ));
        }
        Ok(rows)
    }

    /// The internal pool's blocks in use by its current bitmap, as addresses. Tests.
    #[cfg(test)]
    pub(crate) fn ip_blocks(
        &mut self,
        read_block: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
    ) -> Result<BTreeSet<u64>> {
        self.ip_load(read_block)?;
        let ip = self.ip.as_ref().ok_or(ApfsError::Btree("no pool bitmap"))?;
        Ok((0..ip.blocks)
            .filter(|bit| ip.bits[(bit / 8) as usize] & (1 << (bit % 8)) != 0)
            .map(|bit| ip.base + bit)
            .collect())
    }

    /// Forget which blocks changed, after they were written.
    pub fn clear_dirty(&mut self) {
        self.dirty_cibs.clear();
        self.dirty_bitmaps.clear();
        if let Some(ip) = &mut self.ip {
            ip.dirty = false;
        }
    }

    /// Every block the allocations changed, ready to write: bitmaps as they are, the chunk-info
    /// blocks and the space manager sealed. Nothing is written until the caller does.
    pub fn dirty_blocks(&self) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        if let Some(ip) = self.ip.as_ref().filter(|ip| ip.dirty) {
            out.push((ip.paddr, ip.bits.clone()));
        }
        for paddr in &self.dirty_bitmaps {
            if let Some(bitmap) = self.bitmaps.get(paddr) {
                out.push((*paddr, bitmap.clone()));
            }
        }
        for index in &self.dirty_cibs {
            if let Some(cib) = self.cibs.get(index) {
                let mut block = cib.block.clone();
                seal_object(&mut block);
                out.push((cib.paddr, block));
            }
        }
        if !self.dirty_cibs.is_empty() {
            let mut object = self.object.clone();
            seal_object(&mut object);
            for (index, chunk) in object.chunks(self.block_size).enumerate() {
                out.push((self.paddr + index as u64, chunk.to_vec()));
            }
        }
        out
    }
}

/// One chunk's audit row: number, blocks, free per its chunk-info, free per its bitmap.
#[cfg(test)]
pub(crate) type ChunkAudit = (u64, u32, u32, u32);

/// The bytes of a chunk-info entry's 32 bytes, for tests and diagnostics: its block count and free
/// count.
#[cfg(test)]
pub(crate) fn chunk_counts(block: &[u8], entry: usize) -> Result<(u32, u32)> {
    let at = CIB_ENTRIES + entry * CHUNK_INFO_SIZE;
    Ok((
        u32_at(block, at + CI_BLOCK_COUNT)?,
        u32_at(block, at + CI_FREE_COUNT)?,
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const BLOCK: usize = 4096;
    const PER_CHUNK: u32 = 64;

    // A container of 3 chunks of 64 blocks: spaceman at block 2, one cib at 3, bitmaps at 4..7.
    // Blocks 0..8 are in use, as are blocks 70..72.
    struct Store {
        blocks: HashMap<u64, Vec<u8>>,
    }

    impl Store {
        fn new() -> Store {
            let mut blocks = HashMap::new();
            let mut spaceman = vec![0u8; BLOCK];
            spaceman[24..28].copy_from_slice(&5u32.to_le_bytes());
            spaceman[SM_BLOCK_SIZE..SM_BLOCK_SIZE + 4]
                .copy_from_slice(&(BLOCK as u32).to_le_bytes());
            spaceman[SM_BLOCKS_PER_CHUNK..SM_BLOCKS_PER_CHUNK + 4]
                .copy_from_slice(&PER_CHUNK.to_le_bytes());
            spaceman[SM_CHUNKS_PER_CIB..SM_CHUNKS_PER_CIB + 4]
                .copy_from_slice(&126u32.to_le_bytes());
            spaceman[SM_MAIN_BLOCK_COUNT..SM_MAIN_BLOCK_COUNT + 8]
                .copy_from_slice(&(3 * PER_CHUNK as u64).to_le_bytes());
            spaceman[SM_MAIN_CHUNK_COUNT..SM_MAIN_CHUNK_COUNT + 8]
                .copy_from_slice(&3u64.to_le_bytes());
            spaceman[SM_MAIN_CIB_COUNT..SM_MAIN_CIB_COUNT + 4].copy_from_slice(&1u32.to_le_bytes());
            let free = 3 * u64::from(PER_CHUNK) - 10;
            spaceman[SM_MAIN_FREE_COUNT..SM_MAIN_FREE_COUNT + 8]
                .copy_from_slice(&free.to_le_bytes());
            spaceman[SM_MAIN_ADDR_OFFSET..SM_MAIN_ADDR_OFFSET + 4]
                .copy_from_slice(&200u32.to_le_bytes());
            spaceman[200..208].copy_from_slice(&3u64.to_le_bytes());
            seal_object(&mut spaceman);
            blocks.insert(2, spaceman);

            let mut cib = vec![0u8; BLOCK];
            cib[CIB_COUNT..CIB_COUNT + 4].copy_from_slice(&3u32.to_le_bytes());
            let used = [8u32, 0, 2];
            #[allow(clippy::needless_range_loop)]
            for chunk in 0..3usize {
                let at = CIB_ENTRIES + chunk * CHUNK_INFO_SIZE;
                cib[at + 8..at + 16]
                    .copy_from_slice(&(chunk as u64 * u64::from(PER_CHUNK)).to_le_bytes());
                cib[at + CI_BLOCK_COUNT..at + CI_BLOCK_COUNT + 4]
                    .copy_from_slice(&PER_CHUNK.to_le_bytes());
                cib[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4]
                    .copy_from_slice(&(PER_CHUNK - used[chunk]).to_le_bytes());
                cib[at + CI_BITMAP_ADDR..at + CI_BITMAP_ADDR + 8]
                    .copy_from_slice(&(4 + chunk as u64).to_le_bytes());
            }
            seal_object(&mut cib);
            blocks.insert(3, cib);

            let mut bitmap0 = vec![0u8; BLOCK];
            bitmap0[0] = 0xFF;
            let mut bitmap2 = vec![0u8; BLOCK];
            bitmap2[0] = 0b11;
            blocks.insert(4, bitmap0);
            blocks.insert(5, vec![0u8; BLOCK]);
            blocks.insert(6, bitmap2);
            Store { blocks }
        }

        fn reader(&self) -> impl FnMut(u64) -> Result<Vec<u8>> + '_ {
            |paddr| {
                self.blocks
                    .get(&paddr)
                    .cloned()
                    .ok_or(ApfsError::Btree("no such block"))
            }
        }
    }

    fn load(store: &Store) -> Spaceman {
        let mut read = store.reader();
        Spaceman::load(&mut read, 2, BLOCK as u32).unwrap()
    }

    #[test]
    fn allocation_takes_the_first_free_run_in_a_chunk() {
        let store = Store::new();
        let mut spaceman = load(&store);
        let mut read = store.reader();
        assert_eq!(spaceman.free_blocks().unwrap(), 182);
        assert_eq!(spaceman.allocate(&mut read, 5).unwrap(), (8, 5));
        assert_eq!(spaceman.allocate(&mut read, 100).unwrap(), (13, 51));
        // The first chunk is full; the next free block is the second chunk's.
        assert_eq!(spaceman.allocate(&mut read, 3).unwrap(), (64, 3));
        assert!(spaceman.is_allocated(&mut read, 12).unwrap());
        assert!(!spaceman.is_allocated(&mut read, 100).unwrap());
        assert_eq!(spaceman.free_blocks().unwrap(), 182 - 5 - 51 - 3);
    }

    #[test]
    fn a_run_stops_at_a_used_block() {
        let store = Store::new();
        let mut spaceman = load(&store);
        let mut read = store.reader();
        // Chunk 2 has blocks 128 and 129 in use; skip to the free ones after them.
        spaceman.cursor = 2;
        assert_eq!(spaceman.allocate(&mut read, 4).unwrap(), (130, 4));
    }

    #[test]
    fn the_changed_blocks_are_sealed_and_load_again_with_the_counts() {
        let mut store = Store::new();
        let mut spaceman = load(&store);
        let dirty = {
            let mut read = store.reader();
            spaceman.allocate(&mut read, 20).unwrap();
            spaceman.dirty_blocks()
        };
        let addresses: Vec<u64> = dirty.iter().map(|(paddr, _)| *paddr).collect();
        assert_eq!(addresses, [4, 3, 2]);
        for (paddr, block) in dirty {
            store.blocks.insert(paddr, block);
        }
        let mut again = load(&store);
        let mut read = store.reader();
        assert_eq!(again.free_blocks().unwrap(), 162);
        assert!(again.is_allocated(&mut read, 27).unwrap());
        assert!(!again.is_allocated(&mut read, 28).unwrap());
        assert_eq!(chunk_counts(&store.blocks[&3], 0).unwrap(), (64, 36));
    }

    #[test]
    fn a_full_container_reports_no_space() {
        let store = Store::new();
        let mut spaceman = load(&store);
        let mut read = store.reader();
        let mut taken = 0;
        while let Ok((_, length)) = spaceman.allocate(&mut read, 64) {
            taken += length;
        }
        assert_eq!(taken, 182);
        assert!(matches!(
            spaceman.allocate(&mut read, 1),
            Err(ApfsError::NoSpace(1))
        ));
    }

    #[test]
    fn a_corrupt_space_manager_is_refused() {
        let mut store = Store::new();
        store.blocks.get_mut(&2).unwrap()[100] ^= 1;
        let mut read = store.reader();
        assert!(Spaceman::load(&mut read, 2, BLOCK as u32).is_err());
    }

    // Rewrite the space manager of a store, resealing it.
    fn edit_spaceman(store: &mut Store, edit: impl FnOnce(&mut Vec<u8>)) {
        let object = store.blocks.get_mut(&2).unwrap();
        edit(object);
        seal_object(object);
    }

    fn apply(store: &mut Store, spaceman: &Spaceman) {
        for (paddr, block) in spaceman.dirty_blocks() {
            store.blocks.insert(paddr, block);
        }
    }

    // Free blocks: the space manager's count, the sum of the chunk-info counts and the bitmaps'.
    fn audited(store: &Store) -> u64 {
        let mut spaceman = load(store);
        let mut read = store.reader();
        let (reported, rows) = spaceman.audit(&mut read).unwrap();
        let (info, shown) = rows.iter().fold((0, 0), |(info, shown), row| {
            (info + u64::from(row.2), shown + u64::from(row.3))
        });
        assert_eq!((info, shown), (reported, reported));
        reported
    }

    #[test]
    fn growing_adds_chunks_with_free_bitmaps() {
        let mut store = Store::new();
        let mut spaceman = load(&store);
        {
            let mut read = store.reader();
            assert_eq!(spaceman.grow(&mut read, 100).unwrap(), 292);
        }
        apply(&mut store, &spaceman);
        // Two new chunks, 64 and 36 blocks: their bitmaps are blocks 192 and 193.
        let mut again = load(&store);
        assert_eq!(again.block_count().unwrap(), 292);
        assert_eq!(again.free_blocks().unwrap(), 182 + 100 - 2);
        assert_eq!(audited(&store), 280);
        let mut read = store.reader();
        assert!(again.is_allocated(&mut read, 192).unwrap());
        assert!(again.is_allocated(&mut read, 193).unwrap());
        assert!(!again.is_allocated(&mut read, 194).unwrap());
        assert!(!again.is_allocated(&mut read, 291).unwrap());
        assert!(again.is_allocated(&mut read, 400).is_err());
        assert_eq!(chunk_counts(&store.blocks[&3], 3).unwrap(), (64, 62));
        assert_eq!(chunk_counts(&store.blocks[&3], 4).unwrap(), (36, 36));
        // The new region can be allocated from.
        again.cursor = 3;
        assert_eq!(again.allocate(&mut read, 100).unwrap(), (194, 62));
    }

    #[test]
    fn growing_fills_a_partial_last_chunk_first() {
        let mut store = Store::new();
        let mut spaceman = load(&store);
        {
            let mut read = store.reader();
            // Chunk 3 gets 10 blocks, the first of them its bitmap.
            spaceman.grow(&mut read, 10).unwrap();
        }
        apply(&mut store, &spaceman);
        let mut spaceman = load(&store);
        {
            let mut read = store.reader();
            // 54 blocks complete chunk 3; chunk 4 gets 6, and its bitmap is block 202.
            assert_eq!(spaceman.grow(&mut read, 60).unwrap(), 262);
        }
        apply(&mut store, &spaceman);
        let mut again = load(&store);
        let mut read = store.reader();
        assert_eq!(again.free_blocks().unwrap(), 182 + 10 + 60 - 2);
        assert_eq!(audited(&store), 250);
        assert!(again.is_allocated(&mut read, 202).unwrap());
        assert!(!again.is_allocated(&mut read, 201).unwrap());
        assert_eq!(chunk_counts(&store.blocks[&3], 3).unwrap(), (64, 62));
        assert_eq!(chunk_counts(&store.blocks[&3], 4).unwrap(), (6, 6));
    }

    #[test]
    fn growing_into_a_partial_chunk_without_a_new_chunk_frees_exactly_the_blocks() {
        let mut store = Store::new();
        let mut spaceman = load(&store);
        {
            let mut read = store.reader();
            spaceman.grow(&mut read, 10).unwrap();
        }
        apply(&mut store, &spaceman);
        let mut spaceman = load(&store);
        let before = spaceman.free_blocks().unwrap();
        {
            let mut read = store.reader();
            spaceman.grow(&mut read, 20).unwrap();
        }
        assert_eq!(spaceman.free_blocks().unwrap(), before + 20);
        apply(&mut store, &spaceman);
        assert_eq!(audited(&store), before + 20);
    }

    // A space manager whose chunk-info blocks hold 3 chunks and whose address array, at the end
    // of the object, has `slots` slots.
    fn narrow(slots: usize) -> Store {
        let mut store = Store::new();
        edit_spaceman(&mut store, |object| {
            let at = BLOCK - slots * 8;
            object[SM_CHUNKS_PER_CIB..SM_CHUNKS_PER_CIB + 4].copy_from_slice(&3u32.to_le_bytes());
            object[SM_MAIN_ADDR_OFFSET..SM_MAIN_ADDR_OFFSET + 4]
                .copy_from_slice(&(at as u32).to_le_bytes());
            object[200..208].fill(0);
            object[at..at + 8].copy_from_slice(&3u64.to_le_bytes());
        });
        store
    }

    #[test]
    fn growing_past_a_chunk_info_block_adds_one() {
        let mut store = narrow(2);
        let mut spaceman = load(&store);
        {
            let mut read = store.reader();
            // Chunk 3 starts the second chunk-info block, which takes block 192; the bitmap, 193.
            spaceman.grow(&mut read, 64).unwrap();
        }
        apply(&mut store, &spaceman);
        let again = load(&store);
        assert_eq!(again.cib_count, 2);
        assert_eq!(again.free_blocks().unwrap(), 182 + 64 - 2);
        assert_eq!(audited(&store), 244);
        let cib = &store.blocks[&192];
        assert!(verify_object(cib));
        assert_eq!(u64_at(cib, 8).unwrap(), 192);
        assert_eq!(u32_at(cib, CIB_INDEX).unwrap(), 1);
        assert_eq!(chunk_counts(cib, 0).unwrap(), (64, 62));
        assert_eq!(u64_at(cib, CIB_ENTRIES + CI_BITMAP_ADDR).unwrap(), 193);
    }

    #[test]
    fn growing_is_refused_without_room_for_a_chunk_info_block() {
        let store = narrow(1);
        let mut spaceman = load(&store);
        let mut read = store.reader();
        assert!(matches!(
            spaceman.grow(&mut read, 64),
            Err(ApfsError::WriteRefused(message)) if message.contains("address array")
        ));
        // Nothing changed, and growth that needs no chunk-info block is fine.
        assert_eq!(spaceman.block_count().unwrap(), 192);
        assert_eq!(spaceman.free_blocks().unwrap(), 182);
        assert!(spaceman.dirty_blocks().is_empty());
        let mut again = load(&store);
        assert!(again.grow(&mut read, 64).is_err());
    }

    #[test]
    fn growing_is_refused_for_other_layouts() {
        let mut read_store = Store::new();
        edit_spaceman(&mut read_store, |object| {
            object[SM_TIER2..SM_TIER2 + 8].copy_from_slice(&64u64.to_le_bytes());
        });
        let mut spaceman = load(&read_store);
        let mut read = read_store.reader();
        assert!(matches!(
            spaceman.grow(&mut read, 64),
            Err(ApfsError::WriteRefused(message)) if message.contains("fusion")
        ));

        let store = Store::new();
        let mut spaceman = load(&store);
        let mut read = store.reader();
        assert!(spaceman.grow(&mut read, 0).is_err());
        // A range that overflows the block count.
        assert!(spaceman.grow(&mut read, u64::MAX).is_err());
        let narrow_store = narrow(1);
        let mut spaceman = load(&narrow_store);
        let mut read = narrow_store.reader();
        spaceman.object[SM_MAIN_CHUNK_COUNT..SM_MAIN_CHUNK_COUNT + 8]
            .copy_from_slice(&9u64.to_le_bytes());
        spaceman.chunk_count = 9;
        assert!(matches!(
            spaceman.grow(&mut read, 64),
            Err(ApfsError::WriteRefused(message)) if message.contains("do not match")
        ));
    }

    // The store with an internal pool: a ring of 4 bitmap blocks at 20..24 (slot 0 current, the
    // free list 1, 2, 3), the pool at 24..40 with its first three blocks in use, and chunk 1
    // left with no bitmap, as the kernel leaves an entirely free chunk.
    fn with_pool(store: &mut Store) {
        edit_spaceman(store, |object| {
            let put = |object: &mut Vec<u8>, at: usize, bytes: &[u8]| {
                object[at..at + bytes.len()].copy_from_slice(bytes)
            };
            put(object, SM_IP_BLOCK_COUNT, &16u64.to_le_bytes());
            put(object, SM_IP_BM_SIZE_BLOCKS, &1u32.to_le_bytes());
            put(object, SM_IP_BM_BLOCK_COUNT, &4u32.to_le_bytes());
            put(object, SM_IP_BM_BASE, &20u64.to_le_bytes());
            put(object, SM_IP_BASE, &24u64.to_le_bytes());
            put(object, SM_IP_BM_FREE_HEAD, &1u16.to_le_bytes());
            put(object, SM_IP_BM_FREE_TAIL, &3u16.to_le_bytes());
            put(object, SM_IP_BITMAP_OFFSET, &400u32.to_le_bytes());
            put(object, SM_IP_BM_FREE_NEXT_OFFSET, &408u32.to_le_bytes());
            put(object, 400, &0u64.to_le_bytes());
            for (slot, next) in [(0usize, 0xFFFFu16), (1, 2), (2, 3), (3, 0xFFFF)] {
                put(object, 408 + slot * 2, &next.to_le_bytes());
            }
        });
        for slot in 0..4u64 {
            let mut ring = vec![0u8; BLOCK];
            ring[0] = if slot == 0 { 0b111 } else { 0b1 };
            store.blocks.insert(20 + slot, ring);
        }
        let mut cib = store.blocks[&3].clone();
        let at = CIB_ENTRIES + CHUNK_INFO_SIZE;
        cib[at + CI_BITMAP_ADDR..at + CI_BITMAP_ADDR + 8].fill(0);
        seal_object(&mut cib);
        store.blocks.insert(3, cib);
    }

    #[test]
    fn an_entirely_free_chunk_gets_a_bitmap_from_the_internal_pool() {
        let mut store = Store::new();
        with_pool(&mut store);
        let mut spaceman = load(&store);
        spaceman.cursor = 1;
        {
            let mut read = store.reader();
            assert_eq!(spaceman.allocate(&mut read, 5).unwrap(), (64, 5));
        }
        let dirty = spaceman.dirty_blocks();
        for (paddr, block) in dirty {
            store.blocks.insert(paddr, block);
        }
        // Pool block 3 holds the bitmap; the current ring slot says so, the others do not.
        assert_eq!(
            u64_at(
                &store.blocks[&3],
                CIB_ENTRIES + CHUNK_INFO_SIZE + CI_BITMAP_ADDR
            )
            .unwrap(),
            27
        );
        assert_eq!(store.blocks[&20][0], 0b1111);
        assert_eq!(store.blocks[&21][0], 0b1);
        assert_eq!(store.blocks[&27][0], 0b11111);
        assert_eq!(store.blocks[&27][1..], vec![0u8; BLOCK - 1][..]);
        assert_eq!(audited(&store), 182 - 5);
        let mut again = load(&store);
        let mut read = store.reader();
        assert!(again.is_allocated(&mut read, 68).unwrap());
        assert!(!again.is_allocated(&mut read, 69).unwrap());
        // Another chunk with no bitmap takes the next pool block.
        again.cursor = 1;
        assert_eq!(again.allocate(&mut read, 60).unwrap(), (69, 59));
        assert_eq!(chunk_counts(&store.blocks[&3], 1).unwrap(), (64, 59));
    }

    #[test]
    fn taking_a_block_of_an_entirely_free_chunk_makes_its_bitmap() {
        let mut store = Store::new();
        with_pool(&mut store);
        let mut spaceman = load(&store);
        let mut read = store.reader();
        spaceman.take(&mut read, 70).unwrap();
        assert!(spaceman.is_allocated(&mut read, 70).unwrap());
        assert!(!spaceman.is_allocated(&mut read, 71).unwrap());
        assert_eq!(spaceman.free_blocks().unwrap(), 181);
        assert!(spaceman.take(&mut read, 70).is_err());
        // A chunk with no free blocks and no bitmap is never mistaken for a free one.
        spaceman.cibs.get_mut(&0).unwrap().block
            [CIB_ENTRIES + 2 * CHUNK_INFO_SIZE + CI_FREE_COUNT..][..4]
            .fill(0);
        spaceman.cibs.get_mut(&0).unwrap().block
            [CIB_ENTRIES + 2 * CHUNK_INFO_SIZE + CI_BITMAP_ADDR..][..8]
            .fill(0);
        assert!(spaceman.take(&mut read, 130).is_err());
        spaceman.cursor = 2;
        assert!(
            spaceman.allocate(&mut read, 1).is_ok(),
            "the chunks with free blocks still serve"
        );
    }

    #[test]
    fn a_bitmap_cannot_be_made_without_a_readable_pool() {
        let store = Store::new();
        // No pool at all.
        let mut spaceman = load(&store);
        let mut read = store.reader();
        let mut bare = Store::new();
        let mut cib = bare.blocks[&3].clone();
        let at = CIB_ENTRIES + CHUNK_INFO_SIZE;
        cib[at + CI_BITMAP_ADDR..at + CI_BITMAP_ADDR + 8].fill(0);
        seal_object(&mut cib);
        bare.blocks.insert(3, cib);
        let mut spaceman2 = load(&bare);
        let mut read2 = bare.reader();
        assert!(matches!(
            spaceman2.take(&mut read2, 70),
            Err(ApfsError::WriteRefused(message)) if message.contains("internal pool")
        ));
        let _ = (&mut spaceman, &mut read);

        // A ring whose free list does not account for every slot.
        let mut broken = Store::new();
        with_pool(&mut broken);
        edit_spaceman(&mut broken, |object| {
            object[408 + 2..408 + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
        });
        let mut spaceman = load(&broken);
        let mut read = broken.reader();
        assert!(matches!(
            spaceman.take(&mut read, 70),
            Err(ApfsError::WriteRefused(message)) if message.contains("ring")
        ));

        // A chunk partly in use with no bitmap.
        let mut partial = Store::new();
        with_pool(&mut partial);
        let mut cib = partial.blocks[&3].clone();
        let at = CIB_ENTRIES + CHUNK_INFO_SIZE;
        cib[at + CI_FREE_COUNT..at + CI_FREE_COUNT + 4].copy_from_slice(&10u32.to_le_bytes());
        seal_object(&mut cib);
        partial.blocks.insert(3, cib);
        let mut spaceman = load(&partial);
        let mut read = partial.reader();
        assert!(matches!(
            spaceman.take(&mut read, 70),
            Err(ApfsError::WriteRefused(message)) if message.contains("partly in use")
        ));
    }
}
