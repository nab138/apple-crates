use crate::bytes::{u32_at, u64_at};
use crate::error::Result;

// Object types we identify (low 16 bits of o_type).
pub(crate) const OBJECT_TYPE_NX_SUPERBLOCK: u16 = 0x0001;

// obj_phys: the 32-byte header every APFS object starts with. We only read the transaction id (to
// pick the latest checkpoint) and the type.
pub(crate) struct ObjPhys {
    pub xid: u64,
    otype: u32,
}

impl ObjPhys {
    pub fn parse(buf: &[u8]) -> Result<ObjPhys> {
        Ok(ObjPhys {
            xid: u64_at(buf, 16)?,
            otype: u32_at(buf, 24)?,
        })
    }

    pub fn kind(&self) -> u16 {
        (self.otype & 0xFFFF) as u16
    }
}
