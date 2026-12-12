use crate::bytes::{read_uleb128, string_at, u32_at};
use crate::error::{Error, Result};
use crate::thin::Slice;
use byteorder::{ByteOrder, LittleEndian};

pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;

pub const REBASE_TYPE_POINTER: u8 = 1;
pub const BIND_TYPE_POINTER: u8 = 1;

const REBASE_OPCODE_MASK: u8 = 0xf0;
const REBASE_IMMEDIATE_MASK: u8 = 0x0f;
const BIND_SYMBOL_FLAGS_WEAK_IMPORT: u8 = 0x1;

const DYLD_INFO_COMMAND_LEN: usize = 48;
const POINTER_SIZE: u64 = 8;

/// The opcode streams `LC_DYLD_INFO` points to, as file offsets and sizes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DyldInfo {
    pub rebase_offset: u32,
    pub rebase_size: u32,
    pub bind_offset: u32,
    pub bind_size: u32,
    pub weak_bind_offset: u32,
    pub weak_bind_size: u32,
    pub lazy_bind_offset: u32,
    pub lazy_bind_size: u32,
    pub export_offset: u32,
    pub export_size: u32,
}

impl DyldInfo {
    /// `command` is a whole `LC_DYLD_INFO` or `LC_DYLD_INFO_ONLY`.
    pub fn parse(command: &[u8]) -> Result<DyldInfo> {
        if command.len() < DYLD_INFO_COMMAND_LEN {
            Err(Error::malformed("LC_DYLD_INFO is too small"))
        } else {
            let field = |index: usize| u32_at(command, 8 + index * 4, "LC_DYLD_INFO");
            Ok(DyldInfo {
                rebase_offset: field(0)?,
                rebase_size: field(1)?,
                bind_offset: field(2)?,
                bind_size: field(3)?,
                weak_bind_offset: field(4)?,
                weak_bind_size: field(5)?,
                lazy_bind_offset: field(6)?,
                lazy_bind_size: field(7)?,
                export_offset: field(8)?,
                export_size: field(9)?,
            })
        }
    }

    pub fn to_bytes(&self, command: u32) -> Vec<u8> {
        let mut bytes = vec![0; DYLD_INFO_COMMAND_LEN];
        LittleEndian::write_u32(&mut bytes[0..], command);
        LittleEndian::write_u32(&mut bytes[4..], DYLD_INFO_COMMAND_LEN as u32);
        [
            self.rebase_offset,
            self.rebase_size,
            self.bind_offset,
            self.bind_size,
            self.weak_bind_offset,
            self.weak_bind_size,
            self.lazy_bind_offset,
            self.lazy_bind_size,
            self.export_offset,
            self.export_size,
        ]
        .iter()
        .enumerate()
        .for_each(|(index, value)| LittleEndian::write_u32(&mut bytes[8 + index * 4..], *value));
        bytes
    }
}

/// A pointer dyld slides at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rebase {
    pub segment_index: u8,
    pub segment_offset: u64,
    pub kind: u8,
}

/// A pointer dyld fills with a symbol's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub segment_index: u8,
    pub segment_offset: u64,
    pub kind: u8,
    /// Positive for a library, 0 and negative for the special lookups (-2 is flat, -3 weak).
    pub library_ordinal: i32,
    pub name: String,
    pub weak_import: bool,
    pub addend: i64,
}

fn read_sleb128(data: &[u8], position: &mut usize) -> Result<i64> {
    let mut value: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *data
            .get(*position)
            .ok_or_else(|| Error::malformed("an SLEB128 value is truncated"))?;
        *position += 1;
        if shift < 64 {
            value |= i64::from(byte & 0x7f) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                value |= -1i64 << shift;
            }
            return Ok(value);
        }
    }
}

/// The rebases a `REBASE_OPCODE_*` stream describes.
pub fn read_rebases(opcodes: &[u8]) -> Result<Vec<Rebase>> {
    let mut rebases = Vec::new();
    let mut position = 0;
    let mut kind = REBASE_TYPE_POINTER;
    let mut segment_index = 0;
    let mut offset: u64 = 0;
    while position < opcodes.len() {
        let byte = opcodes[position];
        position += 1;
        let immediate = byte & REBASE_IMMEDIATE_MASK;
        let mut emit = |count: u64, skip: u64, offset: &mut u64| {
            (0..count).for_each(|_| {
                rebases.push(Rebase {
                    segment_index,
                    segment_offset: *offset,
                    kind,
                });
                *offset = offset.wrapping_add(POINTER_SIZE).wrapping_add(skip);
            });
        };
        match byte & REBASE_OPCODE_MASK {
            0x00 => break,
            0x10 => kind = immediate,
            0x20 => {
                segment_index = immediate;
                offset = read_uleb128(opcodes, &mut position)?;
            }
            0x30 => offset = offset.wrapping_add(read_uleb128(opcodes, &mut position)?),
            0x40 => offset = offset.wrapping_add(u64::from(immediate) * POINTER_SIZE),
            0x50 => emit(u64::from(immediate), 0, &mut offset),
            0x60 => {
                let count = read_uleb128(opcodes, &mut position)?;
                emit(count, 0, &mut offset);
            }
            0x70 => {
                let skip = read_uleb128(opcodes, &mut position)?;
                emit(1, skip, &mut offset);
            }
            0x80 => {
                let count = read_uleb128(opcodes, &mut position)?;
                let skip = read_uleb128(opcodes, &mut position)?;
                emit(count, skip, &mut offset);
            }
            opcode => {
                return Err(Error::malformed(format!(
                    "unknown rebase opcode {opcode:#x}"
                )));
            }
        }
    }
    Ok(rebases)
}

/// The binds a `BIND_OPCODE_*` stream describes. `lazy` streams end each bind with a
/// `DONE` opcode instead of ending at the first one.
pub fn read_binds(opcodes: &[u8], lazy: bool) -> Result<Vec<Bind>> {
    let mut binds = Vec::new();
    let mut position = 0;
    let mut kind = BIND_TYPE_POINTER;
    let mut segment_index = 0;
    let mut offset: u64 = 0;
    let mut ordinal: i32 = 0;
    let mut name = String::new();
    let mut weak_import = false;
    let mut addend: i64 = 0;
    while position < opcodes.len() {
        let byte = opcodes[position];
        position += 1;
        let immediate = byte & 0x0f;
        let mut emit = |offset: u64| {
            binds.push(Bind {
                segment_index,
                segment_offset: offset,
                kind,
                library_ordinal: ordinal,
                name: name.clone(),
                weak_import,
                addend,
            });
        };
        match byte & 0xf0 {
            0x00 => {
                if !lazy {
                    break;
                }
            }
            0x10 => ordinal = i32::from(immediate),
            0x20 => ordinal = read_uleb128(opcodes, &mut position)? as i32,
            0x30 => {
                // 0 is self, then -1 main executable, -2 flat lookup, -3 weak lookup.
                ordinal = if immediate == 0 {
                    0
                } else {
                    i32::from(immediate | 0xf0) - 256
                };
            }
            0x40 => {
                weak_import = immediate & BIND_SYMBOL_FLAGS_WEAK_IMPORT != 0;
                name = string_at(opcodes, position, "a bind symbol name")?.to_string();
                position += name.len() + 1;
            }
            0x50 => kind = immediate,
            0x60 => addend = read_sleb128(opcodes, &mut position)?,
            0x70 => {
                segment_index = immediate;
                offset = read_uleb128(opcodes, &mut position)?;
            }
            0x80 => offset = offset.wrapping_add(read_uleb128(opcodes, &mut position)?),
            0x90 => {
                emit(offset);
                offset = offset.wrapping_add(POINTER_SIZE);
            }
            0xa0 => {
                emit(offset);
                let skip = read_uleb128(opcodes, &mut position)?;
                offset = offset.wrapping_add(POINTER_SIZE).wrapping_add(skip);
            }
            0xb0 => {
                emit(offset);
                offset = offset
                    .wrapping_add(POINTER_SIZE)
                    .wrapping_add(u64::from(immediate) * POINTER_SIZE);
            }
            0xc0 => {
                let count = read_uleb128(opcodes, &mut position)?;
                let skip = read_uleb128(opcodes, &mut position)?;
                for _ in 0..count {
                    emit(offset);
                    offset = offset.wrapping_add(POINTER_SIZE).wrapping_add(skip);
                }
            }
            opcode => {
                return Err(Error::malformed(format!("unknown bind opcode {opcode:#x}")));
            }
        }
    }
    Ok(binds)
}

impl Slice {
    /// `LC_DYLD_INFO` or `LC_DYLD_INFO_ONLY`, if the file has either.
    pub fn dyld_info(&self) -> Result<Option<DyldInfo>> {
        self.load_commands()
            .into_iter()
            .find(|command| command.command == LC_DYLD_INFO || command.command == LC_DYLD_INFO_ONLY)
            .map(|command| DyldInfo::parse(command.data))
            .transpose()
    }

    fn opcodes(&self, offset: u32, size: u32) -> Result<&[u8]> {
        crate::bytes::bytes_at(
            &self.data,
            offset as usize,
            size as usize,
            "dyld info opcodes",
        )
    }

    /// The pointers `LC_DYLD_INFO` asks dyld to slide.
    pub fn rebases(&self) -> Result<Vec<Rebase>> {
        self.dyld_info()?.map_or(Ok(Vec::new()), |info| {
            self.opcodes(info.rebase_offset, info.rebase_size)
                .and_then(read_rebases)
        })
    }

    /// The regular, then lazy, binds of `LC_DYLD_INFO`. Weak binds are a different stream.
    pub fn binds(&self) -> Result<Vec<Bind>> {
        self.dyld_info()?.map_or(Ok(Vec::new()), |info| {
            let mut binds = read_binds(self.opcodes(info.bind_offset, info.bind_size)?, false)?;
            binds.extend(read_binds(
                self.opcodes(info.lazy_bind_offset, info.lazy_bind_size)?,
                true,
            )?);
            Ok(binds)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebase_streams_expand() {
        // type pointer, segment 2 at 0x10, three rebases, add 0x20, one with a skip, done.
        let opcodes = [0x11, 0x22, 0x10, 0x53, 0x30, 0x20, 0x71, 0x08, 0x00];
        let rebases = read_rebases(&opcodes).unwrap();
        let offsets: Vec<u64> = rebases.iter().map(|rebase| rebase.segment_offset).collect();
        assert_eq!(offsets, vec![0x10, 0x18, 0x20, 0x48]);
        assert!(rebases.iter().all(|rebase| rebase.segment_index == 2));
    }

    #[test]
    fn bind_streams_expand() {
        let mut opcodes = vec![0x30 | 0x0e, 0x40, b'_', b'f', 0, 0x70 | 1, 0x08, 0x90];
        opcodes.extend([0xb0 | 1, 0x00]);
        let binds = read_binds(&opcodes, false).unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(binds[0].name, "_f");
        assert_eq!(binds[0].library_ordinal, -2);
        assert_eq!(binds[0].segment_index, 1);
        assert_eq!(binds[0].segment_offset, 8);
        assert_eq!(binds[1].segment_offset, 16);
    }

    #[test]
    fn unknown_opcodes_are_malformed() {
        assert!(matches!(read_rebases(&[0xf0]), Err(Error::Malformed(_))));
        assert!(matches!(
            read_binds(&[0xe0], false),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn dyld_info_commands_round_trip() {
        let info = DyldInfo {
            rebase_offset: 1,
            rebase_size: 2,
            bind_offset: 3,
            bind_size: 4,
            weak_bind_offset: 5,
            weak_bind_size: 6,
            lazy_bind_offset: 7,
            lazy_bind_size: 8,
            export_offset: 9,
            export_size: 10,
        };
        assert_eq!(
            DyldInfo::parse(&info.to_bytes(LC_DYLD_INFO_ONLY)).unwrap(),
            info
        );
    }
}
