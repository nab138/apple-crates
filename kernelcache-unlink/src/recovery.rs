// Derived from vphone-cli's KDKRecovery.swift (MIT, Lakr233), a port of ipsw#1372 at
// 7d81acd4b97e67c0a25b5ddc514ce2ad02e7d474 (MIT, blacktop). Reference recovery for stripped
// kernel collections.
use crate::bytes::{Bytes, Cursor, get_u32, upper_bound};
use crate::error::{Result, malformed, unsupported};
use crate::image::{
    Image, KernelCollection, LC_DYLD_CHAINED_FIXUPS, LC_FUNCTION_STARTS, LoadCommand,
};
use crate::instruction;
use macho::SectionInfo;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

/// A reference between two addresses of the collection, of a kind that dyld's split-seg v2
/// info numbers: 2 pointer, 3 and 4 delta, 5 ADRP, 6 OFF12, 7 branch, 12 image offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reference {
    pub kind: u8,
    pub source: u64,
    pub target: u64,
    /// For an OFF12 reference, the address of the ADRP it completes.
    pub extra: u64,
}

impl Reference {
    pub(crate) fn new(kind: u8, source: u64, target: u64) -> Self {
        Reference {
            kind,
            source,
            target,
            extra: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Function {
    pub start: u64,
    pub end: u64,
}

impl Function {
    pub fn contains(&self, address: u64) -> bool {
        self.start <= address && address < self.end
    }
}

pub(crate) struct Code<'lt> {
    pub section: SectionInfo,
    pub bytes: &'lt [u8],
}

impl Code<'_> {
    pub fn word(&self, address: u64) -> Option<u32> {
        if address >= self.section.address
            && address - self.section.address < self.bytes.len() as u64
        {
            let offset = (address - self.section.address) as usize;
            (self.bytes.len() - offset >= 4).then(|| get_u32(self.bytes, offset))
        } else {
            None
        }
    }
}

impl Image {
    pub(crate) fn functions(&self, collection: &KernelCollection) -> Result<Vec<Function>> {
        let load = self.command(LC_FUNCTION_STARTS).ok_or_else(|| {
            unsupported(format!(
                "the recovery requires LC_FUNCTION_STARTS: {}",
                self.identifier
            ))
        })?;
        let blob = collection.bytes.slice(
            get_u32(&load.bytes, 8) as usize,
            get_u32(&load.bytes, 12) as usize,
        )?;
        let mut cursor = Cursor::new(blob);
        if blob.is_empty() {
            Ok(Vec::new())
        } else {
            let mut start = self.base_address().wrapping_add(cursor.uleb()?);
            let mut result = Vec::new();
            while cursor.position < blob.len() {
                let delta = cursor.uleb()?;
                if delta == 0 {
                    break;
                }
                result.push(Function {
                    start,
                    end: start.wrapping_add(delta),
                });
                start = start.wrapping_add(delta);
            }
            if let Some(section) = self.sections().find(|section| section.contains(start)) {
                result.push(Function {
                    start,
                    end: section.address + section.size,
                });
            }
            Ok(result)
        }
    }
}

pub(crate) struct Recovery<'lt> {
    pub collection: &'lt KernelCollection<'lt>,
    pub images: BTreeMap<&'lt str, &'lt Image>,
    pub functions: HashMap<&'lt str, Vec<Function>>,
    pub code: HashMap<&'lt str, Vec<Code<'lt>>>,
    pub branch_targets: HashSet<u64>,
    /// Every code section of the collection by address, as an identifier and an index in `code`.
    pub all_code: Vec<(u64, &'lt str, usize)>,
    pub all_functions: Vec<Function>,
    pub all_function_starts: Vec<u64>,
    pub foreign_returns: RefCell<HashMap<u64, bool>>,
}

impl<'lt> Recovery<'lt> {
    pub fn new(collection: &'lt KernelCollection<'lt>) -> Result<Self> {
        let mut recovery = Recovery {
            collection,
            images: BTreeMap::new(),
            functions: HashMap::new(),
            code: HashMap::new(),
            branch_targets: HashSet::new(),
            all_code: Vec::new(),
            all_functions: Vec::new(),
            all_function_starts: Vec::new(),
            foreign_returns: RefCell::new(HashMap::new()),
        };
        for image in &collection.images {
            let functions = image.functions(collection)?;
            recovery
                .branch_targets
                .extend(functions.iter().map(|function| function.start));
            recovery.branch_targets.extend(
                image
                    .symbols
                    .iter()
                    .filter(|symbol| !symbol.is_undefined() && symbol.value != 0)
                    .map(|symbol| symbol.value),
            );
            let code: Result<Vec<Code>> = image
                .code_sections()
                .map(|section| {
                    Ok(Code {
                        section: section.clone(),
                        bytes: collection.read(section.size, section.address)?,
                    })
                })
                .collect();
            recovery.all_functions.extend(functions.iter().copied());
            recovery.functions.insert(&image.identifier, functions);
            recovery.code.insert(&image.identifier, code?);
            recovery.images.insert(&image.identifier, image);
        }
        recovery
            .all_functions
            .sort_by_key(|function| function.start);
        let mut all_code: Vec<(u64, &str, usize)> = recovery
            .code
            .iter()
            .flat_map(|(identifier, sections)| {
                sections
                    .iter()
                    .enumerate()
                    .map(|(index, code)| (code.section.address, *identifier, index))
            })
            .collect();
        all_code.sort_by_key(|(address, _, _)| *address);
        recovery.all_code = all_code;
        recovery.all_function_starts = recovery
            .all_functions
            .iter()
            .map(|function| function.start)
            .collect();
        Ok(recovery)
    }

    /// The word at `address` in any code section of the collection.
    pub fn word_anywhere(&self, address: u64) -> Option<u32> {
        let index = self
            .all_code
            .partition_point(|(start, _, _)| *start <= address)
            .checked_sub(1)?;
        let (_, identifier, section) = self.all_code[index];
        self.code[identifier][section].word(address)
    }

    /// The references of every image, by identifier, sorted by source address.
    pub fn recover(&self) -> Result<BTreeMap<String, Vec<Reference>>> {
        let pointers = self.pointer_references()?;
        let mut result = BTreeMap::new();
        for entry in self.collection.entries() {
            let image = self.images[entry.identifier.as_str()];
            let mut references = pointers.get(&entry.identifier).cloned().unwrap_or_default();
            references.extend(self.metadata_references(image)?);
            for code in &self.code[entry.identifier.as_str()] {
                let section = &code.section;
                let mut adrps: HashMap<u64, u64> = HashMap::new();
                for offset in (0..code.bytes.len().saturating_sub(3)).step_by(4) {
                    let word = get_u32(code.bytes, offset);
                    let pc = section.address + offset as u64;
                    if instruction::is_adrp(word) {
                        let target = instruction::adrp(word, pc);
                        let page = target & !0xfff;
                        if image.segments().any(|segment| {
                            page < segment.vm_address + segment.vm_size
                                && segment.vm_address < page.wrapping_add(0x1000)
                        }) {
                            adrps.insert(pc, target);
                            references.push(Reference::new(5, pc, target));
                        }
                    } else if instruction::is_b_or_bl(word)
                        && let Some(target) = instruction::branch(word, pc)
                    {
                        let owner = image.sections().find(|section| section.contains(target));
                        let same = owner.is_some_and(|owner| owner.address == section.address);
                        let foreign_data = !self.branch_targets.contains(&target)
                            && owner.is_none_or(|owner| !owner.is_code());
                        if !same && !foreign_data {
                            references.push(Reference::new(7, pc, target));
                        }
                    }
                }
                references.extend(self.recover_off12(image, code, &adrps));
            }
            references.sort_by_key(|reference| {
                (
                    reference.source,
                    reference.kind,
                    reference.extra,
                    reference.target,
                )
            });
            result.insert(entry.identifier.clone(), references);
        }
        Ok(result)
    }

    fn pointer_references(&self) -> Result<HashMap<String, Vec<Reference>>> {
        match self
            .collection
            .commands
            .iter()
            .find(|command| command.command == LC_DYLD_CHAINED_FIXUPS)
        {
            Some(load) => self.chain_references(load),
            None => Ok(HashMap::new()),
        }
    }

    /// The pointers of the collection's chained fixups, by the image whose section holds them.
    fn chain_references(&self, load: &LoadCommand) -> Result<HashMap<String, Vec<Reference>>> {
        let collection = self.collection;
        let blob = collection.bytes.slice(
            get_u32(&load.bytes, 8) as usize,
            get_u32(&load.bytes, 12) as usize,
        )?;
        let bytes = Bytes { data: blob };
        let start = bytes.u32(4)? as usize;
        let count = bytes.u32(start)? as usize;
        bytes.check(start + 4, count * 4)?;
        let mut ranges: Vec<(&str, u64, u64)> = self
            .images
            .iter()
            .flat_map(|(identifier, image)| {
                image
                    .sections()
                    .filter(|section| section.size > 0)
                    .map(|section| (*identifier, section.address, section.size))
            })
            .collect();
        ranges.sort_by_key(|range| range.1);
        let starts: Vec<u64> = ranges.iter().map(|range| range.1).collect();
        let base = collection.base_address();
        let mut result: HashMap<String, Vec<Reference>> = HashMap::new();
        for index in 0..count {
            let relative = bytes.u32(start + 4 + index * 4)? as usize;
            if relative == 0 {
                continue;
            }
            let record = start + relative;
            let page_size = u64::from(bytes.u16(record + 4)?);
            let format = bytes.u16(record + 6)?;
            let segment_offset = bytes.u64(record + 8)?;
            let pages = usize::from(bytes.u16(record + 20)?);
            if page_size == 0 || (format != 8 && format != 7) {
                return Err(unsupported(format!("collection chain format {format}")));
            }
            let record_size = bytes.u32(record)? as usize;
            bytes.check(record, record_size)?;
            if record_size < 22 + pages * 2 {
                return Err(malformed("the collection chain starts are truncated"));
            }
            for page in 0..pages {
                let first = bytes.u16(record + 22 + page * 2)?;
                if first == 0xffff {
                    continue;
                }
                let mut chains = vec![first];
                if first & 0x8000 != 0 {
                    chains.clear();
                    let mut chain_index = usize::from(first & 0x7fff);
                    loop {
                        if 22 + chain_index * 2 + 2 > record_size {
                            return Err(malformed("a multi-chain index is out of range"));
                        }
                        let value = bytes.u16(record + 22 + chain_index * 2)?;
                        chains.push(value & 0x7fff);
                        chain_index += 1;
                        if value & 0x8000 != 0 {
                            break;
                        }
                    }
                }
                for chain in chains {
                    let page_offset = segment_offset + page as u64 * page_size;
                    let mut offset = page_offset + u64::from(chain);
                    loop {
                        if offset < page_offset || offset - page_offset >= page_size {
                            return Err(malformed("a collection fixup leaves its page"));
                        }
                        let raw = collection.bytes.u64(offset as usize)?;
                        let source = base.wrapping_add(offset);
                        let owner = upper_bound(&starts, source).checked_sub(1);
                        if let Some(owner) = owner
                            && source - ranges[owner].1 < ranges[owner].2
                        {
                            let target = if format == 8 {
                                Some(raw & 0x3fff_ffff)
                            } else if raw & (1 << 62) == 0 {
                                Some(
                                    raw & if raw >> 63 == 1 {
                                        0xffff_ffff
                                    } else {
                                        0x7ff_ffff_ffff
                                    },
                                )
                            } else {
                                None
                            };
                            if let Some(target) = target {
                                result
                                    .entry(ranges[owner].0.to_string())
                                    .or_default()
                                    .push(Reference::new(2, source, base.wrapping_add(target)));
                            }
                        }
                        let next = (raw >> 51) & if format == 8 { 0xfff } else { 0x7ff };
                        if next == 0 {
                            break;
                        }
                        offset += next * 4;
                    }
                }
            }
        }
        Ok(result)
    }
}
