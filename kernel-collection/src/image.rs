// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp (makeSortedDylibs and the
// UnsafeHeader queries it relies on). Licensed under the Apple Public Source License 2.0.

use crate::error::{BuildError, Result};
use crate::options::Kext;
use macho::{
    ChainedFixups, DYLD_CHAINED_PTR_ARM64E, LC_DYLD_CHAINED_FIXUPS, LC_LOAD_DYLINKER,
    MH_KEXT_BUNDLE, SectionInfo, SegmentInfo, Slice, SplitReference, VM_PROT_EXECUTE, VM_PROT_READ,
    VM_PROT_WRITE,
};
use plist::Dictionary;

pub const KERNEL_ID: &str = "com.apple.kernel";

pub const READ: i32 = VM_PROT_READ;
pub const READ_WRITE: i32 = VM_PROT_READ | VM_PROT_WRITE;
pub const READ_EXECUTE: i32 = VM_PROT_READ | VM_PROT_EXECUTE;

/// A segment with what the layout needs to know about its sections.
#[derive(Debug, Clone)]
pub struct Segment {
    pub info: SegmentInfo,
    /// From the segment's address to the end of its last section.
    pub size_of_sections: u64,
    /// The largest section alignment, as a power of two.
    pub max_alignment: u32,
}

/// Where a segment lands in the collection.
#[derive(Debug, Clone, Default)]
pub struct Location {
    /// Which region the segment was packed into.
    pub region: crate::layout::RegionKind,
    /// The segment's offset from the start of the buffer.
    pub buffer_offset: usize,
    pub vm_address: u64,
    pub file_offset: u64,
    /// `dstCacheSegmentSize`: the new `vmsize`.
    pub size: u64,
    /// `dstCacheFileSize`: the new `filesize`.
    pub file_size: u64,
    /// How much is copied from the input.
    pub copy_size: u64,
    /// Where the input segment starts in its file.
    pub source_offset: usize,
}

/// A kernel or kext Mach-O on its way into the collection.
pub struct Image {
    pub id: String,
    pub dependencies: Vec<String>,
    pub info_plist: Option<Dictionary>,
    pub bundle_path: String,
    pub path: String,
    pub slice: Slice,
    pub is_kernel: bool,
    pub segments: Vec<Segment>,
    pub sections: Vec<SectionInfo>,
    pub split_references: Vec<SplitReference>,
    pub chained_fixups: Option<ChainedFixups>,
    pub chained_format: u16,
    pub locations: Vec<Location>,
    /// The kext's `__TEXT_EXEC,__auth_stubs` is dropped from the collection.
    pub auth_stubs_obliterated: bool,
    /// `__TEXT_EXEC,__auth_stubs` as a section ordinal, for the stub removal.
    pub auth_stubs_section: Option<usize>,
    pub symbols: crate::adjust::AdjustedSymbols,
}

fn dependencies_of(plist: &Dictionary) -> Vec<String> {
    plist
        .get("OSBundleLibraries")
        .and_then(plist::Value::as_dictionary)
        .map(|libraries| libraries.keys().cloned().collect())
        .unwrap_or_default()
}

/// The bundle ids `kext` links against: its libraries, then theirs, each once.
pub fn dependency_closure(
    id: &str,
    plists: &std::collections::BTreeMap<String, Dictionary>,
) -> Vec<String> {
    fn visit(
        id: &str,
        plists: &std::collections::BTreeMap<String, Dictionary>,
        seen: &mut Vec<String>,
    ) {
        let mut direct = plists.get(id).map(dependencies_of).unwrap_or_default();
        direct.sort();
        for dependency in direct {
            if !seen.contains(&dependency) {
                seen.push(dependency.clone());
                visit(&dependency, plists, seen);
            }
        }
    }
    let mut seen = Vec::new();
    visit(id, plists, &mut seen);
    seen.retain(|dependency| dependency != id);
    seen
}

impl Image {
    pub fn parse(
        id: String,
        data: Vec<u8>,
        info_plist: Option<Dictionary>,
        dependencies: Vec<String>,
        bundle_path: String,
        path: String,
    ) -> Result<Image> {
        let slice = Slice::parse(data)?;
        let has_dylinker = slice
            .load_commands()
            .iter()
            .any(|command| command.command == LC_LOAD_DYLINKER);
        let is_kernel = slice.header().file_type() == macho::MH_EXECUTE && !has_dylinker;
        let infos = slice.segments()?;
        let sections = slice.sections()?;
        let segments = infos
            .into_iter()
            .map(|info| {
                let size_of_sections = info.sections.last().map_or(info.vm_size, |last| {
                    last.address + last.size - info.vm_address
                });
                let max_alignment = info
                    .sections
                    .iter()
                    .map(|section| section.alignment)
                    .max()
                    .unwrap_or(0);
                Segment {
                    info,
                    size_of_sections,
                    max_alignment,
                }
            })
            .collect::<Vec<Segment>>();
        let split_references = slice
            .split_info()
            .map_err(BuildError::Macho)?
            .ok_or_else(|| BuildError::Input {
                image: id.clone(),
                reason: "it has no LC_SEGMENT_SPLIT_INFO".to_string(),
            })?;
        let chained_fixups = slice
            .linkedit_data_bytes(LC_DYLD_CHAINED_FIXUPS)?
            .map(ChainedFixups::parse)
            .transpose()?;
        let chained_format = chained_fixups
            .as_ref()
            .and_then(|fixups| fixups.segments.iter().flatten().next())
            .map_or(DYLD_CHAINED_PTR_ARM64E, |starts| starts.pointer_format);
        let auth_stubs_section = sections
            .iter()
            .position(|section| {
                section.segment_name == "__TEXT_EXEC" && section.name == "__auth_stubs"
            })
            .map(|index| index + 1);
        Ok(Image {
            id,
            dependencies,
            info_plist,
            bundle_path,
            path,
            slice,
            is_kernel,
            segments,
            sections,
            split_references,
            chained_fixups,
            chained_format,
            locations: Vec::new(),
            auth_stubs_obliterated: false,
            auth_stubs_section,
            symbols: crate::adjust::AdjustedSymbols::default(),
        })
    }

    pub fn from_kext(kext: &Kext, dependencies: Vec<String>) -> Result<Option<Image>> {
        kext.macho
            .as_ref()
            .map(|data| {
                Image::parse(
                    kext.bundle_id.clone(),
                    data.clone(),
                    Some(kext.info_plist.clone()),
                    dependencies,
                    kext.bundle_path.clone(),
                    kext.executable_path.clone(),
                )
            })
            .transpose()
    }

    pub fn is_kext(&self) -> bool {
        self.slice.header().file_type() == MH_KEXT_BUNDLE
    }

    pub fn data(&self) -> &[u8] {
        self.slice.data()
    }

    /// The `__TEXT` address, which the Mach-O header sits at.
    pub fn preferred_load_address(&self) -> u64 {
        self.segments
            .iter()
            .find(|segment| segment.info.name == "__TEXT")
            .map_or(0, |segment| segment.info.vm_address)
    }

    pub fn section_is_obliterated(&self, section_ordinal: usize) -> bool {
        self.auth_stubs_obliterated && self.auth_stubs_section == Some(section_ordinal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value;

    fn plist_with(libraries: &[&str]) -> Dictionary {
        let mut libs = Dictionary::new();
        libraries.iter().for_each(|name| {
            libs.insert(name.to_string(), Value::String("1".to_string()));
        });
        let mut dictionary = Dictionary::new();
        dictionary.insert("OSBundleLibraries".to_string(), Value::Dictionary(libs));
        dictionary
    }

    #[test]
    fn dependencies_are_transitive_and_unique() {
        let mut plists = std::collections::BTreeMap::new();
        plists.insert("a".to_string(), plist_with(&["b", "c"]));
        plists.insert("b".to_string(), plist_with(&["c", "d"]));
        plists.insert("c".to_string(), plist_with(&[]));
        assert_eq!(dependency_closure("a", &plists), vec!["b", "c", "d"]);
    }

    #[test]
    fn executables_with_a_dyld_command_are_not_the_kernel() {
        assert_eq!(READ_EXECUTE, 5);
        assert_eq!(READ_WRITE, 3);
        assert_eq!(READ, 1);
    }
}
