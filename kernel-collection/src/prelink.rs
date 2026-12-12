// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: the __PRELINK_INFO part
// of assignSegmentRegionsAndOffsets (940) and generatePrelinkInfo (5042). Licensed under the
// Apple Public Source License 2.0, see ../LICENSE.

use crate::buffer::Buffer;
use crate::error::{BuildError, Result};
use crate::image::Image;
use crate::options::Kext;
use crate::plist_xml::dictionary_to_xml;
use plist::{Dictionary, Integer, Value};

/// Wide enough in the XML that the real address fits when it replaces this one.
const LARGE_ADDRESS: i64 = 0x7fff_ffff_ffff_ffff;
/// `KModInfo64_v1`, packed to 4 bytes.
const KMOD_INFO_VERSION: usize = 8;
const KMOD_INFO_ADDRESS: usize = 156;
const KMOD_INFO_SIZE: usize = 164;

fn integer(value: i64) -> Value {
    Value::Integer(Integer::from(value))
}

/// The prelink info dictionary of a built collection.
pub fn read_prelink_info(collection: &[u8]) -> Result<Dictionary> {
    let slice = macho::Slice::parse(collection.to_vec())?;
    let segment = slice
        .segments()?
        .into_iter()
        .find(|segment| segment.name == "__PRELINK_INFO")
        .ok_or_else(|| BuildError::Prelink("the collection has no __PRELINK_INFO".to_string()))?;
    let data = collection
        .get(segment.file_offset as usize..(segment.file_offset + segment.file_size) as usize)
        .ok_or_else(|| BuildError::Prelink("__PRELINK_INFO is outside the file".to_string()))?;
    // The segment is padded with zeros after the property list.
    let end = data
        .windows(8)
        .rposition(|window| window == b"</plist>")
        .ok_or_else(|| BuildError::Prelink("the prelink info has no end".to_string()))?
        + 8;
    Value::from_reader(std::io::Cursor::new(&data[..end]))
        .map_err(|error| BuildError::Prelink(error.to_string()))?
        .into_dictionary()
        .ok_or_else(|| BuildError::Prelink("the prelink info is not a dictionary".to_string()))
}

/// The path of the executable below its bundle, or just its name.
fn executable_relative_path(executable_path: &str, bundle_path: &str) -> String {
    match executable_path.strip_prefix(bundle_path) {
        Some(rest) => rest.strip_prefix('/').unwrap_or(rest).to_string(),
        None => executable_path
            .rsplit('/')
            .next()
            .unwrap_or(executable_path)
            .to_string(),
    }
}

fn has_kmod_info(image: &Image) -> bool {
    image.slice.symbols().is_ok_and(|symbols| {
        symbols.iter().any(|symbol| {
            symbol.name == "_kmod_info" && symbol.kind & macho::N_TYPE == macho::N_SECT
        })
    })
}

/// The dictionary with every address still a placeholder, which sizes the region.
/// `codeless` must be sorted by bundle id.
pub fn initial_prelink_info(
    images: &[Image],
    codeless: &[&Kext],
    extra: &Dictionary,
    volume_root_len: usize,
) -> Dictionary {
    let mut bundles = Vec::new();
    for image in images {
        if let Some(plist) = &image.info_plist {
            let mut entry = plist.clone();
            entry.insert(
                "_PrelinkBundlePath".to_string(),
                Value::String(image.bundle_path.clone()),
            );
            entry.insert(
                "_PrelinkExecutableLoadAddr".to_string(),
                integer(LARGE_ADDRESS),
            );
            if !image.path.is_empty() {
                entry.insert(
                    "_PrelinkExecutableRelativePath".to_string(),
                    Value::String(executable_relative_path(&image.path, &image.bundle_path)),
                );
            }
            // The size of the __TEXT sections in the collection, because the segments are packed.
            let text_size = image
                .segments
                .iter()
                .find(|segment| segment.info.name == "__TEXT")
                .map_or(0, |segment| {
                    if segment.size_of_sections == 0 {
                        segment.info.file_size as u32 as u64
                    } else {
                        segment.size_of_sections
                    }
                });
            if text_size != 0 {
                entry.insert(
                    "_PrelinkExecutableSize".to_string(),
                    integer(text_size as i64),
                );
            }
            entry.insert(
                "_PrelinkExecutableSourceAddr".to_string(),
                integer(LARGE_ADDRESS),
            );
            if has_kmod_info(image) {
                entry.insert("_PrelinkKmodInfo".to_string(), integer(LARGE_ADDRESS));
            }
            bundles.push(Value::Dictionary(entry));
        }
    }
    for kext in codeless {
        let mut entry = kext.info_plist.clone();
        entry.insert(
            "_PrelinkBundlePath".to_string(),
            Value::String(kext.bundle_path.clone()),
        );
        if volume_root_len != 0 {
            // kmutil records the absolute path of the bundle in the volume it linked.
            let root = format!("/{}", "b".repeat(volume_root_len.saturating_sub(1)));
            entry.insert(
                "_CodelessKextBundlePath".to_string(),
                Value::String(format!("{root}{}", kext.bundle_path)),
            );
        }
        entry.insert(
            "_PrelinkExecutableLoadAddr".to_string(),
            integer(LARGE_ADDRESS),
        );
        entry.insert(
            "_PrelinkExecutableSourceAddr".to_string(),
            integer(LARGE_ADDRESS),
        );
        bundles.push(Value::Dictionary(entry));
    }
    let mut dictionary = Dictionary::new();
    extra.iter().for_each(|(key, value)| {
        dictionary.insert(key.clone(), value.clone());
    });
    if !dictionary.contains_key("_PrelinkInfoDictionary") {
        dictionary.insert("_PrelinkInfoDictionary".to_string(), Value::Array(bundles));
    }
    if !dictionary.contains_key("_PrelinkKCID") {
        dictionary.insert("_PrelinkKCID".to_string(), Value::Data(vec![0; 16]));
    }
    dictionary
}

fn bundle_id(entry: &Dictionary) -> Option<&str> {
    entry.get("CFBundleIdentifier").and_then(Value::as_string)
}

/// `generatePrelinkInfo`: the real load addresses, and the `kmod_info` of each kext fixed up.
pub fn fill_prelink_info(
    dictionary: &mut Dictionary,
    images: &[Image],
    buffer: &mut Buffer,
    base_address: u64,
) -> Result<()> {
    let bundles = dictionary
        .get_mut("_PrelinkInfoDictionary")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| BuildError::Prelink("there is no bundle array".to_string()))?;
    for entry in bundles.iter_mut() {
        let entry = entry
            .as_dictionary_mut()
            .ok_or_else(|| BuildError::Prelink("a bundle is not a dictionary".to_string()))?;
        let id = bundle_id(entry)
            .ok_or_else(|| BuildError::Prelink("a bundle has no identifier".to_string()))?
            .to_string();
        let image = match images.iter().find(|image| image.id == id) {
            Some(image) => image,
            // Codeless kexts have no addresses.
            None => continue,
        };
        let load_address = image.locations[0].vm_address;
        entry.insert(
            "_PrelinkExecutableLoadAddr".to_string(),
            integer(load_address as i64),
        );
        entry.insert(
            "_PrelinkExecutableSourceAddr".to_string(),
            integer(load_address as i64),
        );
        let kmod_info = image
            .symbols
            .globals
            .get("_kmod_info")
            .or_else(|| image.symbols.locals.get("_kmod_info"))
            .copied();
        if let Some(address) = kmod_info {
            entry.insert("_PrelinkKmodInfo".to_string(), integer(address as i64));
            let at = (address - base_address) as usize;
            let version = buffer.u32(at + KMOD_INFO_VERSION);
            if version != 1 {
                return Err(BuildError::Input {
                    image: image.id.clone(),
                    reason: format!("its kmod_info has the unsupported version {version}"),
                });
            }
            let text = image
                .segments
                .iter()
                .zip(&image.locations)
                .find(|(segment, _)| segment.info.name == "__TEXT")
                .map(|(_, location)| (location.vm_address, location.size))
                .unwrap_or_default();
            buffer.set_u64(at + KMOD_INFO_ADDRESS, text.0);
            buffer.set_u64(at + KMOD_INFO_SIZE, text.1);
        }
    }
    Ok(())
}

/// The XML of `dictionary`, which must not outgrow the `capacity` the region has.
pub fn write_prelink_info(dictionary: &Dictionary, capacity: u64) -> Result<Vec<u8>> {
    let xml = dictionary_to_xml(dictionary);
    if xml.len() as u64 > capacity {
        Err(BuildError::Overflow(format!(
            "the prelink info, {:#x} bytes for {:#x}",
            xml.len(),
            capacity
        )))
    } else {
        Ok(xml)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executables_are_named_below_their_bundle() {
        assert_eq!(
            executable_relative_path(
                "/System/Library/Extensions/A.kext/A",
                "/System/Library/Extensions/A.kext"
            ),
            "A"
        );
        assert_eq!(
            executable_relative_path("/x/Contents/MacOS/B", "/y/B.kext"),
            "B"
        );
        assert_eq!(
            executable_relative_path("/y/B.kext/Contents/MacOS/B", "/y/B.kext"),
            "Contents/MacOS/B"
        );
    }
}
