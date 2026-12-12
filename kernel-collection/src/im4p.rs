// Not derived from dyld: the container kmutil puts the collection in (`--compress
// --img4-encode --split-ro-rx-tags`). Licensed under the Apple Public Source License 2.0, as
// the crate is.

use crate::error::{BuildError, Result};
use lzfse_rust::LzfseEncoder;
use macho::Slice;

const COMPRESSION_LZFSE: u8 = 1;

/// How `wrap_im4p` puts a collection in an IM4P.
#[derive(Debug, Clone)]
pub struct Im4pOptions {
    /// The IM4P's version string; the collection's `KMBuildVersion` if `None`.
    pub version: Option<String>,
    /// Compress the payload with LZFSE.
    pub compress: bool,
    /// Describe where the collection's read-only, executable and writable parts are, as
    /// `--split-ro-rx-tags` does.
    pub split_tags: bool,
}

impl Default for Im4pOptions {
    fn default() -> Self {
        Im4pOptions {
            version: None,
            compress: true,
            split_tags: true,
        }
    }
}

fn der_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        vec![length as u8]
    } else {
        let bytes = length.to_be_bytes();
        let significant: Vec<u8> = bytes
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect();
        let mut out = vec![0x80 | significant.len() as u8];
        out.extend(significant);
        out
    }
}

fn der(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend(der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_integer(value: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = value
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|byte| *byte == 0)
        .collect();
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der(&[0x02], &bytes)
}

/// The tag of an Image4 property: the four characters as a high tag number of a private,
/// constructed tag.
fn property_tag(name: &[u8; 4]) -> Vec<u8> {
    let number = u32::from_be_bytes(*name);
    let mut groups = Vec::new();
    let mut rest = number;
    loop {
        groups.push((rest & 0x7f) as u8);
        rest >>= 7;
        if rest == 0 {
            break;
        }
    }
    groups.reverse();
    let last = groups.len() - 1;
    let mut tag = vec![0xff];
    tag.extend(
        groups
            .iter()
            .enumerate()
            .map(|(index, group)| if index == last { *group } else { group | 0x80 }),
    );
    tag
}

/// The properties `--split-ro-rx-tags` describes the layout with, sorted by name.
fn layout_properties(fileset: &[u8]) -> Result<Vec<([u8; 4], u64)>> {
    let slice = Slice::parse(fileset.to_vec())?;
    let segments = slice.segments()?;
    let find = |name: &str| segments.iter().find(|segment| segment.name == name);
    let mut properties = Vec::new();
    if let Some(thread) = slice
        .load_commands()
        .into_iter()
        .find(|command| command.command == macho::LC_UNIXTHREAD)
    {
        let pc = 16 + 8 * 32;
        if thread.data.len() >= pc + 8 {
            properties.push((
                *b"kcep",
                u64::from_le_bytes(thread.data[pc..pc + 8].try_into().expect("eight bytes")),
            ));
        }
    }
    // The address the collection is linked at.
    if let Some(text) = find("__TEXT") {
        properties.push((*b"kclo", text.vm_address));
    }
    let sptm = find("__DATA_SPTM");
    let text_exec = find("__TEXT_EXEC");
    let read_only_end = sptm.or(text_exec).map(|segment| segment.file_offset);
    if let Some(end) = read_only_end {
        properties.push((*b"kcrf", 0));
        properties.push((*b"kcrz", end));
    }
    if let Some(segment) = sptm {
        properties.push((*b"kcsf", segment.file_offset));
        properties.push((*b"kcsz", segment.file_size));
    }
    if let Some(segment) = text_exec {
        properties.push((*b"kcxf", segment.file_offset));
        properties.push((*b"kcxz", segment.file_size));
    }
    if let Some(segment) = find("__TEXT_BOOT_EXEC") {
        properties.push((*b"kcbf", segment.file_offset));
        properties.push((*b"kcbz", segment.file_size));
    }
    // The writable part starts at the prelink info and ends with __DATA.
    if let (Some(info), Some(data)) = (find("__PRELINK_INFO"), find("__DATA")) {
        properties.push((*b"kcwf", info.file_offset));
        properties.push((
            *b"kcwz",
            data.file_offset + data.file_size - info.file_offset,
        ));
    }
    if let Some(segment) = find("__LINKEDIT") {
        properties.push((*b"kclf", segment.file_offset));
        properties.push((*b"kclz", segment.file_size));
    }
    properties.sort_by_key(|(name, _)| u32::from_be_bytes(*name));
    Ok(properties)
}

/// The `KMBuildVersion` kmutil recorded in the collection's prelink info.
fn build_version(fileset: &[u8]) -> Option<String> {
    let info = crate::prelink::read_prelink_info(fileset).ok()?;
    info.get("KMBuildVersion")?.as_string().map(str::to_string)
}

/// `fileset` as a `krnl` IM4P: LZFSE compressed, with the layout tags of `--split-ro-rx-tags`.
pub fn wrap_im4p(fileset: &[u8], options: &Im4pOptions) -> Result<Vec<u8>> {
    let version = options
        .version
        .clone()
        .or_else(|| build_version(fileset))
        .unwrap_or_default();
    let data = if options.compress {
        let mut compressed = Vec::new();
        LzfseEncoder::default()
            .encode_bytes(fileset, &mut compressed)
            .map_err(|error| BuildError::Image4(format!("LZFSE compression failed: {error}")))?;
        compressed
    } else {
        fileset.to_vec()
    };
    let mut body = Vec::new();
    body.extend(der(&[0x16], b"IM4P"));
    body.extend(der(&[0x16], b"krnl"));
    body.extend(der(&[0x16], version.as_bytes()));
    body.extend(der(&[0x04], &data));
    if options.compress {
        let mut compression = der_integer(u64::from(COMPRESSION_LZFSE));
        compression.extend(der_integer(fileset.len() as u64));
        body.extend(der(&[0x30], &compression));
    }
    if options.split_tags {
        let mut properties = Vec::new();
        for (name, value) in layout_properties(fileset)? {
            let mut entry = der(&[0x16], &name);
            entry.extend(der_integer(value));
            properties.extend(der(&property_tag(&name), &der(&[0x30], &entry)));
        }
        let mut payp = der(&[0x16], b"PAYP");
        payp.extend(der(&[0x31], &properties));
        body.extend(der(&[0xa0], &der(&[0x30], &payp)));
    }
    Ok(der(&[0x30], &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{kernel, kext};
    use crate::{BuildOptions, Kext, Layout, build};
    use image4::PayloadRef;
    use plist::{Dictionary, Value};

    #[test]
    fn wrapped_collections_parse_as_payloads() {
        let mut plist = Dictionary::new();
        plist.insert(
            "CFBundleIdentifier".to_string(),
            Value::String("com.example.a".to_string()),
        );
        let mut libraries = Dictionary::new();
        libraries.insert(
            "com.apple.kernel".to_string(),
            Value::String("1.0".to_string()),
        );
        plist.insert(
            "OSBundleLibraries".to_string(),
            Value::Dictionary(libraries),
        );
        let kexts = [Kext {
            bundle_id: "com.example.a".to_string(),
            macho: Some(kext(0x1_0000)),
            info_plist: plist,
            bundle_path: "/System/Library/Extensions/A.kext".to_string(),
            executable_path: "/System/Library/Extensions/A.kext/A".to_string(),
        }];
        let mut options = BuildOptions::new(Layout::KernelLast);
        options.extra_prelink_info.insert(
            "KMBuildVersion".to_string(),
            Value::String("KernelManagement_host-1".to_string()),
        );
        let collection = build(&kernel(), &kexts, &options).unwrap();
        let wrapped = wrap_im4p(&collection, &Im4pOptions::default()).unwrap();
        let payload = PayloadRef::parse(&wrapped).unwrap();
        assert_eq!(payload.tag().to_bytes(), *b"krnl");
        assert_eq!(
            payload.compr_info().unwrap().uncompressed_size as usize,
            collection.len()
        );
        assert!(payload.props().is_some());
        let plain = wrap_im4p(
            &collection,
            &Im4pOptions {
                compress: false,
                split_tags: false,
                ..Im4pOptions::default()
            },
        )
        .unwrap();
        let payload = PayloadRef::parse(&plain).unwrap();
        assert_eq!(payload.data(), &collection[..]);
        assert!(payload.props().is_none());
    }

    #[test]
    fn property_tags_match_apples() {
        // The tag of kcbf in a real kernelcache.
        assert_eq!(
            property_tag(b"kcbf"),
            vec![0xff, 0x86, 0xdb, 0x8d, 0xc4, 0x66]
        );
    }

    #[test]
    fn integers_are_minimal_and_positive() {
        assert_eq!(der_integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(
            der_integer(0x0224_8000),
            vec![0x02, 0x04, 0x02, 0x24, 0x80, 0x00]
        );
        assert_eq!(der_integer(0x80), vec![0x02, 0x02, 0x00, 0x80]);
    }

    #[test]
    fn lengths_are_minimal() {
        assert_eq!(der_length(5), vec![5]);
        assert_eq!(der_length(0x80), vec![0x81, 0x80]);
        assert_eq!(der_length(0xbd7d32), vec![0x83, 0xbd, 0x7d, 0x32]);
    }
}
