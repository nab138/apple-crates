use crate::{
    APP_GROUPS_ENTITLEMENT, DeviceFamily, Error, MAX_METADATA_SIZE, MAX_PLIST_DEPTH, Metadata,
    io_error,
};
use plist::stream::Event;
use plist::{Dictionary, Value};
use std::fs;
use std::io::Cursor;
use std::path::Path;

pub(crate) fn apply_info_metadata(info: &mut Dictionary, metadata: &Metadata) {
    for (key, value) in [
        ("CFBundleIdentifier", &metadata.bundle_id),
        ("CFBundleDisplayName", &metadata.name),
        ("CFBundleName", &metadata.name),
        ("CFBundleShortVersionString", &metadata.version),
        ("CFBundleVersion", &metadata.build),
        ("CFBundleExecutable", &metadata.executable),
        ("MinimumOSVersion", &metadata.minimum_os),
    ] {
        info.insert(key.to_string(), Value::String(value.clone()));
    }
    if metadata.device_families.is_empty() {
        info.remove("UIDeviceFamily");
    } else {
        info.insert(
            "UIDeviceFamily".into(),
            Value::Array(
                metadata
                    .device_families
                    .iter()
                    .map(|family| Value::Integer(family.id().into()))
                    .collect(),
            ),
        );
    }
}

pub fn info_xml(info: Dictionary) -> Result<String, Error> {
    let mut bytes = Vec::new();
    Value::Dictionary(info)
        .to_writer_xml(&mut bytes)
        .map_err(|source| Error::Plist {
            label: "Info.plist".into(),
            source,
        })?;
    Ok(String::from_utf8(bytes).expect("plist XML is UTF-8"))
}

pub fn read_info_plist(path: &Path) -> Result<Dictionary, Error> {
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(io_error("open", path))?
        .take(MAX_METADATA_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error("read", path))?;
    if bytes.len() as u64 > MAX_METADATA_SIZE {
        return Err(Error::TooLarge("Info.plist".into()));
    }
    let info = parse_plist(&bytes, "Info.plist")?;
    info_metadata(&info)?;
    Ok(info)
}

pub(crate) fn info_metadata(info: &Dictionary) -> Result<Metadata, Error> {
    let bundle_id = required_plist_string(info, "Info.plist", "CFBundleIdentifier")?;
    let executable = required_plist_string(info, "Info.plist", "CFBundleExecutable")?;
    // Either version can stand in for the other; both are rewritten when signing.
    let (version, build) = match (
        plist_string(info, "CFBundleShortVersionString"),
        plist_string(info, "CFBundleVersion"),
    ) {
        (Some(version), Some(build)) => (version, build),
        (Some(version), None) | (None, Some(version)) => (version, version),
        (None, None) => {
            return Err(Error::MissingKey {
                label: String::from("Info.plist"),
                key: "CFBundleVersion",
            });
        }
    };
    Ok(Metadata {
        name: plist_string(info, "CFBundleDisplayName")
            .or_else(|| plist_string(info, "CFBundleName"))
            .unwrap_or(executable)
            .to_string(),
        bundle_id: bundle_id.to_string(),
        version: version.to_string(),
        build: build.to_string(),
        executable: executable.to_string(),
        minimum_os: required_plist_string(info, "Info.plist", "MinimumOSVersion")?.to_string(),
        device_families: device_families(info),
    })
}

/// Parse a property list from an IPA, refusing ones nested deeply enough to
/// overflow the parser's stack.
pub fn parse_plist(bytes: &[u8], label: &str) -> Result<Dictionary, Error> {
    if is_shallow(bytes) {
        plist::from_bytes(bytes).map_err(|source| Error::Plist {
            label: label.to_string(),
            source,
        })
    } else {
        Err(Error::PlistDepth(label.to_string()))
    }
}

/// Whether `bytes` holds a plist no deeper than `MAX_PLIST_DEPTH`, read without recursion.
pub(crate) fn is_shallow(bytes: &[u8]) -> bool {
    // The reader may repeat an error forever, so I stop at the first one and let the
    // parser report it.
    plist::stream::Reader::new(Cursor::new(bytes))
        .map_while(Result::ok)
        .try_fold(0usize, |depth, event| match event {
            Event::StartArray(_) | Event::StartDictionary(_) if depth < MAX_PLIST_DEPTH => {
                Some(depth + 1)
            }
            Event::StartArray(_) | Event::StartDictionary(_) => None,
            Event::EndCollection => Some(depth.saturating_sub(1)),
            _ => Some(depth),
        })
        .is_some()
}

pub(crate) fn app_groups(entitlements: &Dictionary) -> Vec<String> {
    entitlements
        .get(APP_GROUPS_ENTITLEMENT)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_string)
        .map(ToString::to_string)
        .collect()
}

pub(crate) fn required_plist_string<'a>(
    info: &'a Dictionary,
    label: &str,
    key: &'static str,
) -> Result<&'a str, Error> {
    plist_string(info, key).ok_or_else(|| Error::MissingKey {
        label: label.to_string(),
        key,
    })
}

pub(crate) fn plist_string<'a>(plist: &'a Dictionary, key: &str) -> Option<&'a str> {
    plist.get(key).and_then(Value::as_string)
}

pub(crate) fn device_families(info: &Dictionary) -> Vec<DeviceFamily> {
    let mut families: Vec<DeviceFamily> = info
        .get("UIDeviceFamily")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_unsigned_integer)
        .filter_map(DeviceFamily::from_id)
        .collect();
    families.sort();
    families.dedup();
    families
}
