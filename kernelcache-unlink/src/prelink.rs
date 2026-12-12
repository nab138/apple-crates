// Derived from vphone-cli's KDKLinkSymbols.swift (MIT, Lakr233), a port of ipsw#1372 symbols.go
// (MIT, blacktop).
use crate::error::{Result, malformed};
use crate::image::KernelCollection;
use plist::{Dictionary, Value};
use std::collections::HashMap;

/// Names the symbol map gives to addresses of the collection, such as the one of a recipe.
pub type KnownSymbols = HashMap<u64, Vec<String>>;

#[derive(Debug, thiserror::Error)]
pub enum KnownSymbolsError {
    #[error("The symbol map is not a JSON object of names: {0}")]
    Parsing(serde_json::Error),
    #[error("The symbol map entry {0} is not an address with a name or names")]
    Entry(String),
}

/// Read a map of addresses to a name or names, with addresses in decimal or `0x`, `0o`, `0b`
/// or Go's leading-zero octal spelling.
pub fn parse_known_symbols(json: &[u8]) -> std::result::Result<KnownSymbols, KnownSymbolsError> {
    let raw: HashMap<String, serde_json::Value> =
        serde_json::from_slice(json).map_err(KnownSymbolsError::Parsing)?;
    raw.into_iter()
        .map(|(key, value)| {
            let address = key
                .strip_prefix("0x")
                .or_else(|| key.strip_prefix("0X"))
                .map(|digits| u64::from_str_radix(digits, 16))
                .or_else(|| {
                    key.strip_prefix("0o")
                        .map(|digits| u64::from_str_radix(digits, 8))
                })
                .or_else(|| {
                    key.strip_prefix("0b")
                        .map(|digits| u64::from_str_radix(digits, 2))
                })
                .unwrap_or_else(|| {
                    if key.len() > 1 && key.starts_with('0') {
                        u64::from_str_radix(&key, 8)
                    } else {
                        key.parse()
                    }
                });
            let names = match value {
                serde_json::Value::String(name) => Some(vec![name]),
                serde_json::Value::Array(names) => names
                    .into_iter()
                    .map(|name| name.as_str().map(str::to_string))
                    .collect(),
                _ => None,
            };
            match (address, names) {
                (Ok(address), Some(names)) => Ok((address, names)),
                _ => Err(KnownSymbolsError::Entry(key)),
            }
        })
        .collect()
}

/// A property list embedded in the collection, which pads it with zeros.
pub(crate) fn plist_at(
    collection: &KernelCollection,
    address: u64,
    count: u64,
) -> Result<Dictionary> {
    let mut bytes = collection.read(count, address)?;
    while let Some((0, rest)) = bytes.split_last() {
        bytes = rest;
    }
    match Value::from_reader(std::io::Cursor::new(bytes))? {
        Value::Dictionary(dictionary) => Ok(dictionary),
        _ => Err(malformed(
            "the collection's metadata is not a dictionary property list",
        )),
    }
}

/// The `_PrelinkInfoDictionary` of the collection's `__PRELINK_INFO`.
pub(crate) fn prelink_info(collection: &KernelCollection) -> Result<Vec<Dictionary>> {
    let segment = collection
        .segments()
        .find(|segment| segment.name == "__PRELINK_INFO")
        .ok_or_else(|| malformed("the collection has no __PRELINK_INFO"))?;
    let mut root = plist_at(collection, segment.vm_address, segment.file_size)?;
    Ok(match root.remove("_PrelinkInfoDictionary") {
        Some(Value::Array(infos)) => infos
            .into_iter()
            .filter_map(|info| info.into_dictionary())
            .collect(),
        _ => Vec::new(),
    })
}

pub(crate) fn string<'lt>(dictionary: &'lt Dictionary, key: &str) -> Option<&'lt str> {
    dictionary.get(key).and_then(Value::as_string)
}

/// An integer property as an unsigned 64-bit value, as `NSNumber.uint64Value` reads it.
pub(crate) fn unsigned(dictionary: &Dictionary, key: &str) -> Option<u64> {
    dictionary.get(key).and_then(|value| {
        value
            .as_unsigned_integer()
            .or_else(|| value.as_signed_integer().map(|signed| signed as u64))
    })
}
