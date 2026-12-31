// Ports FirmwarePatcher/DeviceTree/DeviceTreePatchDefinitions.swift and the value encoders of
// DeviceTreePatcher.swift.

use crate::device_tree::DeviceTreeError;

/// The value to write into a device tree property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue {
    /// NUL-terminated, then padded or cut to the property's length.
    String(&'static str),
    /// Little-endian, in 1, 2, 4 or 8 bytes.
    Integer(u64),
    /// Raw bytes, padded or cut: multi-string blobs and geometry.
    Bytes(Vec<u8>),
}

impl PropertyValue {
    pub fn encode(&self, length: usize) -> Result<Vec<u8>, DeviceTreeError> {
        match self {
            PropertyValue::String(text) => Ok(encode_fixed_string(text, length)),
            PropertyValue::Integer(value) => encode_integer(*value, length),
            PropertyValue::Bytes(bytes) => Ok(encode_fixed_bytes(bytes, length)),
        }
    }
}

/// A rewrite of one existing property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyPatch {
    pub node_path: &'static [&'static str],
    pub property: &'static str,
    pub length: usize,
    pub flags: u16,
    pub value: PropertyValue,
    pub patch_id: &'static str,
    pub description: String,
}

/// A property of a node `AddChildNodePatch` creates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyDefinition {
    pub name: &'static str,
    pub length: usize,
    pub flags: u16,
    pub value: PropertyValue,
}

/// A brand-new child under an existing parent; its `name` property is added from `node_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddChildNodePatch {
    pub parent_path: &'static [&'static str],
    pub node_name: &'static str,
    pub properties: Vec<PropertyDefinition>,
    pub patch_id: &'static str,
    pub description: &'static str,
}

pub fn encode_fixed_string(text: &str, length: usize) -> Vec<u8> {
    let mut raw = text.as_bytes().to_vec();
    raw.push(0);
    raw.resize(length, 0);
    raw
}

pub fn encode_fixed_bytes(bytes: &[u8], length: usize) -> Vec<u8> {
    let mut raw = bytes.to_vec();
    raw.resize(length, 0);
    raw
}

pub fn encode_integer(value: u64, length: usize) -> Result<Vec<u8>, DeviceTreeError> {
    match length {
        1 | 2 | 4 | 8 => Ok(value.to_le_bytes()[..length].to_vec()),
        _ => Err(DeviceTreeError::IntegerLength(length)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_like_upstream() {
        assert_eq!(encode_fixed_string("vphone-1337", 12), b"vphone-1337\0");
        assert_eq!(encode_fixed_string("abc", 2), b"ab");
        assert_eq!(encode_fixed_string("D47AP", 8), b"D47AP\0\0\0");
        assert_eq!(encode_integer(2556, 4).unwrap(), [0xfc, 0x09, 0, 0]);
        assert_eq!(encode_integer(0x1234, 2).unwrap(), [0x34, 0x12]);
        assert!(encode_integer(1, 3).is_err());
        assert_eq!(encode_fixed_bytes(&[1, 2, 3], 2), [1, 2]);
    }
}
