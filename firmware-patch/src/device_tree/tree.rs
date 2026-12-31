// Ports the flat device tree model of FirmwarePatcher/DeviceTree/DeviceTreePatcher.swift
// (DTNode, DTProperty, parseNode, serializeNode, resolveNode).

/// Why a flat device tree could not be read, navigated or written back.
#[derive(Debug, thiserror::Error)]
pub enum DeviceTreeError {
    #[error("The device tree's node header at {0:#x} is truncated")]
    TruncatedNode(usize),
    #[error("The device tree's property header at {0:#x} is truncated")]
    TruncatedProperty(usize),
    #[error("The device tree's property {name} at {offset:#x} runs past the end of the tree")]
    TruncatedValue { name: String, offset: usize },
    #[error(
        "The device tree does not end where its root node does: {size} bytes, the root ends at {end}"
    )]
    TrailingBytes { size: usize, end: usize },
    #[error("The device tree nests deeper than {0} nodes")]
    TooDeep(usize),
    #[error("The device tree property {name} holds {length} bytes, more than a property can")]
    ValueTooLong { name: String, length: usize },
    #[error("The device tree has no node {0}")]
    MissingNode(String),
    #[error("The device tree's node {node} has no property {property}")]
    MissingProperty { node: String, property: String },
    #[error("A device tree integer cannot be {0} bytes long")]
    IntegerLength(usize),
    #[error("The board's own device tree ({0}) is needed to present it")]
    MissingBoardTree(String),
    #[error("The board's device tree cannot present the guest: {0}")]
    BoardTree(String),
    #[error(
        "The device tree is not a virtual iPhone's or iPad's: DriverKit cannot be enabled in it"
    )]
    NotVirtualPhone,
    #[error("The foldable device tree cannot be presented: {0}")]
    Foldable(String),
}

/// The bit of a property's flags that marks its value as a `syscfg/` key iBoot fills in.
pub const PLACEHOLDER_FLAG: u16 = 0x8000;

/// Nesting beyond this is not a device tree; it would only exhaust the stack.
const MAX_DEPTH: usize = 64;
const NAME_LENGTH: usize = 32;

/// One property: a name of up to 31 bytes, flags, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    pub name: String,
    pub flags: u16,
    pub value: Vec<u8>,
    /// Where the value was in the tree it was read from; 0 for a property added since.
    pub value_offset: usize,
}

impl Property {
    /// A property that was not read from a tree.
    pub fn new(name: &str, flags: u16, value: Vec<u8>) -> Property {
        Property {
            name: name.to_string(),
            flags,
            value,
            value_offset: 0,
        }
    }

    pub fn is_placeholder(&self) -> bool {
        self.flags & PLACEHOLDER_FLAG != 0
    }

    /// The value up to its first NUL, as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(c_prefix(&self.value)).into_owned()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub properties: Vec<Property>,
    pub children: Vec<Node>,
}

/// `value` up to its first NUL.
pub fn c_prefix(value: &[u8]) -> &[u8] {
    let end = value
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(value.len());
    &value[..end]
}

fn align4(length: usize) -> usize {
    length.next_multiple_of(4)
}

fn u16_at(blob: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([blob[offset], blob[offset + 1]])
}

fn u32_at(blob: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        blob[offset],
        blob[offset + 1],
        blob[offset + 2],
        blob[offset + 3],
    ])
}

/// Upstream's `decodeCString`: an invalid name reads as empty.
fn decode_name(bytes: &[u8]) -> String {
    String::from_utf8(c_prefix(bytes).to_vec()).unwrap_or_default()
}

fn parse_node(blob: &[u8], offset: usize, depth: usize) -> Result<(Node, usize), DeviceTreeError> {
    if depth > MAX_DEPTH {
        return Err(DeviceTreeError::TooDeep(MAX_DEPTH));
    }
    if offset + 8 > blob.len() {
        return Err(DeviceTreeError::TruncatedNode(offset));
    }
    let property_count = u32_at(blob, offset);
    let child_count = u32_at(blob, offset + 4);
    let mut position = offset + 8;
    let mut node = Node::default();
    for _ in 0..property_count {
        if position + NAME_LENGTH + 4 > blob.len() {
            return Err(DeviceTreeError::TruncatedProperty(position));
        }
        let name = decode_name(&blob[position..position + NAME_LENGTH]);
        let length = usize::from(u16_at(blob, position + NAME_LENGTH));
        let flags = u16_at(blob, position + NAME_LENGTH + 2);
        position += NAME_LENGTH + 4;
        if position + length > blob.len() {
            return Err(DeviceTreeError::TruncatedValue {
                name,
                offset: position,
            });
        }
        node.properties.push(Property {
            name,
            flags,
            value: blob[position..position + length].to_vec(),
            value_offset: position,
        });
        position += align4(length);
    }
    for _ in 0..child_count {
        let (child, next) = parse_node(blob, position, depth + 1)?;
        node.children.push(child);
        position = next;
    }
    Ok((node, position))
}

impl Node {
    /// Reads a whole flat device tree payload, which must end where its root node does.
    pub fn parse(blob: &[u8]) -> Result<Node, DeviceTreeError> {
        let (root, end) = parse_node(blob, 0, 0)?;
        match end == blob.len() {
            true => Ok(root),
            false => Err(DeviceTreeError::TrailingBytes {
                size: blob.len(),
                end,
            }),
        }
    }

    /// The flat encoding of this node and its children.
    pub fn serialize(&self) -> Result<Vec<u8>, DeviceTreeError> {
        let mut out = Vec::new();
        self.serialize_into(&mut out)?;
        Ok(out)
    }

    fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), DeviceTreeError> {
        out.extend_from_slice(&(self.properties.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.children.len() as u32).to_le_bytes());
        for property in &self.properties {
            let length: u16 =
                u16::try_from(property.value.len()).map_err(|_| DeviceTreeError::ValueTooLong {
                    name: property.name.clone(),
                    length: property.value.len(),
                })?;
            // Upstream keeps 31 bytes of a longer name, so the field always ends in a NUL.
            let name = property.name.as_bytes();
            let name = &name[..name.len().min(NAME_LENGTH - 1)];
            out.extend_from_slice(name);
            out.resize(out.len() + NAME_LENGTH - name.len(), 0);
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&property.flags.to_le_bytes());
            out.extend_from_slice(&property.value);
            out.resize(
                out.len() + align4(property.value.len()) - property.value.len(),
                0,
            );
        }
        for child in &self.children {
            child.serialize_into(out)?;
        }
        Ok(())
    }

    /// The node's `name`, up to its NUL; empty when it has none.
    pub fn name(&self) -> String {
        self.property("name")
            .map(|property| decode_name(&property.value))
            .unwrap_or_default()
    }

    /// Whether the node's `name` is exactly `name`, compared as bytes.
    pub fn is_named(&self, name: &str) -> bool {
        self.properties
            .iter()
            .any(|property| property.name == "name" && c_prefix(&property.value) == name.as_bytes())
    }

    pub fn property(&self, name: &str) -> Option<&Property> {
        self.properties
            .iter()
            .find(|property| property.name == name)
    }

    pub fn property_mut(&mut self, name: &str) -> Option<&mut Property> {
        self.properties
            .iter_mut()
            .find(|property| property.name == name)
    }

    /// The first direct child named `name`.
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.is_named(name))
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Node> {
        self.children.iter_mut().find(|child| child.is_named(name))
    }

    /// Resolves `["device-tree", "product", ...]` from the root, as upstream's `resolveNode`.
    pub fn resolve(&self, path: &[&str]) -> Result<&Node, DeviceTreeError> {
        match path.split_first() {
            Some((&"device-tree", rest)) => rest.iter().try_fold(self, |node, name| {
                node.children
                    .iter()
                    .find(|child| child.name() == *name)
                    .ok_or_else(|| DeviceTreeError::MissingNode(path.join("/")))
            }),
            _ => Err(DeviceTreeError::MissingNode(path.join("/"))),
        }
    }

    pub fn resolve_mut(&mut self, path: &[&str]) -> Result<&mut Node, DeviceTreeError> {
        match path.split_first() {
            Some((&"device-tree", rest)) => rest.iter().try_fold(self, |node, name| {
                node.children
                    .iter_mut()
                    .find(|child| child.name() == *name)
                    .ok_or_else(|| DeviceTreeError::MissingNode(path.join("/")))
            }),
            _ => Err(DeviceTreeError::MissingNode(path.join("/"))),
        }
    }

    /// The highest four-byte `AAPL,phandle` in this subtree, 0 when there is none.
    pub fn maximum_phandle(&self) -> u32 {
        let own: u32 = self
            .properties
            .iter()
            .find(|property| property.name == "AAPL,phandle" && property.value.len() == 4)
            .map(|property| u32_at(&property.value, 0))
            .unwrap_or(0);
        self.children
            .iter()
            .map(Node::maximum_phandle)
            .fold(own, u32::max)
    }

    /// The root's `target-sub-type` values, as upstream's `rootSubtypes`.
    pub fn subtypes(&self) -> Vec<String> {
        self.properties
            .iter()
            .filter(|property| property.name == "target-sub-type")
            .filter_map(|property| String::from_utf8(c_prefix(&property.value).to_vec()).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> Node {
        let mut value = name.as_bytes().to_vec();
        value.push(0);
        Node {
            properties: vec![Property::new("name", 0, value)],
            children: Vec::new(),
        }
    }

    #[test]
    fn round_trips_and_records_value_offsets() {
        let mut root = named("device-tree");
        root.properties.push(Property::new(
            "model",
            PLACEHOLDER_FLAG,
            b"iPhone17,3\0".to_vec(),
        ));
        root.children.push(named("product"));
        let bytes = root.serialize().unwrap();
        let parsed = Node::parse(&bytes).unwrap();
        assert_eq!(parsed.serialize().unwrap(), bytes);
        let model = parsed.property("model").unwrap();
        assert!(model.is_placeholder());
        assert_eq!(
            &bytes[model.value_offset..model.value_offset + 11],
            b"iPhone17,3\0"
        );
        assert!(parsed.resolve(&["device-tree", "product"]).is_ok());
        assert!(parsed.resolve(&["device-tree", "buttons"]).is_err());
        assert!(parsed.resolve(&["product"]).is_err());
    }

    #[test]
    fn refuses_truncated_and_trailing_trees() {
        let bytes = named("device-tree").serialize().unwrap();
        assert!(Node::parse(&bytes[..bytes.len() - 4]).is_err());
        let mut longer = bytes.clone();
        longer.extend_from_slice(&[0; 4]);
        assert!(matches!(
            Node::parse(&longer),
            Err(DeviceTreeError::TrailingBytes { .. })
        ));
    }
}
