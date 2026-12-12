use crate::bytes::{read_uleb128, string_at, write_uleb128};
use crate::error::{Error, Result};
use std::collections::BTreeMap;

pub const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;
pub const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
pub const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;

/// What the export trie says about one symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    pub flags: u64,
    /// An offset from the Mach-O header, or the value of an absolute symbol.
    pub address: u64,
    /// For `EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER`.
    pub resolver: u64,
    /// For `EXPORT_SYMBOL_FLAGS_REEXPORT`: the library ordinal and the name it exports it as.
    pub reexport: Option<(u64, String)>,
}

/// Every export of the trie, in the order a depth first walk finds them.
pub fn read_export_trie(trie: &[u8]) -> Result<Vec<Export>> {
    let mut exports = Vec::new();
    if !trie.is_empty() {
        walk_node(trie, 0, String::new(), &mut exports, 0)?;
    }
    Ok(exports)
}

fn walk_node(
    trie: &[u8],
    offset: usize,
    prefix: String,
    exports: &mut Vec<Export>,
    depth: usize,
) -> Result<()> {
    if depth > 4096 {
        return Err(Error::malformed("the export trie is too deep"));
    }
    let mut position = offset;
    let terminal_size = read_uleb128(trie, &mut position)? as usize;
    let children_at = position
        .checked_add(terminal_size)
        .ok_or_else(|| Error::malformed("an export trie node overflows"))?;
    if terminal_size != 0 {
        let flags = read_uleb128(trie, &mut position)?;
        let export = if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
            let ordinal = read_uleb128(trie, &mut position)?;
            let imported = string_at(trie, position, "a re-exported name")?.to_string();
            Export {
                name: prefix.clone(),
                flags,
                address: 0,
                resolver: 0,
                reexport: Some((ordinal, imported)),
            }
        } else {
            let address = read_uleb128(trie, &mut position)?;
            let resolver = if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
                read_uleb128(trie, &mut position)?
            } else {
                0
            };
            Export {
                name: prefix.clone(),
                flags,
                address,
                resolver,
                reexport: None,
            }
        };
        exports.push(export);
    }
    position = children_at;
    let child_count = *trie
        .get(position)
        .ok_or_else(|| Error::malformed("an export trie node is truncated"))?;
    position += 1;
    for _ in 0..child_count {
        let label = string_at(trie, position, "an export trie label")?;
        position += label.len() + 1;
        let child = read_uleb128(trie, &mut position)? as usize;
        walk_node(trie, child, format!("{prefix}{label}"), exports, depth + 1)?;
    }
    Ok(())
}

#[derive(Default)]
struct Node {
    terminal: Vec<u8>,
    children: BTreeMap<String, Node>,
}

fn terminal_info(export: &Export) -> Vec<u8> {
    let mut info = Vec::new();
    write_uleb128(&mut info, export.flags);
    match &export.reexport {
        Some((ordinal, name)) => {
            write_uleb128(&mut info, *ordinal);
            info.extend_from_slice(name.as_bytes());
            info.push(0);
        }
        None => {
            write_uleb128(&mut info, export.address);
            if export.flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
                write_uleb128(&mut info, export.resolver);
            }
        }
    }
    info
}

fn insert(node: &mut Node, name: &str, terminal: Vec<u8>) {
    if name.is_empty() {
        node.terminal = terminal;
    } else {
        // Children share no first byte, so the one to descend into is found by its first byte,
        // and split when the labels only share a prefix.
        let existing = node
            .children
            .keys()
            .find(|label| label.as_bytes()[0] == name.as_bytes()[0])
            .cloned();
        match existing {
            None => {
                let child = Node {
                    terminal,
                    ..Node::default()
                };
                node.children.insert(name.to_string(), child);
            }
            Some(label) => {
                let common = label
                    .bytes()
                    .zip(name.bytes())
                    .take_while(|(left, right)| left == right)
                    .count();
                let mut child = node
                    .children
                    .remove(&label)
                    .expect("the label was just found");
                if common < label.len() {
                    let mut split = Node::default();
                    split.children.insert(label[common..].to_string(), child);
                    child = split;
                }
                insert(&mut child, &name[common..], terminal);
                node.children.insert(label[..common].to_string(), child);
            }
        }
    }
}

/// The trie for `exports`: nodes in breadth first order of the sorted symbol names.
pub fn write_export_trie(exports: &[Export]) -> Vec<u8> {
    let mut root = Node::default();
    exports
        .iter()
        .for_each(|export| insert(&mut root, &export.name, terminal_info(export)));
    // Nodes in breadth first order; each node's children follow in label order.
    let mut order: Vec<&Node> = vec![&root];
    let mut cursor = 0;
    let mut child_slots: Vec<Vec<usize>> = Vec::new();
    while cursor < order.len() {
        let node = order[cursor];
        let mut slots = Vec::new();
        for child in node.children.values() {
            slots.push(order.len());
            order.push(child);
        }
        child_slots.push(slots);
        cursor += 1;
    }
    // Offsets depend on the size of the offsets, so lay out until they stop moving.
    let mut offsets = vec![0usize; order.len()];
    loop {
        let mut next = Vec::with_capacity(order.len());
        let mut total = 0;
        for (index, node) in order.iter().enumerate() {
            next.push(total);
            let mut size = {
                let mut probe = Vec::new();
                write_uleb128(&mut probe, node.terminal.len() as u64);
                probe.len() + node.terminal.len() + 1
            };
            for (label, slot) in node.children.keys().zip(&child_slots[index]) {
                let mut offset = Vec::new();
                write_uleb128(&mut offset, offsets[*slot] as u64);
                size += label.len() + 1 + offset.len();
            }
            total += size;
        }
        if next == offsets {
            break;
        }
        offsets = next;
    }
    let mut out = Vec::new();
    for (index, node) in order.iter().enumerate() {
        write_uleb128(&mut out, node.terminal.len() as u64);
        out.extend_from_slice(&node.terminal);
        out.push(node.children.len() as u8);
        for (label, slot) in node.children.keys().zip(&child_slots[index]) {
            out.extend_from_slice(label.as_bytes());
            out.push(0);
            write_uleb128(&mut out, offsets[*slot] as u64);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export(name: &str, address: u64) -> Export {
        Export {
            name: name.to_string(),
            flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
            address,
            resolver: 0,
            reexport: None,
        }
    }

    #[test]
    fn tries_round_trip() {
        let exports = vec![
            export("_main", 0x4000),
            export("_malloc", 0x4100),
            export("_malloc_size", 0x8000),
            export("_zebra", 0x1_0000),
            Export {
                name: "_other".to_string(),
                flags: EXPORT_SYMBOL_FLAGS_REEXPORT,
                address: 0,
                resolver: 0,
                reexport: Some((2, "_inner".to_string())),
            },
        ];
        let trie = write_export_trie(&exports);
        let mut read = read_export_trie(&trie).unwrap();
        let mut expected = exports;
        read.sort_by(|left, right| left.name.cmp(&right.name));
        expected.sort_by(|left, right| left.name.cmp(&right.name));
        assert_eq!(read, expected);
    }

    #[test]
    fn empty_tries_have_no_exports() {
        assert!(read_export_trie(&[]).unwrap().is_empty());
        let trie = write_export_trie(&[]);
        assert!(read_export_trie(&trie).unwrap().is_empty());
    }

    #[test]
    fn truncated_tries_are_malformed() {
        let trie = write_export_trie(&[export("_main", 0x4000)]);
        assert!(matches!(
            read_export_trie(&trie[..trie.len() - 2]),
            Err(Error::Malformed(_))
        ));
    }
}
