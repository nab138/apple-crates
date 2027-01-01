// Ports the tree edits of FirmwarePatcher/DeviceTree/DeviceTreeGuestDevicePatches.swift (vphone-linux's
// overlay, with removeSecondaryDisplays) and DeviceTreeVirtualUSBDriverKit.swift that both `fw patch`
// and the post-restore repair of an installed tree (CustomFirmwarePostRestoreDeviceTree) apply.

use crate::device_tree::{DeviceTreeError, Node, Property, c_prefix};
use std::collections::HashMap;

/// A foldable board's own `target-sub-type` and the VM one Apple gives it.
pub const FOLDABLE_VM_SUBTYPES: [(&str, &str); 1] = [("V68AP", "V68VM2025")];

/// Whether `subtype` marks a foldable board's tree: the board's own value or its VM one.
pub fn is_foldable_subtype(subtype: &str) -> bool {
    FOLDABLE_VM_SUBTYPES
        .iter()
        .any(|(board, vm)| *board == subtype || *vm == subtype)
}

fn is_foldable_guest(root: &Node) -> bool {
    match root.subtypes().as_slice() {
        [subtype] => is_foldable_subtype(subtype),
        _ => false,
    }
}

const ENABLED: [u8; 4] = [1, 0, 0, 0];

/// What enabling DriverKit changed: `supports-driverkit` before (`None` when absent), after,
/// and how much the flat tree grew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverKitChange {
    pub before: Option<Vec<u8>>,
    pub after: Vec<u8>,
    pub delta: isize,
}

/// Sets `/product/supports-driverkit = 1`: the virtual USB touch screen is driven by a dext,
/// whichever iPhone or iPad board the tree presents. `None` when it already is.
pub fn enable_virtual_usb_driverkit(
    root: &mut Node,
) -> Result<Option<DriverKitChange>, DeviceTreeError> {
    let model: String = root
        .property("model")
        .map(|property| String::from_utf8_lossy(c_prefix(&property.value)).into_owned())
        .unwrap_or_default();
    let virtual_platform: bool = root.property("compatible").is_some_and(|compatible| {
        compatible
            .value
            .split(|byte| *byte == 0)
            .any(|entry| entry == b"VPHONE600AP")
    });
    if !(model.starts_with("iPhone") || model.starts_with("iPad")) || !virtual_platform {
        return Err(DeviceTreeError::NotVirtualPhone);
    }
    let product: &mut Node = root
        .child_mut("product")
        .ok_or_else(|| DeviceTreeError::MissingNode("device-tree/product".to_string()))?;
    let after: Vec<u8> = ENABLED.to_vec();
    match product.property_mut("supports-driverkit") {
        Some(property) if property.value == after && property.flags == 0 => Ok(None),
        Some(property) => {
            let before: Vec<u8> = std::mem::replace(&mut property.value, after.clone());
            property.flags = 0;
            let previous_size = 36 + before.len().next_multiple_of(4);
            Ok(Some(DriverKitChange {
                before: Some(before),
                after,
                delta: 40 - previous_size as isize,
            }))
        }
        None => {
            product
                .properties
                .push(Property::new("supports-driverkit", 0, after.clone()));
            Ok(Some(DriverKitChange {
                before: None,
                after,
                delta: 40,
            }))
        }
    }
}

/// The 20-byte product token of a foldable board's own tree, which CoreMotion selects the
/// hinge-angle manager from.
pub fn foldable_product_id(source: &Node) -> Result<Vec<u8>, DeviceTreeError> {
    let subtypes: Vec<String> = source.subtypes();
    let foldable_board: bool = match subtypes.as_slice() {
        [subtype] => FOLDABLE_VM_SUBTYPES
            .iter()
            .any(|(board, _)| board == subtype),
        _ => false,
    };
    if !foldable_board {
        let found = match subtypes.is_empty() {
            true => "no sub-type".to_string(),
            false => subtypes.join(", "),
        };
        return Err(DeviceTreeError::Foldable(format!(
            "expected a foldable board tree, not {found}"
        )));
    }
    let product: &Node = source.child("product").ok_or_else(|| {
        DeviceTreeError::BoardTree("the board's tree has no product node".to_string())
    })?;
    let tokens: Vec<&Property> = product
        .properties
        .iter()
        .filter(|property| property.name == "product-id")
        .collect();
    match tokens.as_slice() {
        [token] if token.flags == 0 && token.value.len() == 20 => Ok(token.value.clone()),
        _ => Err(DeviceTreeError::Foldable(
            "the donor's product-id must be one concrete 20-byte value".to_string(),
        )),
    }
}

/// A property set by a presentation: its value before (`None` when it was added) and after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyChange {
    pub before: Option<Vec<u8>>,
    pub after: Vec<u8>,
}

/// Gives a foldable guest's `/product` the board's own product token. A tree that is not a
/// foldable guest's, or already has the token, is left alone.
pub fn present_foldable_product_id(
    root: &mut Node,
    source: &Node,
) -> Result<Option<PropertyChange>, DeviceTreeError> {
    if !is_foldable_guest(root) {
        return Ok(None);
    }
    let value: Vec<u8> = foldable_product_id(source)?;
    let product: &mut Node = root
        .child_mut("product")
        .ok_or_else(|| DeviceTreeError::MissingNode("device-tree/product".to_string()))?;
    let count = product
        .properties
        .iter()
        .filter(|property| property.name == "product-id")
        .count();
    if count > 1 {
        return Err(DeviceTreeError::Foldable(
            "the installed product-id is duplicated".to_string(),
        ));
    }
    match product.property_mut("product-id") {
        Some(existing) if existing.value == value && existing.flags == 0 => Ok(None),
        Some(existing) => {
            let before: Vec<u8> = std::mem::replace(&mut existing.value, value.clone());
            existing.flags = 0;
            Ok(Some(PropertyChange {
                before: Some(before),
                after: value,
            }))
        }
        None => {
            product
                .properties
                .push(Property::new("product-id", 0, value.clone()));
            Ok(Some(PropertyChange {
                before: None,
                after: value,
            }))
        }
    }
}

fn is_panel(node: &Node) -> bool {
    node.property("surface-type").is_some()
}

/// Gives a foldable guest's `/product` the board's panel nodes (the children with
/// `surface-type`), which MobileGestalt counts as displays. Each is copied whole with its
/// `AAPL,phandle` renumbered above the tree's highest, first under `/product` in the board's
/// order. Returns the added nodes serialized; empty when the tree has panels already or is not
/// a foldable guest's.
pub fn present_foldable_displays(
    root: &mut Node,
    source: &Node,
) -> Result<Vec<Vec<u8>>, DeviceTreeError> {
    if !is_foldable_guest(root) {
        return Ok(Vec::new());
    }
    let panels: Vec<&Node> = source
        .child("product")
        .ok_or_else(|| {
            DeviceTreeError::BoardTree("the board's tree has no product node".to_string())
        })?
        .children
        .iter()
        .filter(|child| is_panel(child))
        .collect();
    if panels.len() < 2 {
        return Err(DeviceTreeError::Foldable(format!(
            "the board's /product has {} panel nodes, not two",
            panels.len()
        )));
    }
    let mut phandle = root.maximum_phandle();
    let product: &mut Node = root
        .child_mut("product")
        .ok_or_else(|| DeviceTreeError::MissingNode("device-tree/product".to_string()))?;
    if product.children.iter().any(is_panel) {
        return Ok(Vec::new());
    }
    let nodes: Vec<Node> = panels
        .iter()
        .map(|panel| {
            phandle += 1;
            let number = phandle;
            Node {
                properties: panel
                    .properties
                    .iter()
                    .map(|property| {
                        let value = match property.name.as_str() {
                            "AAPL,phandle" => number.to_le_bytes().to_vec(),
                            _ => property.value.clone(),
                        };
                        Property::new(&property.name, property.flags, value)
                    })
                    .collect(),
                // Upstream copies a panel's properties only.
                children: Vec::new(),
            }
        })
        .collect();
    let serialized: Vec<Vec<u8>> = nodes
        .iter()
        .map(Node::serialize)
        .collect::<Result<_, _>>()?;
    product.children.splice(0..0, nodes);
    Ok(serialized)
}

/// What `present_board_audio` changed: the audio node serialized before (empty when there was
/// none) and after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardAudioChange {
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

fn describe(properties: &[Property]) -> HashMap<&str, (u16, &[u8])> {
    let mut described: HashMap<&str, (u16, &[u8])> = HashMap::new();
    for property in properties {
        // The first of a duplicated name wins, as with upstream's `uniquingKeysWith`.
        described
            .entry(property.name.as_str())
            .or_insert((property.flags, property.value.as_slice()));
    }
    described
}

/// Gives `/product/audio` the properties of the board's: the D47 node names tunings
/// (`AID8018`) another board's image does not ship, and VirtualAudio then has no route. Every
/// property is copied as the board has it, placeholders included, except `AAPL,phandle`; the
/// node is added when the tree has none. `None` when the board has no audio node or the tree
/// already matches it.
pub fn present_board_audio(
    root: &mut Node,
    source: &Node,
) -> Result<Option<BoardAudioChange>, DeviceTreeError> {
    let source_audio: Option<&Node> = source
        .child("product")
        .and_then(|product| product.child("audio"));
    let (source_audio, product) = match (source_audio, root.child_mut("product")) {
        (Some(source_audio), Some(product)) => (source_audio, product),
        _ => return Ok(None),
    };
    let copied: Vec<Property> = source_audio
        .properties
        .iter()
        .filter(|property| property.name != "AAPL,phandle")
        .map(|property| Property::new(&property.name, property.flags, property.value.clone()))
        .collect();
    let existing: Option<usize> = product
        .children
        .iter()
        .position(|child| child.is_named("audio"));
    if let Some(index) = existing {
        let own: Vec<Property> = product.children[index]
            .properties
            .iter()
            .filter(|property| property.name != "AAPL,phandle")
            .cloned()
            .collect();
        let (lhs, rhs) = (describe(&own), describe(&copied));
        if lhs.len() == rhs.len()
            && lhs
                .iter()
                .all(|(name, entry)| rhs.get(name).is_some_and(|other| other == entry))
        {
            return Ok(None);
        }
    }
    let before: Vec<u8> = match existing {
        Some(index) => product.children[index].serialize()?,
        None => Vec::new(),
    };
    let index: usize = match existing {
        Some(index) => index,
        None => {
            product.children.push(Node::default());
            product.children.len() - 1
        }
    };
    let node: &mut Node = &mut product.children[index];
    let phandles: Vec<Property> = node
        .properties
        .iter()
        .filter(|property| property.name == "AAPL,phandle")
        .cloned()
        .collect();
    node.properties = copied;
    node.properties.extend(phandles);
    Ok(Some(BoardAudioChange {
        before,
        after: node.serialize()?,
    }))
}

/// Removes `/product/haptics`: no VM has the actuator or the haptic server it promises, and a
/// tone's player item fails whole once its haptic engine times out. Returns the removed node.
pub fn remove_haptics(root: &mut Node) -> Result<Option<Vec<u8>>, DeviceTreeError> {
    let product: Option<&mut Node> = root.child_mut("product");
    let position: Option<(&mut Node, usize)> = product.and_then(|product| {
        product
            .children
            .iter()
            .position(|child| child.is_named("haptics"))
            .map(|index| (product, index))
    });
    position
        .map(|(product, index)| product.children.remove(index).serialize())
        .transpose()
}

fn is_secondary_display(node: &Node) -> bool {
    let name: String = node
        .property("name")
        .map(|property| String::from_utf8_lossy(c_prefix(&property.value)).into_owned())
        .unwrap_or_default();
    // Swift's `Int(_:)`, which takes a sign too; an index that does not fit is not one.
    name.strip_prefix("display")
        .and_then(|index| index.parse::<i64>().ok())
        .is_some_and(|index| index > 0)
}

fn strip_secondary_displays(node: &mut Node, removed: &mut Vec<u8>) -> Result<(), DeviceTreeError> {
    for child in node
        .children
        .iter()
        .filter(|child| is_secondary_display(child))
    {
        removed.extend(child.serialize()?);
    }
    node.children.retain(|child| !is_secondary_display(child));
    for child in &mut node.children {
        strip_secondary_displays(child, removed)?;
    }
    Ok(())
}

/// Removes every `display1`... node wherever it is: the VM presents one paravirtual display,
/// and a display stack that binds a panel the VM lacks composites into a framebuffer nothing
/// scans out. A foldable guest keeps its panels, which the fold patches need. Returns the
/// removed nodes serialized back to back, `None` when there were none.
pub fn remove_secondary_displays(root: &mut Node) -> Result<Option<Vec<u8>>, DeviceTreeError> {
    if root
        .subtypes()
        .iter()
        .any(|subtype| is_foldable_subtype(subtype))
    {
        return Ok(None);
    }
    let mut removed: Vec<u8> = Vec::new();
    strip_secondary_displays(root, &mut removed)?;
    Ok(match removed.is_empty() {
        true => None,
        false => Some(removed),
    })
}

/// `/product/audio` properties that promise processing built on the board's microphone array.
pub const MICROPHONE_ARRAY_PROPERTIES: [&str; 2] =
    ["supports-spatial-audio-capture", "supports-audio-mix"];

/// Removes `MICROPHONE_ARRAY_PROPERTIES` from `/product/audio`: a VM's microphone is one or two
/// virtio-snd channels, and the spatial capture route gives silence for them. Returns each
/// removed property and its value, in that order.
pub fn remove_microphone_array_claims(root: &mut Node) -> Vec<(String, Vec<u8>)> {
    let audio: Option<&mut Node> = root
        .child_mut("product")
        .and_then(|product| product.child_mut("audio"));
    match audio {
        None => Vec::new(),
        Some(audio) => MICROPHONE_ARRAY_PROPERTIES
            .iter()
            .filter_map(|name| {
                audio
                    .properties
                    .iter()
                    .position(|property| property.name == *name)
                    .map(|index| (name.to_string(), audio.properties.remove(index).value))
            })
            .collect(),
    }
}

/// `/product` properties an iPhone guest takes from its board where its own is a placeholder:
/// what names the product, Siri and dictation, button geometry, chrome and UI switches.
pub const IPHONE_PRODUCT_PROPERTIES: [&str; 26] = [
    "product-name",
    "product-description",
    "assistant",
    "siri-gesture",
    "dictation",
    "offline-dictation",
    "builtin-mics",
    "side-button-location",
    "volume-up-button-location",
    "volume-down-button-location",
    "artwork-scale-factor",
    "chrome-identifier",
    "compatible-device-fallback",
    "display-corner-radius",
    "display-mirroring",
    "oled-display",
    "thin-bezel",
    "large-format-phone",
    "ui-pip",
    "ui-reachability",
    "ui-background-quality",
    "ui-weather-quality",
    "hme-in-arkit",
    "carplay-2",
    "location-reminders",
    "watch-companion",
];

/// `/product` properties vphone600 lacks, added from the board: the Action Button's and Camera
/// Control's geometry, and Camera Control itself.
pub const IPHONE_ADDED_PRODUCT_PROPERTIES: [&str; 3] = [
    "ringer-button-location",
    "camera-button-location",
    "supports-camera-button",
];

/// `/buttons` properties taken from the board when they are placeholders.
pub const IPHONE_BUTTON_PROPERTIES: [&str; 1] = ["function-button_ringeren"];

/// Marks a board with an Always On display for vphoned. The board's own `always-on-time` would
/// make CoreBrightness ask the DCP for a flipbook this VM's panel cannot answer.
pub const ALWAYS_ON_DISPLAY_MARKER: &str = "vphone-always-on-display";

/// One property `present_phone_product` set: `node/name`, and its value before and after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneProductChange {
    pub path: String,
    pub before: Option<Vec<u8>>,
    pub after: Vec<u8>,
}

fn fill_from_board(
    root: &mut Node,
    source: &Node,
    names: &[&str],
    node: &str,
    add: bool,
    changes: &mut Vec<PhoneProductChange>,
) {
    let (target, board) = match (root.child_mut(node), source.child(node)) {
        (Some(target), Some(board)) => (target, board),
        _ => return,
    };
    for name in names {
        let value: &Property = match board.property(name) {
            Some(value) if !value.is_placeholder() => value,
            _ => continue,
        };
        match target.property_mut(name) {
            Some(existing) if existing.is_placeholder() => {
                changes.push(PhoneProductChange {
                    path: format!("{node}/{name}"),
                    before: Some(existing.value.clone()),
                    after: value.value.clone(),
                });
                existing.flags = 0;
                existing.value = value.value.clone();
            }
            Some(_) => {}
            None if add => {
                target
                    .properties
                    .push(Property::new(name, 0, value.value.clone()));
                changes.push(PhoneProductChange {
                    path: format!("{node}/{name}"),
                    before: None,
                    after: value.value.clone(),
                });
            }
            None => {}
        }
    }
}

/// Gives an iPhone guest's `/product` and `/buttons` the board's concrete values where its own
/// are placeholders (or, for the added ones, missing), and the Always On marker when the
/// board's `/arm-io/disp0` has a concrete `always-on-time`.
pub fn present_phone_product(root: &mut Node, source: &Node) -> Vec<PhoneProductChange> {
    let mut changes: Vec<PhoneProductChange> = Vec::new();
    fill_from_board(
        root,
        source,
        &IPHONE_PRODUCT_PROPERTIES,
        "product",
        false,
        &mut changes,
    );
    fill_from_board(
        root,
        source,
        &IPHONE_ADDED_PRODUCT_PROPERTIES,
        "product",
        true,
        &mut changes,
    );
    fill_from_board(
        root,
        source,
        &IPHONE_BUTTON_PROPERTIES,
        "buttons",
        false,
        &mut changes,
    );
    let always_on: bool = source
        .child("arm-io")
        .and_then(|io| io.child("disp0"))
        .is_some_and(|display| {
            display
                .properties
                .iter()
                .any(|property| property.name == "always-on-time" && !property.is_placeholder())
        });
    if let Some(product) = root.child_mut("product")
        && always_on
        && product.property(ALWAYS_ON_DISPLAY_MARKER).is_none()
    {
        product
            .properties
            .push(Property::new(ALWAYS_ON_DISPLAY_MARKER, 0, ENABLED.to_vec()));
        changes.push(PhoneProductChange {
            path: format!("product/{ALWAYS_ON_DISPLAY_MARKER}"),
            before: None,
            after: ENABLED.to_vec(),
        });
    }
    changes
}

/// Sets `/product/watch-companion = 1`, adding it where the board copy removed it: vphone600's
/// is `syscfg/waco`, which the VM's syscfg lacks, so the phone would pair with no watch.
pub fn present_watch_companion(root: &mut Node) -> Option<PropertyChange> {
    let product: &mut Node = root.child_mut("product")?;
    match product.property_mut("watch-companion") {
        Some(existing) if !existing.is_placeholder() && existing.value == ENABLED => None,
        Some(existing) => {
            let before: Vec<u8> = std::mem::replace(&mut existing.value, ENABLED.to_vec());
            existing.flags = 0;
            Some(PropertyChange {
                before: Some(before),
                after: ENABLED.to_vec(),
            })
        }
        None => {
            product
                .properties
                .push(Property::new("watch-companion", 0, ENABLED.to_vec()));
            Some(PropertyChange {
                before: None,
                after: ENABLED.to_vec(),
            })
        }
    }
}
