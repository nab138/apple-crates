// Ports FirmwarePatcher/DeviceTree/DeviceTreePatcher.swift (vphone-linux's overlay, which also
// removes secondary displays) and the `apply*` halves of DeviceTreeGuestDevicePatches.swift,
// DeviceTreeVirtualUSBDriverKit.swift and DeviceTreeResearchBoardConversion.swift.
//
// The tree is parsed, converted from the research board when it is one, patched in memory and
// serialized again: node additions change its size, so the rebuilt payload is what lands on
// disk, and records of whole nodes carry offset 0.

mod definitions;
mod guest_device;
mod node_additions;
mod presentation;
mod property_patches;
mod research_board;
mod tree;

pub use definitions::*;
pub use guest_device::*;
pub use node_additions::*;
pub use presentation::*;
pub use property_patches::*;
pub use research_board::*;
pub use tree::*;

use crate::context::Context;
use crate::record::{PatchRecord, hex};

pub const COMPONENT: &str = "devicetree";

/// A device tree payload (the flat tree inside `DeviceTree.<board>.im4p`), patched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedDeviceTree {
    pub data: Vec<u8>,
    pub records: Vec<PatchRecord>,
}

/// How one device tree is patched: `DeviceTreePatcher`'s initialiser arguments.
#[derive(Debug, Clone)]
pub struct DeviceTreePatcher<'lt> {
    pub context: &'lt Context,
    /// The identity and camera patches, and the node additions: on for the `jb` and `exp`
    /// variants, where the gate still turns the `-exp-` identity rewrites off.
    pub include_identity_patches: bool,
    pub device: GuestDevice,
    pub role: TreeRole,
    /// The board's own flat tree, which an installed tree takes its identity from.
    pub source_tree: Option<&'lt [u8]>,
    /// Off when the preset leaves out the research board patch set.
    pub converts_research_board: bool,
}

fn record(
    patch_id: &str,
    file_offset: usize,
    original_bytes: Vec<u8>,
    patched_bytes: Vec<u8>,
    description: String,
) -> PatchRecord {
    PatchRecord {
        after_disasm: String::new(),
        before_disasm: String::new(),
        component: COMPONENT.to_string(),
        file_offset,
        original_bytes,
        patch_description: description,
        patch_id: patch_id.to_string(),
        patched_bytes,
        virtual_address: None,
    }
}

impl DeviceTreePatcher<'_> {
    /// Patches `payload`, a flat device tree, and returns the rebuilt tree with its records.
    pub fn patch(&self, payload: &[u8]) -> Result<PatchedDeviceTree, DeviceTreeError> {
        let mut root = Node::parse(payload)?;
        let mut records: Vec<PatchRecord> = Vec::new();
        self.apply_patches(&mut root, &mut records)?;
        let data = root.serialize()?;
        log::debug!("[{} DeviceTree patch(es) applied]", records.len());
        Ok(PatchedDeviceTree { data, records })
    }

    fn allows(&self, patch_id: &str) -> bool {
        self.context.gate.allows_reporting(patch_id, COMPONENT)
    }

    fn presents_guest(&self) -> bool {
        self.device.presents_board() && self.role == TreeRole::Installed
    }

    fn source(&self) -> Result<Node, DeviceTreeError> {
        match self.source_tree {
            Some(source) => Node::parse(source),
            None => Err(DeviceTreeError::MissingBoardTree(format!(
                "{} for {}",
                self.device.board_device_tree_path(),
                self.device.product_type
            ))),
        }
    }

    fn apply_patches(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        // First, whatever the selection: every patch below is written against vphone600.
        self.apply_research_board_conversion(root, records)?;

        let mut patches: Vec<PropertyPatch> = base_property_patches();
        if self.include_identity_patches {
            patches.extend(identity_property_patches());
        }
        // A board-presenting installed tree takes its artwork, notch and camera geometry from
        // the board edits, and none of the iPhone17,3 identity.
        let presents_guest = self.presents_guest();
        if presents_guest {
            patches.retain(|patch| DEVICE_NEUTRAL_PATCHES.contains(&patch.patch_id));
        }
        // SE 3 has a Home button: its installed tree takes the board's concrete value.
        if presents_guest
            && self.device.product_type == "iPhone14,6"
            && self.allows(HOME_BUTTON_TYPE_PATCH)
        {
            let home: Vec<u8> = self.board_home_button_type()?;
            for patch in patches
                .iter_mut()
                .filter(|patch| patch.patch_id == HOME_BUTTON_TYPE_PATCH)
            {
                patch.flags = 0;
                patch.value = PropertyValue::Bytes(home.clone());
                patch.description = format!(
                    "Set Home button type from {}'s board",
                    self.device.product_name
                );
            }
        }
        // An XS-family userland has its own artwork and no Dynamic Island.
        if let Some(subtype) = self.device.notched_artwork_subtype() {
            patches.retain(|patch| patch.patch_id != ISLAND_NOTCH_LOCATION_PATCH);
            for patch in patches
                .iter_mut()
                .filter(|patch| patch.patch_id == ARTWORK_DEVICE_SUBTYPE_PATCH)
            {
                patch.value = PropertyValue::Integer(subtype);
                patch.description = format!(
                    "Set artwork device subtype to {subtype} ({})",
                    self.device.product_name
                );
            }
            self.remove_island_notch_location(root, records);
        }
        for patch in &patches {
            // Checked before the node changes: the tree is serialized from these nodes, so a
            // skipped record must leave them alone.
            if !self.allows(patch.patch_id) {
                continue;
            }
            self.apply_property_patch(root, patch, records)?;
        }

        if self.include_identity_patches {
            for addition in experimental_node_additions() {
                self.apply_node_addition(root, &addition, records)?;
            }
        }

        if presents_guest {
            self.apply_guest_edits(root, records)?;
        }
        self.apply_virtual_usb_driverkit(root, records)?;
        // After the board edits, which remove a placeholder the board has too.
        self.apply_watch_companion(root, records);
        // Every guest, every tree: no VM has these haptics, microphones or second panels.
        self.apply_haptics_removal(root, records)?;
        self.apply_microphone_array_removal(root, records);
        self.apply_secondary_display_removal(root, records)?;
        Ok(())
    }

    fn board_home_button_type(&self) -> Result<Vec<u8>, DeviceTreeError> {
        let source = self.source()?;
        let buttons = source.resolve(&["device-tree", "buttons"])?;
        match buttons.property("home-button-type") {
            Some(home) if !home.is_placeholder() && home.value.len() == 4 => Ok(home.value.clone()),
            Some(_) => Err(DeviceTreeError::BoardTree(format!(
                "{} has no concrete 32-bit home-button-type",
                self.device.product_name
            ))),
            None => Err(DeviceTreeError::MissingProperty {
                node: "device-tree/buttons".to_string(),
                property: "home-button-type".to_string(),
            }),
        }
    }

    fn apply_property_patch(
        &self,
        root: &mut Node,
        patch: &PropertyPatch,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        let node = root.resolve_mut(patch.node_path)?;
        let property =
            node.property_mut(patch.property)
                .ok_or_else(|| DeviceTreeError::MissingProperty {
                    node: patch.node_path.join("/"),
                    property: patch.property.to_string(),
                })?;
        let original: Vec<u8> = property.value[..property.value.len().min(patch.length)].to_vec();
        let value: Vec<u8> = patch.value.encode(patch.length)?;
        property.flags = patch.flags;
        property.value = value.clone();
        log::debug!(
            "0x{:06X}: {} → {}  [{}]",
            property.value_offset,
            hex(&original),
            hex(&value),
            patch.patch_id
        );
        records.push(record(
            patch.patch_id,
            property.value_offset,
            original,
            value,
            patch.description.clone(),
        ));
        Ok(())
    }

    /// Adds a node unless its parent already has a child of that name, so a re-run against a
    /// patched tree adds nothing twice.
    fn apply_node_addition(
        &self,
        root: &mut Node,
        addition: &AddChildNodePatch,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        if !self.allows(addition.patch_id) {
            return Ok(());
        }
        let parent = root.resolve_mut(addition.parent_path)?;
        let path = format!("/{}/{}", addition.parent_path.join("/"), addition.node_name);
        if parent
            .children
            .iter()
            .any(|child| child.name() == addition.node_name)
        {
            log::debug!("{path} already present, skipping  [{}]", addition.patch_id);
            return Ok(());
        }
        let mut node = Node::default();
        node.properties.push(Property::new(
            "name",
            0,
            encode_fixed_string(addition.node_name, addition.node_name.len() + 1),
        ));
        for definition in &addition.properties {
            node.properties.push(Property::new(
                definition.name,
                definition.flags,
                definition.value.encode(definition.length)?,
            ));
        }
        let serialized: Vec<u8> = node.serialize()?;
        log::debug!(
            "+node  : {path}  ({} props, {}B)  [{}]",
            node.properties.len(),
            serialized.len(),
            addition.patch_id
        );
        parent.children.push(node);
        records.push(record(
            addition.patch_id,
            0,
            Vec::new(),
            serialized,
            addition.description.to_string(),
        ));
        Ok(())
    }

    fn apply_research_board_conversion(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        if !self.converts_research_board
            || !is_research_board_tree(root)
            || !self.allows(RESEARCH_BOARD_CONVERSION_PATCH)
        {
            return Ok(());
        }
        let conversion = convert_research_board(root)?;
        log::debug!(
            "vresearch101 → vphone600: {} nodes added, {} properties set, {} removed  [{RESEARCH_BOARD_CONVERSION_PATCH}]",
            conversion.nodes_added,
            conversion.properties_set,
            conversion.properties_removed
        );
        records.push(record(
            RESEARCH_BOARD_CONVERSION_PATCH,
            0,
            Vec::new(),
            Vec::new(),
            "Convert the vresearch101 device tree into vphone600".to_string(),
        ));
        Ok(())
    }

    fn remove_island_notch_location(&self, root: &mut Node, records: &mut Vec<PatchRecord>) {
        if !self.allows(ISLAND_NOTCH_LOCATION_PATCH) {
            return;
        }
        let product: Option<&mut Node> = root.child_mut("product");
        let removed: Option<Property> = product.and_then(|product| {
            product
                .properties
                .iter()
                .position(|property| property.name == "island-notch-location")
                .map(|index| product.properties.remove(index))
        });
        if let Some(removed) = removed {
            records.push(record(
                ISLAND_NOTCH_LOCATION_PATCH,
                removed.value_offset,
                removed.value,
                Vec::new(),
                format!(
                    "Remove the island notch location: {} has no Dynamic Island",
                    self.device.product_name
                ),
            ));
        }
    }

    fn apply_guest_edits(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        let source = self.source()?;
        let product_type = &self.device.product_type;
        if self.allows(IPAD_AUDIO_PATCH)
            && let Some(change) = present_board_audio(root, &source)?
        {
            log::debug!(
                "=node  : /product/audio as on {product_type} ({}B)  [{IPAD_AUDIO_PATCH}]",
                change.after.len()
            );
            records.push(record(
                IPAD_AUDIO_PATCH,
                0,
                change.before,
                change.after,
                format!("Set /device-tree/product/audio as on {product_type}"),
            ));
        }
        for edit in guest_edits(&source)? {
            if !self.allows(edit.patch_id) {
                continue;
            }
            let node = root.resolve_mut(edit.node_path)?;
            let index: Option<usize> = node
                .properties
                .iter()
                .position(|property| property.name == edit.property);
            let before: Vec<u8> = index
                .map(|index| node.properties[index].value.clone())
                .unwrap_or_default();
            let path = format!("{}/{}", edit.node_path.join("/"), edit.property);
            let (after, description) = match (&edit.action, index) {
                (GuestEditAction::Remove, None) => continue,
                (GuestEditAction::Remove, Some(index)) => {
                    node.properties.remove(index);
                    (Vec::new(), format!("Remove {path} (not on {product_type})"))
                }
                (GuestEditAction::Set(value), Some(index)) => {
                    let property = &mut node.properties[index];
                    if property.value == *value && property.flags == 0 {
                        continue;
                    }
                    property.value = value.clone();
                    property.flags = 0;
                    (value.clone(), format!("Set {path} as on {product_type}"))
                }
                (GuestEditAction::Set(value), None) => {
                    node.properties
                        .push(Property::new(edit.property, 0, value.clone()));
                    (value.clone(), format!("Set {path} as on {product_type}"))
                }
            };
            log::debug!(
                "{}: /{path} {} → {}  [{}]",
                match edit.action {
                    GuestEditAction::Remove => "-prop ",
                    GuestEditAction::Set(_) => "=prop ",
                },
                hex(&before),
                hex(&after),
                edit.patch_id
            );
            records.push(record(edit.patch_id, 0, before, after, description));
        }
        Ok(())
    }

    fn apply_virtual_usb_driverkit(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        if self.role == TreeRole::Restore
            || !matches!(self.device.family, Family::IPhone | Family::IPad)
            || !self.allows(VIRTUAL_USB_DRIVERKIT_PATCH)
        {
            return Ok(());
        }
        if let Some(change) = enable_virtual_usb_driverkit(root)? {
            let before: Vec<u8> = change.before.unwrap_or_default();
            log::debug!(
                "=prop : /product/supports-driverkit {} → {}  [{VIRTUAL_USB_DRIVERKIT_PATCH}]",
                hex(&before),
                hex(&change.after)
            );
            records.push(record(
                VIRTUAL_USB_DRIVERKIT_PATCH,
                0,
                before,
                change.after,
                "Enable DriverKit for the virtual USB touchscreen".to_string(),
            ));
        }
        Ok(())
    }

    fn apply_watch_companion(&self, root: &mut Node, records: &mut Vec<PatchRecord>) {
        if self.device.family != Family::IPhone || !self.allows(WATCH_COMPANION_PATCH) {
            return;
        }
        if let Some(change) = present_watch_companion(root) {
            log::debug!(
                "=prop  : /product/watch-companion = 1, the VM syscfg has no waco  [{WATCH_COMPANION_PATCH}]"
            );
            records.push(record(
                WATCH_COMPANION_PATCH,
                0,
                change.before.unwrap_or_default(),
                change.after,
                "Set /device-tree/product/watch-companion = 1".to_string(),
            ));
        }
    }

    fn apply_haptics_removal(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        if !self.allows(HAPTICS_PATCH) {
            return Ok(());
        }
        if let Some(removed) = remove_haptics(root)? {
            log::debug!(
                "-node  : /product/haptics, no actuator or haptic server on a VM ({}B)  [{HAPTICS_PATCH}]",
                removed.len()
            );
            records.push(record(
                HAPTICS_PATCH,
                0,
                removed,
                Vec::new(),
                "Remove /device-tree/product/haptics, which no VM has the hardware for".to_string(),
            ));
        }
        Ok(())
    }

    fn apply_microphone_array_removal(&self, root: &mut Node, records: &mut Vec<PatchRecord>) {
        if !self.allows(MICROPHONE_ARRAY_PATCH) {
            return;
        }
        for (name, value) in remove_microphone_array_claims(root) {
            log::debug!(
                "-prop  : /product/audio/{name} {} → absent  [{MICROPHONE_ARRAY_PATCH}]",
                hex(&value)
            );
            records.push(record(
                MICROPHONE_ARRAY_PATCH,
                0,
                value,
                Vec::new(),
                format!(
                    "Remove /device-tree/product/audio/{name}, which needs a microphone array no VM has"
                ),
            ));
        }
    }

    fn apply_secondary_display_removal(
        &self,
        root: &mut Node,
        records: &mut Vec<PatchRecord>,
    ) -> Result<(), DeviceTreeError> {
        if !self.allows(DISPLAY_NODES_PATCH) {
            return Ok(());
        }
        if let Some(removed) = remove_secondary_displays(root)? {
            log::debug!(
                "-node  : secondary display nodes, one paravirtual display on a VM ({}B)  [{DISPLAY_NODES_PATCH}]",
                removed.len()
            );
            records.push(record(
                DISPLAY_NODES_PATCH,
                0,
                removed,
                Vec::new(),
                "Remove the board's second and further display nodes; the platform presents one paravirtual display".to_string(),
            ));
        }
        Ok(())
    }
}

/// `DeviceTreePatcher.virtualUSBDriverKitPatch`.
pub const VIRTUAL_USB_DRIVERKIT_PATCH: &str = "devicetree-cfw-virtual_usb_driverkit";

#[cfg(test)]
mod tests;
