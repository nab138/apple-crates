// Ports FirmwarePatcher/DeviceTree/DeviceTreePropertyPatches.swift.

use crate::device_tree::{PropertyPatch, PropertyValue};

const ROOT: &[&str] = &["device-tree"];
const BUTTONS: &[&str] = &["device-tree", "buttons"];
const PRODUCT: &[&str] = &["device-tree", "product"];
const ARM_IO: &[&str] = &["device-tree", "arm-io"];
const GESTALT_VARIANTS: &[&str] = &["device-tree", "product", "vphone600-gestalt-variants"];

/// The root `compatible` with only its second entry changed: VPHONE600AP stays first so the
/// platform expert still binds, and the blob keeps its 48 bytes.
fn compatible_rewrite() -> Vec<u8> {
    let mut blob = b"VPHONE600AP\0iPhone17,3\0AppleVirtualPlatformARM\0".to_vec();
    blob.push(0);
    blob
}

fn patch(
    node_path: &'static [&'static str],
    property: &'static str,
    length: usize,
    value: PropertyValue,
    patch_id: &'static str,
    description: &str,
) -> PropertyPatch {
    PropertyPatch {
        node_path,
        property,
        length,
        flags: 0,
        value,
        patch_id,
        description: description.to_string(),
    }
}

/// The patches every variant gets: serial number, Home button, artwork and island geometry.
pub fn base_property_patches() -> Vec<PropertyPatch> {
    vec![
        patch(
            ROOT,
            "serial-number",
            12,
            PropertyValue::String("vphone-1337"),
            "devicetree-cfw-serial_number",
            "Set serial number to vphone-1337",
        ),
        patch(
            BUTTONS,
            "home-button-type",
            4,
            PropertyValue::Integer(2),
            "devicetree-cfw-home_button_type",
            "Set home button type to 2",
        ),
        patch(
            PRODUCT,
            "artwork-device-subtype",
            4,
            PropertyValue::Integer(2556),
            "devicetree-cfw-artwork_device_subtype",
            "Set artwork device subtype to 2556",
        ),
        patch(
            PRODUCT,
            "island-notch-location",
            4,
            PropertyValue::Integer(144),
            ISLAND_NOTCH_LOCATION_PATCH,
            "Set island notch location to 144",
        ),
    ]
}

pub const ISLAND_NOTCH_LOCATION_PATCH: &str = "devicetree-cfw-island_notch_location";

/// The identity rewrites and camera geometry, applied with `include_identity_patches`. The
/// `-exp-` ones are off in `standard`; root `model` and `target-type` are absent on purpose,
/// because rewriting either broke restore upstream.
pub fn identity_property_patches() -> Vec<PropertyPatch> {
    vec![
        patch(
            ROOT,
            "target-sub-type",
            12,
            PropertyValue::String("D47AP"),
            "devicetree-exp-target_sub_type",
            "Set target-sub-type to D47AP (was VPHONE600AP)",
        ),
        patch(
            ROOT,
            "compatible",
            48,
            PropertyValue::Bytes(compatible_rewrite()),
            "devicetree-exp-compatible_secondary",
            "Surgical rewrite of compatible[1]: iPhone99,11 -> iPhone17,3",
        ),
        patch(
            PRODUCT,
            "fdr-product-type",
            12,
            PropertyValue::String("iPhone17,3"),
            "devicetree-exp-product_fdr_product_type",
            "Set product/fdr-product-type to iPhone17,3 (was iPhone99,11)",
        ),
        patch(
            PRODUCT,
            "sub-product-type",
            12,
            PropertyValue::String("iPhone17,3"),
            "devicetree-exp-product_sub_product_type",
            "Set product/sub-product-type to iPhone17,3 (was iPhone99,11)",
        ),
        patch(
            PRODUCT,
            "unique-model",
            12,
            PropertyValue::String("D47AP"),
            "devicetree-exp-product_unique_model",
            "Set product/unique-model to D47AP (was VPHONE600AP)",
        ),
        patch(
            ARM_IO,
            "device_type",
            14,
            PropertyValue::String("t8140-io"),
            "devicetree-exp-arm_io_device_type",
            "Set arm-io/device_type to t8140-io (was vresearch1-io)",
        ),
        patch(
            ARM_IO,
            "soc-generation",
            11,
            PropertyValue::String("H17"),
            "devicetree-exp-arm_io_soc_generation",
            "Set arm-io/soc-generation to H17 (was VResearch1)",
        ),
        // The patcher walks by the current name, so the path names the node as it was.
        patch(
            GESTALT_VARIANTS,
            "name",
            27,
            PropertyValue::String("d47-gestalt-variants"),
            "devicetree-exp-product_gestalt_variants_rename",
            "Rename node vphone600-gestalt-variants -> d47-gestalt-variants",
        ),
        // D47AP's physical offsets from the screen centre, in place of the 12-byte
        // `syscfg/fcof` and `syscfg/rcof` placeholders.
        patch(
            PRODUCT,
            "front-cam-offset-from-center",
            20,
            PropertyValue::Bytes(vec![
                0x61, 0x00, 0x01, 0x00, 0x92, 0x1C, 0x00, 0x00, 0xD8, 0x13, 0x00, 0x00, 0xE8, 0x03,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]),
            "devicetree-cfw-product_front_cam_offset",
            "Set product/front-cam-offset-from-center to d47ap geometry (was syscfg/fcof)",
        ),
        patch(
            PRODUCT,
            "rear-cam-offset-from-center",
            20,
            PropertyValue::Bytes(vec![
                0xED, 0xA5, 0x00, 0x00, 0xB2, 0x56, 0x00, 0x00, 0x59, 0x08, 0x00, 0x00, 0xE8, 0x03,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]),
            "devicetree-cfw-product_rear_cam_offset",
            "Set product/rear-cam-offset-from-center to d47ap geometry (was syscfg/rcof)",
        ),
    ]
}

/// Patches that describe the virtual board rather than a phone, so an installed tree that
/// presents its board keeps them.
pub const DEVICE_NEUTRAL_PATCHES: [&str; 2] = [
    "devicetree-cfw-serial_number",
    "devicetree-cfw-home_button_type",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_rewrite_keeps_its_length() {
        assert_eq!(compatible_rewrite().len(), 48);
    }
}
