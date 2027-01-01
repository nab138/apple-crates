// Ports the board presentation catalogue of FirmwarePatcher/DeviceTree/DeviceTreeGuestDevicePatches.swift
// (vphone-linux's overlay of it): the edits that make the vphone600 tree present the board whose
// userland the guest runs, taken from the board's own `DeviceTree.<board>.im4p`.

use crate::device_tree::{DeviceTreeError, Node, c_prefix};

/// Which family of device a guest's userland comes from (`VPhoneGuestDevice.Family`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    IPhone,
    IPad,
    AppleTV,
    HomePod,
    HomeView,
    Watch,
    Vision,
}

/// What the device tree patcher needs to know of the guest device (`VPhoneGuestDevice`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GuestDevice {
    pub family: Family,
    /// `Ap,ProductType`, such as `iPhone17,3`.
    pub product_type: String,
    /// The board, as in `DeviceTree.<board>.im4p`: `d47ap`.
    pub device_class: String,
    /// The marketing name, for descriptions.
    pub product_name: String,
}

impl GuestDevice {
    /// The device a VM has when its configuration names none.
    pub fn iphone17_3() -> GuestDevice {
        GuestDevice {
            family: Family::IPhone,
            product_type: "iPhone17,3".to_string(),
            device_class: "d47ap".to_string(),
            product_name: "iPhone 16".to_string(),
        }
    }

    /// The artwork subtype of a guest presented as the iPhone17,3 whose userland has none of
    /// the iPhone 16's: the XS family only carries 2436 and 2688 artwork and no Dynamic Island.
    pub fn notched_artwork_subtype(&self) -> Option<u64> {
        match self.product_type.as_str() {
            "iPhone11,6" => Some(2688),
            _ => None,
        }
    }

    /// Whether the guest boots a tree of its own that presents its board: every device but the
    /// iPhone XS Max, which keeps the fixed D47 identity.
    pub fn presents_board(&self) -> bool {
        self.notched_artwork_subtype().is_none()
    }

    /// Where the restore tree keeps this device's own device tree.
    pub fn board_device_tree_path(&self) -> String {
        format!("Firmware/all_flash/DeviceTree.{}.im4p", self.device_class)
    }
}

/// Which of the VM's device trees a patcher rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeRole {
    /// The one tree a guest restores and boots with.
    Shared,
    /// The `RestoreDeviceTree` of a guest that boots a tree of its own: patched as a shared
    /// tree, so restore sees the board it always has.
    Restore,
    /// The installed `DeviceTree`, which carries the board's identity.
    Installed,
}

pub const IPAD_ARTWORK_PATCH: &str = "devicetree-cfw-ipad_artwork";
pub const IPAD_PRODUCT_PATCH: &str = "devicetree-cfw-ipad_product";
pub const IPAD_BUTTONS_PATCH: &str = "devicetree-cfw-ipad_buttons";
pub const IPAD_IDENTITY_PATCH: &str = "devicetree-cfw-ipad_identity";
pub const IPAD_AUDIO_PATCH: &str = "devicetree-cfw-ipad_audio";
pub const TV_APP_ARCHITECTURE_PATCH: &str = "devicetree-cfw-tv_app_architecture";
pub const HOME_VIEW_TOUCH_PATCH: &str = "devicetree-cfw-homeview_touch";
pub const HOME_POD_PRODUCT_PATCH: &str = "devicetree-cfw-homepod_product";
pub const WATCH_PRESENTATION_PATCH: &str = "devicetree-cfw-watch_presentation";
pub const WATCH_DRIVERKIT_PATCH: &str = "devicetree-cfw-watch_driverkit";
pub const WATCH_COMPANION_PATCH: &str = "devicetree-cfw-watch_companion";
pub const HAPTICS_PATCH: &str = "devicetree-cfw-product_haptics_node";
/// vphone-linux's: no upstream declaration has it.
pub const DISPLAY_NODES_PATCH: &str = "devicetree-cfw-product_display_nodes";
pub const MICROPHONE_ARRAY_PATCH: &str = "devicetree-cfw-product_audio_microphone_array";
pub const HOME_BUTTON_TYPE_PATCH: &str = "devicetree-cfw-home_button_type";
pub const ARTWORK_DEVICE_SUBTYPE_PATCH: &str = "devicetree-cfw-artwork_device_subtype";

/// `/product` properties taken from the board's tree, by patch; removed where it has none, so
/// an iPad mini keeps `disable-chamois` and an M-series iPad, with Stage Manager, does not.
pub const COPIED_PRODUCT_PROPERTIES: [(&str, &str); 29] = [
    ("artwork-device-idiom", IPAD_ARTWORK_PATCH),
    ("artwork-device-subtype", IPAD_ARTWORK_PATCH),
    ("artwork-scale-factor", IPAD_ARTWORK_PATCH),
    ("fdr-product-type", IPAD_IDENTITY_PATCH),
    ("sub-product-type", IPAD_IDENTITY_PATCH),
    ("unique-model", IPAD_IDENTITY_PATCH),
    ("product-name", IPAD_PRODUCT_PATCH),
    ("product-description", IPAD_PRODUCT_PATCH),
    ("chrome-identifier", IPAD_PRODUCT_PATCH),
    ("compatible-device-fallback", IPAD_PRODUCT_PATCH),
    ("display-corner-radius", IPAD_PRODUCT_PATCH),
    ("display-mirroring", IPAD_PRODUCT_PATCH),
    ("side-button-location", IPAD_PRODUCT_PATCH),
    ("front-cam-offset-from-center", IPAD_PRODUCT_PATCH),
    ("rear-cam-offset-from-center", IPAD_PRODUCT_PATCH),
    ("thin-bezel", IPAD_PRODUCT_PATCH),
    ("ui-pip", IPAD_PRODUCT_PATCH),
    ("ui-background-quality", IPAD_PRODUCT_PATCH),
    ("ui-weather-quality", IPAD_PRODUCT_PATCH),
    ("assistant", IPAD_PRODUCT_PATCH),
    ("dictation", IPAD_PRODUCT_PATCH),
    ("offline-dictation", IPAD_PRODUCT_PATCH),
    ("builtin-mics", IPAD_PRODUCT_PATCH),
    ("medusa-overlay-app-capability", IPAD_PRODUCT_PATCH),
    ("ui-floating-live-app", IPAD_PRODUCT_PATCH),
    ("ui-overlay-app", IPAD_PRODUCT_PATCH),
    ("ui-pinned-app", IPAD_PRODUCT_PATCH),
    ("disable-chamois", IPAD_PRODUCT_PATCH),
    ("natural-volume-arrangement", IPAD_PRODUCT_PATCH),
];

/// vphone600 `/product` properties that describe a phone, removed unless the board has them.
pub const IPHONE_ONLY_PRODUCT_PROPERTIES: [&str; 12] = [
    "island-notch-location",
    "large-format-phone",
    "ui-reachability",
    "oled-display",
    "siri-gesture",
    "hme-in-arkit",
    "location-reminders",
    "volume-up-button-location",
    "volume-down-button-location",
    "watch-companion",
    "carplay-2",
    "car-integration",
];

/// Root properties taken from the board's tree; `compatible` is rebuilt instead.
pub const COPIED_ROOT_PROPERTIES: [&str; 3] = ["model", "target-type", "target-sub-type"];

/// A watch's display properties, beyond those every board copies.
pub const WATCH_DISPLAY_PROPERTIES: [&str; 3] = [
    "artwork-display-gamut",
    "artwork-dynamic-displaymode",
    "framebuffer-identifier",
];

/// The gestalt variant tags MobileGestalt reads in place of syscfg on the VM, and the board's
/// `/product` property each stands for.
pub const WATCH_VARIANT_TAGS: [(&str, &str); 10] = [
    ("tag-ards", "artwork-device-subtype"),
    ("tag-arsf", "artwork-scale-factor"),
    ("tag-codf", "compatible-device-fallback"),
    ("tag-tprt", "sub-product-type"),
    ("tag-crid", "chrome-identifier"),
    ("tag-dcrd", "display-corner-radius"),
    ("tag-fbid", "framebuffer-identifier"),
    ("tag-prde", "product-description"),
    ("tag-isnl", "island-notch-location"),
    ("tag-waco", "watch-companion"),
];

const ROOT: &[&str] = &["device-tree"];
const PRODUCT: &[&str] = &["device-tree", "product"];
const BUTTONS: &[&str] = &["device-tree", "buttons"];
pub const WATCH_VARIANT_NODE: &[&str] = &[
    "device-tree",
    "product",
    "vphone600-gestalt-variants",
    "d47vm2025vre-variant",
];

/// One change to an existing node: a property set (added when missing) or removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestEditAction {
    Set(Vec<u8>),
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestEdit {
    pub node_path: &'static [&'static str],
    pub property: &'static str,
    pub action: GuestEditAction,
    pub patch_id: &'static str,
}

fn edit(
    node_path: &'static [&'static str],
    property: &'static str,
    action: GuestEditAction,
    patch_id: &'static str,
) -> GuestEdit {
    GuestEdit {
        node_path,
        property,
        action,
        patch_id,
    }
}

/// A property's value unless it is a placeholder.
fn concrete(node: &Node, name: &str) -> Option<Vec<u8>> {
    node.property(name)
        .filter(|property| !property.is_placeholder())
        .map(|property| property.value.clone())
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(c_prefix(value)).into_owned()
}

fn set_or_remove(value: Option<Vec<u8>>) -> GuestEditAction {
    match value {
        Some(value) => GuestEditAction::Set(value),
        None => GuestEditAction::Remove,
    }
}

/// `compatible` with the board first, so `hw.model` reads it, and VPHONE600AP kept for the
/// platform expert's AppleVMApple1IO match.
pub fn board_compatible(board: &[u8]) -> Vec<u8> {
    let mut compatible = board.to_vec();
    compatible.extend_from_slice(b"\0VPHONE600AP\0AppleVirtualPlatformARM\0");
    compatible
}

/// The edits that make the vphone600 tree present the board whose tree is `source`.
pub fn guest_edits(source: &Node) -> Result<Vec<GuestEdit>, DeviceTreeError> {
    let source_product: &Node = source.child("product").ok_or_else(|| {
        DeviceTreeError::BoardTree("the board's tree has no product node".to_string())
    })?;
    let mut edits: Vec<GuestEdit> = Vec::new();
    let idiom: Option<String> =
        concrete(source_product, "artwork-device-idiom").map(|value| text(&value));
    let model: Option<String> = concrete(source, "model").map(|value| text(&value));

    // A TV or HomeView board declares its own app architecture; the phone's is wrong there.
    if matches!(idiom.as_deref(), Some("tv" | "home")) {
        match concrete(source_product, "app-macho-architecture") {
            Some(architecture) if !architecture.is_empty() => edits.push(edit(
                PRODUCT,
                "app-macho-architecture",
                GuestEditAction::Set(architecture),
                TV_APP_ARCHITECTURE_PATCH,
            )),
            _ => {
                return Err(DeviceTreeError::BoardTree(
                    "the TV board's tree has no concrete app-macho-architecture".to_string(),
                ));
            }
        }
    }

    // HomeView's SPI touch controller is not in the VM: keep USB touch, whose HID driver is a dext.
    if matches!(
        model.as_deref(),
        Some("HomeAccessory17,1" | "HomeAccessory17,2")
    ) {
        edits.push(edit(
            PRODUCT,
            "supports-driverkit",
            GuestEditAction::Set(vec![1, 0, 0, 0]),
            HOME_VIEW_TOUCH_PATCH,
        ));
    }

    // B520's accessory identity is independent of its idiom, which is a placeholder.
    if model.as_deref() == Some("AudioAccessory5,1") {
        for name in ["horseman", "siri-hub", "app-macho-architecture"] {
            edits.push(edit(
                PRODUCT,
                name,
                set_or_remove(concrete(source_product, name)),
                HOME_POD_PRODUCT_PATCH,
            ));
        }
    }

    if idiom.as_deref() == Some("watch") {
        edits.extend(watch_edits(source_product));
    }

    for (name, patch_id) in COPIED_PRODUCT_PROPERTIES {
        edits.push(edit(
            PRODUCT,
            name,
            set_or_remove(concrete(source_product, name)),
            patch_id,
        ));
    }
    for name in IPHONE_ONLY_PRODUCT_PROPERTIES {
        edits.push(edit(
            PRODUCT,
            name,
            set_or_remove(concrete(source_product, name)),
            IPAD_PRODUCT_PATCH,
        ));
    }

    // An iPad has no ring/silent switch; nor does a board whose tree lacks one.
    let ringer: Option<Vec<u8>> = source
        .child("buttons")
        .and_then(|buttons| concrete(buttons, "function-button_ringeren"));
    if ringer.is_none() {
        edits.push(edit(
            BUTTONS,
            "function-button_ringeren",
            GuestEditAction::Remove,
            IPAD_BUTTONS_PATCH,
        ));
    }

    for name in COPIED_ROOT_PROPERTIES {
        let board: Vec<u8> = concrete(source, name).ok_or_else(|| {
            DeviceTreeError::BoardTree(format!("the board's tree has no root {name}"))
        })?;
        edits.push(edit(
            ROOT,
            name,
            GuestEditAction::Set(board),
            IPAD_IDENTITY_PATCH,
        ));
    }
    let compatible: Vec<u8> = concrete(source, "compatible")
        .and_then(|compatible| {
            compatible
                .split(|byte| *byte == 0)
                .find(|entry| !entry.is_empty())
                .map(board_compatible)
        })
        .ok_or_else(|| {
            DeviceTreeError::BoardTree("the board's tree has no root compatible".to_string())
        })?;
    edits.push(edit(
        ROOT,
        "compatible",
        GuestEditAction::Set(compatible),
        IPAD_IDENTITY_PATCH,
    ));
    Ok(edits)
}

/// A watch board's display properties, its variant tags, and `supports-driverkit`: the VM's touch
/// screen is a USB device whose HID driver is a dext, which a real watch's tree does not start.
fn watch_edits(source_product: &Node) -> Vec<GuestEdit> {
    let mut edits: Vec<GuestEdit> = WATCH_DISPLAY_PROPERTIES
        .iter()
        .map(|name| {
            edit(
                PRODUCT,
                name,
                set_or_remove(concrete(source_product, name)),
                WATCH_PRESENTATION_PATCH,
            )
        })
        .collect();
    // A property the board lacks is a boolean it does not have: 0.
    for (tag, property) in WATCH_VARIANT_TAGS {
        let value: Vec<u8> = concrete(source_product, property).unwrap_or_else(|| vec![0; 4]);
        edits.push(edit(
            WATCH_VARIANT_NODE,
            tag,
            GuestEditAction::Set(value),
            WATCH_PRESENTATION_PATCH,
        ));
    }
    edits.push(edit(
        PRODUCT,
        "supports-driverkit",
        GuestEditAction::Set(vec![1, 0, 0, 0]),
        WATCH_DRIVERKIT_PATCH,
    ));
    edits
}
