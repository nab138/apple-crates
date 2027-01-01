// Ports VPhoneKit/VPhoneCoreKit/VirtualMachine/VPhoneGuestDevice.swift: which device's IPSW
// supplies the guest's userland, as `fw prepare` and `fw patch` detect it.

use crate::device_tree::{Family, GuestDevice};
use plist::Value;

/// A known guest device, with what the pipeline needs beyond the device tree's view of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GuestModel {
    pub device: GuestDevice,
    /// The display's scale factor, which LLB's boot video word needs for a 2x board.
    pub scale: u16,
}

// (family, product type, board, marketing name, scale), in `VPhoneGuestDevice.known`'s order:
// detection takes the first known model a manifest names.
const KNOWN: [(Family, &str, &str, &str, u16); 34] = [
    (Family::IPhone, "iPhone17,3", "d47ap", "iPhone 16", 3),
    (Family::IPhone, "iPhone14,4", "d16ap", "iPhone 13 mini", 3),
    (Family::IPhone, "iPhone14,5", "d17ap", "iPhone 13", 3),
    (Family::IPhone, "iPhone17,4", "d48ap", "iPhone 16 Plus", 3),
    (Family::IPhone, "iPhone17,1", "d93ap", "iPhone 16 Pro", 3),
    (
        Family::IPhone,
        "iPhone17,2",
        "d94ap",
        "iPhone 16 Pro Max",
        3,
    ),
    (Family::IPhone, "iPhone17,5", "v59ap", "iPhone 16e", 3),
    (Family::IPhone, "iPhone18,3", "v57ap", "iPhone 17", 3),
    (Family::IPhone, "iPhone18,4", "d23ap", "iPhone Air", 3),
    (Family::IPhone, "iPhone18,1", "v53ap", "iPhone 17 Pro", 3),
    (
        Family::IPhone,
        "iPhone18,2",
        "v54ap",
        "iPhone 17 Pro Max",
        3,
    ),
    (Family::IPhone, "iPhone18,5", "v159ap", "iPhone 17e", 3),
    (Family::IPhone, "iPhone19,2", "v63ap", "iPhone 18 Pro", 3),
    (Family::IPhone, "iPhone19,4", "v68ap", "iPhone Duo", 3),
    (Family::IPhone, "iPhone11,6", "d331pap", "iPhone XS Max", 3),
    (
        Family::IPhone,
        "iPhone14,6",
        "d49ap",
        "iPhone SE (3rd generation)",
        2,
    ),
    (Family::IPhone, "iPhone15,4", "d37ap", "iPhone 15", 3),
    (Family::IPhone, "iPhone15,2", "d73ap", "iPhone 14 Pro", 3),
    (Family::IPad, "iPad16,1", "j410ap", "iPad mini (A17 Pro)", 2),
    (Family::IPad, "iPad15,7", "j481ap", "iPad (A16)", 2),
    (
        Family::IPad,
        "iPad15,3",
        "j607ap",
        "iPad Air 11-inch (M3)",
        2,
    ),
    (
        Family::IPad,
        "iPad15,5",
        "j637ap",
        "iPad Air 13-inch (M3)",
        2,
    ),
    (
        Family::IPad,
        "iPad16,3",
        "j717ap",
        "iPad Pro 11-inch (M4)",
        2,
    ),
    (
        Family::IPad,
        "iPad16,5",
        "j720ap",
        "iPad Pro 13-inch (M4)",
        2,
    ),
    (
        Family::IPad,
        "iPad17,1",
        "j817ap",
        "iPad Pro 11-inch (M5)",
        2,
    ),
    (
        Family::IPad,
        "iPad17,3",
        "j820ap",
        "iPad Pro 13-inch (M5)",
        2,
    ),
    (Family::AppleTV, "AppleTV5,3", "j42dap", "Apple TV HD", 1),
    (
        Family::AppleTV,
        "AppleTV14,1",
        "j255ap",
        "Apple TV 4K (3rd generation)",
        2,
    ),
    (
        Family::AppleTV,
        "AppleTV18,1",
        "j265ap",
        "Apple TV 4K (4th generation)",
        2,
    ),
    (
        Family::HomePod,
        "AudioAccessory5,1",
        "b520ap",
        "HomePod mini",
        1,
    ),
    (
        Family::HomeView,
        "HomeAccessory17,1",
        "j490ap",
        "HomeView (J490)",
        2,
    ),
    (
        Family::HomeView,
        "HomeAccessory17,2",
        "j491ap",
        "HomeView (J491)",
        2,
    ),
    (
        Family::Watch,
        "Watch7,18",
        "n227bap",
        "Apple Watch Series 11 (GPS)",
        2,
    ),
    (
        Family::Vision,
        "RealityDevice14,1",
        "n301ap",
        "Apple Vision Pro (research)",
        1,
    ),
];

/// Cellular models that ship in a known Wi-Fi model's IPSW: the VM has no baseband.
const ALIASES: [(&str, &str); 8] = [
    ("iPhone11,4", "iPhone11,6"),
    ("iPad16,2", "iPad16,1"),
    ("iPad15,4", "iPad15,3"),
    ("iPad15,6", "iPad15,5"),
    ("iPad16,4", "iPad16,3"),
    ("iPad16,6", "iPad16,5"),
    ("iPad17,2", "iPad17,1"),
    ("iPad17,4", "iPad17,3"),
];

impl GuestModel {
    fn from_row(row: &(Family, &str, &str, &str, u16)) -> GuestModel {
        let (family, product_type, device_class, product_name, scale) = *row;
        GuestModel {
            device: GuestDevice {
                family,
                product_type: product_type.to_string(),
                device_class: device_class.to_string(),
                product_name: product_name.to_string(),
            },
            scale,
        }
    }

    /// The device a VM has when its configuration names none: the iPhone17,3.
    pub fn default_device() -> GuestModel {
        GuestModel::from_row(&KNOWN[0])
    }

    /// A known device by product type, cellular twins mapped to their Wi-Fi model.
    pub fn named(product_type: &str) -> Option<GuestModel> {
        let canonical: &str = ALIASES
            .iter()
            .find(|(alias, _)| *alias == product_type)
            .map(|(_, model)| *model)
            .unwrap_or(product_type);
        KNOWN
            .iter()
            .find(|row| row.1 == canonical)
            .map(GuestModel::from_row)
    }

    /// The device a restore BuildManifest is for, from `SupportedProductTypes`: `preferring`
    /// when the IPSW covers it, else the first known model it names.
    pub fn detect(build_manifest: &Value, preferring: Option<&str>) -> Option<GuestModel> {
        let types: Vec<&str> = build_manifest
            .as_dictionary()
            .and_then(|manifest| manifest.get("SupportedProductTypes"))
            .and_then(Value::as_array)
            .map(|types| types.iter().filter_map(Value::as_string).collect())
            .unwrap_or_default();
        let preferred: Option<GuestModel> = preferring
            .filter(|wanted| types.contains(wanted))
            .and_then(GuestModel::named);
        preferred.or_else(|| types.iter().find_map(|kind| GuestModel::named(kind)))
    }

    /// Every family but the iPhone's keeps its tree under an `iPhoneOS_` prefix, which every
    /// reader of the restore tree matches.
    pub fn restore_tree_name(&self, version: &str, build: &str) -> String {
        match self.device.family {
            Family::IPhone => format!("{}_{version}_{build}_Restore", self.device.product_type),
            _ => format!(
                "iPhoneOS_{}_{version}_{build}_Restore",
                self.device.product_type
            ),
        }
    }

    pub fn uses_tvos(&self) -> bool {
        matches!(
            self.device.family,
            Family::AppleTV | Family::HomePod | Family::HomeView
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_like_vphone() {
        let manifest = Value::Dictionary(
            [(
                "SupportedProductTypes".to_string(),
                Value::Array(vec!["iPad16,2".into(), "iPad16,1".into()]),
            )]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            GuestModel::detect(&manifest, None)
                .unwrap()
                .device
                .product_type,
            "iPad16,1"
        );
        assert_eq!(GuestModel::named("iPhone14,6").unwrap().scale, 2);
        assert_eq!(
            GuestModel::default_device().restore_tree_name("26.6.2", "23G90"),
            "iPhone17,3_26.6.2_23G90_Restore"
        );
        assert!(
            !GuestModel::named("iPhone11,4")
                .unwrap()
                .device
                .presents_board()
        );
    }

    #[test]
    fn recognizes_iphone_13_mini() {
        let model = GuestModel::named("iPhone14,4").unwrap();
        assert_eq!(model.device.device_class, "d16ap");
        assert_eq!(model.device.product_name, "iPhone 13 mini");
        assert_eq!(model.scale, 3);
        assert!(model.device.presents_board());
        assert_eq!(
            model.device.board_device_tree_path(),
            "Firmware/all_flash/DeviceTree.d16ap.im4p"
        );
        assert_eq!(
            model.restore_tree_name("27.0.1", "24A446"),
            "iPhone14,4_27.0.1_24A446_Restore"
        );

        let manifest = Value::Dictionary(
            [(
                "SupportedProductTypes".to_string(),
                Value::Array(vec!["iPhone14,4".into()]),
            )]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            GuestModel::detect(&manifest, None)
                .unwrap()
                .device
                .product_type,
            "iPhone14,4"
        );
    }
}
