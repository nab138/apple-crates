// Ports FirmwarePatcher/DeviceTree/DeviceTreeResearchBoardConversion.swift: the vresearch101
// tree rewritten as the vphone600 tree of the same release, for the cloudOS releases (all but
// the 26.1-26.4 betas) that carry only the research board's.

use crate::device_tree::{DeviceTreeError, Node, PLACEHOLDER_FLAG, Property};
use ResearchBoardValue as Value;

/// `FirmwareResearchBoardPatchSet.deviceTreeConversion`.
pub const RESEARCH_BOARD_CONVERSION_PATCH: &str = "devicetree-boot-vresearch101_conversion";

/// A property value, encoded as the vphone600 tree stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResearchBoardValue {
    String(&'static str),
    Strings(&'static [&'static str]),
    Integer(u32),
    Bytes(&'static [u8]),
    /// A `syscfg/<key>` placeholder: iBoot fills it from the VM's syscfg, or drops the
    /// property when the syscfg has no such key.
    Syscfg(&'static str),
    Empty,
}

impl ResearchBoardValue {
    pub fn encode(&self) -> Vec<u8> {
        fn c_string(text: &str) -> Vec<u8> {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            bytes
        }
        match self {
            Value::String(text) => c_string(text),
            Value::Strings(texts) => texts.iter().flat_map(|text| c_string(text)).collect(),
            Value::Integer(number) => number.to_le_bytes().to_vec(),
            Value::Bytes(bytes) => bytes.to_vec(),
            Value::Syscfg(key) => c_string(&format!("syscfg/{key}")),
            Value::Empty => Vec::new(),
        }
    }
}

/// A node the research board lacks, inserted after its sibling `after` (first when `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResearchBoardNode {
    pub parent: &'static [&'static str],
    pub name: &'static str,
    pub after: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResearchBoardProperty {
    pub path: &'static [&'static str],
    pub name: &'static str,
    pub value: ResearchBoardValue,
}

const fn node(
    parent: &'static [&'static str],
    name: &'static str,
    after: Option<&'static str>,
) -> ResearchBoardNode {
    ResearchBoardNode {
        parent,
        name,
        after,
    }
}

/// In vphone600's order, so a node is added before its children.
pub const RESEARCH_BOARD_NODES: [ResearchBoardNode; 7] = [
    node(&[], "buttons", None),
    node(&["arm-io"], "multi-touch", Some("gfx")),
    node(&["arm-io"], "bluetooth", Some("cpu-debug-interface")),
    node(&["product"], "vphone600-gestalt-variants", None),
    node(VARIANT_PARENT, "d47vm2025vre-variant", None),
    node(&["product"], "maps", Some("vphone600-gestalt-variants")),
    node(&["product"], "haptics", Some("maps")),
];

/// Research board properties vphone600 does not have.
pub const RESEARCH_BOARD_REMOVALS: [(&[&str], &str); 2] = [
    (&["defaults"], "pmap-max-asids"),
    (&["product"], "kernel-core-dump-location"),
];

const VARIANT_PARENT: &[&str] = &["product", "vphone600-gestalt-variants"];
const VARIANT: &[&str] = &[
    "product",
    "vphone600-gestalt-variants",
    "d47vm2025vre-variant",
];

const fn set(
    path: &'static [&'static str],
    name: &'static str,
    value: ResearchBoardValue,
) -> ResearchBoardProperty {
    ResearchBoardProperty { path, name, value }
}

/// What vphone600 sets: identity, buttons, touch and Bluetooth, filesystems and defaults, the
/// product, and the gestalt variant whose tags the placeholders resolve to.
pub const RESEARCH_BOARD_PROPERTIES: &[ResearchBoardProperty] = &[
    set(
        &[],
        "compatible",
        Value::Strings(&["VPHONE600AP", "iPhone99,11", "AppleVirtualPlatformARM"]),
    ),
    set(&[], "model", Value::String("iPhone99,11")),
    set(&[], "target-sub-type", Value::String("VPHONE600AP")),
    set(&[], "target-type", Value::String("VPHONE600")),
    set(
        &["buttons"],
        "function-button_ringeren",
        Value::Syscfg("rgen"),
    ),
    set(&["buttons"], "home-button-type", Value::Syscfg("home")),
    set(
        &["arm-io", "multi-touch"],
        "device_type",
        Value::String("multi-touch"),
    ),
    set(&["arm-io", "multi-touch"], "ttw-supported", Value::Empty),
    set(
        &["arm-io", "bluetooth"],
        "device_type",
        Value::String("bluetooth"),
    ),
    set(
        &["arm-io", "bluetooth"],
        "local-mac-address",
        Value::Syscfg("BMac/6,zeroes/6"),
    ),
    set(
        &["arm-io", "bluetooth"],
        "transport-encoding",
        Value::Integer(10),
    ),
    set(&["filesystems"], "e-apfs", Value::Integer(1)),
    set(
        &["defaults"],
        "kern.entitled_max_task_pmem",
        Value::Syscfg("ketp"),
    ),
    set(&["defaults"], "kern.max_task_pmem", Value::Syscfg("kmtp")),
    set(&["defaults"], "kern.maxkfsevents", Value::Integer(1024)),
    set(&["defaults"], "kern.maxvnodes", Value::Integer(14000)),
    set(&["defaults"], "kern.vm_compressor", Value::Integer(32)),
    set(&["product"], "artwork-device-idiom", Value::String("phone")),
    set(
        &["product"],
        "artwork-device-subtype",
        Value::Syscfg("ards"),
    ),
    set(&["product"], "artwork-display-gamut", Value::String("P3")),
    set(&["product"], "artwork-scale-factor", Value::Syscfg("arsf")),
    set(&["product"], "assistant", Value::Syscfg("assi")),
    set(&["product"], "builtin-mics", Value::Syscfg("mics")),
    set(&["product"], "car-integration", Value::Integer(1)),
    set(&["product"], "carplay-2", Value::Syscfg("car2")),
    set(&["product"], "chrome-identifier", Value::Syscfg("crid")),
    set(
        &["product"],
        "compatible-device-fallback",
        Value::Syscfg("codf"),
    ),
    set(&["product"], "device-perf-memory-class", Value::Integer(8)),
    set(&["product"], "dictation", Value::Syscfg("dict")),
    set(&["product"], "display-corner-radius", Value::Syscfg("dcrd")),
    set(&["product"], "display-mirroring", Value::Syscfg("dimi")),
    set(&["product"], "ephemeral-data-mode", Value::Integer(0)),
    set(
        &["product"],
        "fdr-product-type",
        Value::String("iPhone99,11"),
    ),
    set(
        &["product"],
        "framebuffer-identifier",
        Value::Syscfg("fbid"),
    ),
    set(
        &["product"],
        "front-cam-offset-from-center",
        Value::Syscfg("fcof"),
    ),
    set(&["product"], "gestalt-variant-id", Value::Syscfg("gvid")),
    set(&["product"], "hme-in-arkit", Value::Syscfg("hmei")),
    set(&["product"], "island-notch-location", Value::Syscfg("isnl")),
    set(
        &["product"],
        "jetsam-properties-product-type",
        Value::Syscfg("jppt"),
    ),
    set(&["product"], "large-format-phone", Value::Syscfg("larg")),
    set(&["product"], "location-reminders", Value::Syscfg("lore")),
    set(&["product"], "offline-dictation", Value::Syscfg("odct")),
    set(&["product"], "oled-display", Value::Syscfg("oled")),
    set(&["product"], "product-description", Value::Syscfg("prde")),
    set(
        &["product"],
        "product-id",
        Value::Bytes(&[
            0x51, 0x3d, 0x77, 0x10, 0x5c, 0x04, 0xd4, 0x4f, 0xf1, 0x72, 0x91, 0x48, 0xbc, 0x86,
            0x42, 0xe9, 0x46, 0x0e, 0x8e, 0x97,
        ]),
    ),
    set(&["product"], "product-name", Value::Syscfg("prde")),
    set(
        &["product"],
        "rear-cam-offset-from-center",
        Value::Syscfg("rcof"),
    ),
    set(&["product"], "side-button-location", Value::Syscfg("sblo")),
    set(&["product"], "siri-gesture", Value::Syscfg("sige")),
    set(
        &["product"],
        "sub-product-type",
        Value::String("iPhone99,11"),
    ),
    set(&["product"], "supports-recoveryos", Value::Integer(1)),
    set(&["product"], "sw-pro-res", Value::Integer(1)),
    set(&["product"], "thin-bezel", Value::Syscfg("thin")),
    set(&["product"], "thinning-product-type", Value::Syscfg("tprt")),
    set(&["product"], "ui-background-quality", Value::Syscfg("uiba")),
    set(&["product"], "ui-pip", Value::Syscfg("uipi")),
    set(&["product"], "ui-reachability", Value::Syscfg("uire")),
    set(&["product"], "ui-weather-quality", Value::Syscfg("uiwe")),
    set(&["product"], "unique-model", Value::String("VPHONE600AP")),
    set(&["product"], "variant-name", Value::Syscfg("vana")),
    set(
        &["product"],
        "vm-supports-generative-models",
        Value::Syscfg("vsgm"),
    ),
    set(
        &["product"],
        "volume-down-button-location",
        Value::Syscfg("vdbl"),
    ),
    set(
        &["product"],
        "volume-up-button-location",
        Value::Syscfg("vubl"),
    ),
    set(&["product"], "watch-companion", Value::Syscfg("waco")),
    set(&["product", "maps"], "3d-imagery", Value::Syscfg("3dim")),
    set(&["product", "maps"], "3d-maps", Value::Syscfg("3dma")),
    set(&["product", "maps"], "navigation", Value::Syscfg("navi")),
    set(&["product", "haptics"], "closed-loop", Value::Integer(1)),
    set(
        &["product", "haptics"],
        "supports-3rd-party-haptics",
        Value::Integer(1),
    ),
    set(
        &["product", "usb-device"],
        "product-string",
        Value::String("iPhone Research Environment Virtual Machine"),
    ),
    set(
        &["product", "vphone600-gestalt-variants"],
        "compatible",
        Value::String("gestalt-variant-list"),
    ),
    set(VARIANT, "tag-3dim", Value::Integer(0)),
    set(VARIANT, "tag-3dma", Value::Integer(0)),
    set(VARIANT, "tag-WMac", Value::Integer(0)),
    set(VARIANT, "tag-ards", Value::Integer(2556)),
    set(VARIANT, "tag-arsf", Value::Integer(3)),
    set(VARIANT, "tag-assi", Value::Integer(1)),
    set(VARIANT, "tag-bumi", Value::Integer(1)),
    set(VARIANT, "tag-car2", Value::Integer(1)),
    set(VARIANT, "tag-codf", Value::String("iPhone17,3")),
    set(
        VARIANT,
        "tag-crid",
        Value::String("com.apple.dt.devicekit.chrome.phone11"),
    ),
    set(
        VARIANT,
        "tag-dcrd",
        Value::Bytes(&[0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]),
    ),
    set(VARIANT, "tag-dict", Value::Integer(1)),
    set(VARIANT, "tag-dimi", Value::Integer(1)),
    set(
        VARIANT,
        "tag-fbid",
        Value::String("A6AC96E7-C5D3-47A6-8967-A8B2D02F1C66"),
    ),
    set(
        VARIANT,
        "tag-fcof",
        Value::Bytes(&[
            0x61, 0x00, 0x01, 0x00, 0x92, 0x1c, 0x00, 0x00, 0xd8, 0x13, 0x00, 0x00, 0xe8, 0x03,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]),
    ),
    set(VARIANT, "tag-gvid", Value::Integer(134_369_303)),
    set(VARIANT, "tag-hmei", Value::Integer(1)),
    set(VARIANT, "tag-home", Value::Integer(2)),
    set(VARIANT, "tag-isnl", Value::Integer(144)),
    set(VARIANT, "tag-jppt", Value::String("D47")),
    set(VARIANT, "tag-ketp", Value::Integer(6144)),
    set(VARIANT, "tag-kmtp", Value::Integer(0x0D30)),
    set(VARIANT, "tag-larg", Value::Integer(0)),
    set(VARIANT, "tag-lore", Value::Integer(1)),
    set(VARIANT, "tag-mics", Value::Integer(1)),
    set(VARIANT, "tag-navi", Value::Integer(0)),
    set(VARIANT, "tag-odct", Value::Integer(1)),
    set(VARIANT, "tag-oled", Value::Integer(1)),
    set(
        VARIANT,
        "tag-prde",
        Value::String("iPhone 16 Research Device"),
    ),
    set(
        VARIANT,
        "tag-rcof",
        Value::Bytes(&[
            0xed, 0xa5, 0x00, 0x00, 0xb2, 0x56, 0x00, 0x00, 0x59, 0x08, 0x00, 0x00, 0xe8, 0x03,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]),
    ),
    set(VARIANT, "tag-rgen", Value::Empty),
    set(
        VARIANT,
        "tag-sblo",
        Value::Bytes(&[
            0x3a, 0xee, 0x09, 0x00, 0x5e, 0x87, 0x15, 0x00, 0xee, 0x97, 0x06, 0x00, 0x36, 0xb3,
            0x02, 0x00, 0x10, 0x27, 0x00, 0x00,
        ]),
    ),
    set(VARIANT, "tag-sige", Value::Integer(1)),
    set(VARIANT, "tag-thin", Value::Integer(1)),
    set(VARIANT, "tag-tprt", Value::String("iPhone17,3")),
    set(VARIANT, "tag-uiba", Value::Integer(0x64)),
    set(VARIANT, "tag-uipi", Value::Integer(1)),
    set(VARIANT, "tag-uire", Value::Integer(1)),
    set(VARIANT, "tag-uiwe", Value::Integer(0x64)),
    set(VARIANT, "tag-vana", Value::String("D47VM2025VRE")),
    set(
        VARIANT,
        "tag-vdbl",
        Value::Bytes(&[
            0x3a, 0xee, 0x09, 0x00, 0x5e, 0x87, 0x15, 0x00, 0x17, 0x2c, 0x08, 0x00, 0x80, 0xb5,
            0x01, 0x00, 0x10, 0x27, 0x00, 0x00,
        ]),
    ),
    set(VARIANT, "tag-vsgm", Value::Integer(1)),
    set(
        VARIANT,
        "tag-vubl",
        Value::Bytes(&[
            0x3a, 0xee, 0x09, 0x00, 0x5e, 0x87, 0x15, 0x00, 0x71, 0x01, 0x06, 0x00, 0x80, 0xb5,
            0x01, 0x00, 0x10, 0x27, 0x00, 0x00,
        ]),
    ),
    set(VARIANT, "tag-waco", Value::Integer(1)),
    set(
        VARIANT,
        "valid-tags",
        Value::Bytes(&[
            0x64, 0x69, 0x76, 0x67, 0x6f, 0x6c, 0x62, 0x73, 0x66, 0x6f, 0x63, 0x66, 0x66, 0x6f,
            0x63, 0x72, 0x64, 0x72, 0x63, 0x64, 0x67, 0x72, 0x61, 0x6c, 0x61, 0x62, 0x69, 0x75,
            0x65, 0x72, 0x69, 0x75, 0x69, 0x70, 0x69, 0x75, 0x76, 0x6f, 0x69, 0x75, 0x65, 0x67,
            0x69, 0x73, 0x69, 0x65, 0x6d, 0x68, 0x65, 0x72, 0x6f, 0x6c, 0x65, 0x77, 0x69, 0x75,
            0x69, 0x6d, 0x75, 0x62, 0x74, 0x63, 0x69, 0x64, 0x74, 0x63, 0x64, 0x6f, 0x69, 0x73,
            0x73, 0x61, 0x6e, 0x69, 0x68, 0x74, 0x64, 0x65, 0x6c, 0x6f, 0x65, 0x64, 0x72, 0x70,
            0x66, 0x73, 0x72, 0x61, 0x73, 0x64, 0x72, 0x61, 0x66, 0x64, 0x6f, 0x63, 0x61, 0x6e,
            0x61, 0x76, 0x65, 0x6d, 0x6f, 0x68, 0x6f, 0x63, 0x6f, 0x72, 0x73, 0x63, 0x69, 0x6d,
            0x69, 0x6d, 0x69, 0x64, 0x6c, 0x62, 0x75, 0x76, 0x6c, 0x62, 0x64, 0x76, 0x63, 0x61,
            0x4d, 0x57, 0x61, 0x6d, 0x64, 0x33, 0x6d, 0x69, 0x64, 0x33, 0x32, 0x72, 0x61, 0x63,
            0x6f, 0x63, 0x61, 0x77, 0x70, 0x74, 0x6d, 0x6b, 0x70, 0x74, 0x65, 0x6b, 0x74, 0x72,
            0x70, 0x74, 0x64, 0x69, 0x72, 0x63, 0x64, 0x69, 0x62, 0x66, 0x6e, 0x65, 0x67, 0x72,
            0x74, 0x70, 0x70, 0x6a, 0x69, 0x76, 0x61, 0x6e, 0x6c, 0x6e, 0x73, 0x69, 0x6d, 0x67,
            0x73, 0x76,
        ]),
    ),
];

/// Whether `root` is the research board's tree, by its root `target-type`.
pub fn is_research_board_tree(root: &Node) -> bool {
    root.property("target-type")
        .is_some_and(|property| property.text() == "VRESEARCH101")
}

/// What `convert_research_board` changed, for the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResearchBoardConversion {
    pub nodes_added: usize,
    pub properties_set: usize,
    pub properties_removed: usize,
}

/// Rewrites a research board tree as vphone600. Each added node gets a fresh `AAPL,phandle`
/// above the tree's highest; the existing ones stay, so every reference keeps its target.
pub fn convert_research_board(root: &mut Node) -> Result<ResearchBoardConversion, DeviceTreeError> {
    fn path(relative: &[&'static str]) -> Vec<&'static str> {
        let mut path = vec!["device-tree"];
        path.extend_from_slice(relative);
        path
    }

    let mut removed = 0;
    for (relative, name) in RESEARCH_BOARD_REMOVALS {
        let target = root.resolve_mut(&path(relative))?;
        let before = target.properties.len();
        target.properties.retain(|property| property.name != name);
        removed += before - target.properties.len();
    }

    let mut phandle = root.maximum_phandle();
    let mut added = 0;
    for spec in RESEARCH_BOARD_NODES {
        let parent = root.resolve_mut(&path(spec.parent))?;
        if parent
            .children
            .iter()
            .any(|child| child.name() == spec.name)
        {
            continue;
        }
        phandle += 1;
        let child = Node {
            properties: vec![
                Property::new("name", 0, Value::String(spec.name).encode()),
                Property::new("AAPL,phandle", 0, Value::Integer(phandle).encode()),
            ],
            children: Vec::new(),
        };
        // After its vphone600 sibling, or last when a release has none.
        let index = match spec.after {
            None => 0,
            Some(after) => parent
                .children
                .iter()
                .position(|sibling| sibling.name() == after)
                .map(|position| position + 1)
                .unwrap_or(parent.children.len()),
        };
        parent.children.insert(index, child);
        added += 1;
    }

    for spec in RESEARCH_BOARD_PROPERTIES {
        let target = root.resolve_mut(&path(spec.path))?;
        let value = spec.value.encode();
        let flags = match spec.value {
            Value::Syscfg(_) => PLACEHOLDER_FLAG,
            _ => 0,
        };
        match target.property_mut(spec.name) {
            Some(existing) => {
                existing.value = value;
                existing.flags = flags;
            }
            None => target
                .properties
                .push(Property::new(spec.name, flags, value)),
        }
    }

    Ok(ResearchBoardConversion {
        nodes_added: added,
        properties_set: RESEARCH_BOARD_PROPERTIES.len(),
        properties_removed: removed,
    })
}
