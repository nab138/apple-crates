use super::*;
use crate::context::Gate;
use crate::oracle::{OracleDiff, load_records, oracle_directory};
use std::collections::BTreeMap;
use std::path::Path;

fn named(name: &str) -> Node {
    Node {
        properties: vec![Property::new(
            "name",
            0,
            encode_fixed_string(name, name.len() + 1),
        )],
        children: Vec::new(),
    }
}

fn with(mut node: Node, name: &str, flags: u16, value: &[u8]) -> Node {
    node.properties
        .push(Property::new(name, flags, value.to_vec()));
    node
}

/// A small vphone600-shaped tree: enough for the base patches and the node additions.
fn virtual_tree() -> Node {
    let placeholder = |key: &str| encode_fixed_string(&format!("syscfg/{key}"), 12);
    let mut root = named("device-tree");
    root = with(root, "model", 0, b"iPhone99,11\0");
    root = with(
        root,
        "compatible",
        0,
        b"VPHONE600AP\0iPhone99,11\0AppleVirtualPlatformARM\0",
    );
    root = with(
        root,
        "serial-number",
        PLACEHOLDER_FLAG,
        &placeholder("SrNm/"),
    );
    let buttons = with(
        named("buttons"),
        "home-button-type",
        PLACEHOLDER_FLAG,
        b"sysc",
    );
    let mut product = named("product");
    for name in [
        "artwork-device-subtype",
        "island-notch-location",
        "watch-companion",
    ] {
        product = with(product, name, PLACEHOLDER_FLAG, &placeholder("xxxx"));
    }
    product
        .children
        .push(with(named("haptics"), "closed-loop", 0, &[1, 0, 0, 0]));
    product.children.push(named("display0"));
    product.children.push(named("display1"));
    root.children = vec![buttons, product, named("arm-io")];
    root
}

fn patcher(context: &Context, role: TreeRole) -> DeviceTreePatcher<'_> {
    DeviceTreePatcher {
        context,
        include_identity_patches: false,
        device: GuestDevice::iphone17_3(),
        role,
        source_tree: None,
        converts_research_board: true,
    }
}

#[test]
fn patches_a_shared_tree() {
    let context = Context::unrestricted();
    let payload = virtual_tree().serialize().unwrap();
    let patched = patcher(&context, TreeRole::Shared).patch(&payload).unwrap();
    let ids: Vec<&str> = patched
        .records
        .iter()
        .map(|record| record.patch_id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "devicetree-cfw-serial_number",
            "devicetree-cfw-home_button_type",
            "devicetree-cfw-artwork_device_subtype",
            "devicetree-cfw-island_notch_location",
            VIRTUAL_USB_DRIVERKIT_PATCH,
            WATCH_COMPANION_PATCH,
            HAPTICS_PATCH,
            DISPLAY_NODES_PATCH,
        ]
    );
    let serial = &patched.records[0];
    assert_eq!(
        &payload[serial.file_offset..serial.file_offset + 12],
        serial.original_bytes
    );
    assert_eq!(serial.patched_bytes, b"vphone-1337\0");
    let root = Node::parse(&patched.data).unwrap();
    let product = root.child("product").unwrap();
    assert!(product.child("haptics").is_none());
    assert!(product.child("display0").is_some());
    assert!(product.child("display1").is_none());
    assert_eq!(
        product.property("supports-driverkit").unwrap().value,
        [1, 0, 0, 0]
    );
    assert!(!root.property("serial-number").unwrap().is_placeholder());
}

#[test]
fn a_restore_tree_has_no_driverkit_and_an_off_patch_changes_nothing() {
    let gate = Gate::plan(
        [
            "devicetree-cfw-serial_number".to_string(),
            "devicetree-cfw-home_button_type".to_string(),
            "devicetree-cfw-artwork_device_subtype".to_string(),
            "devicetree-cfw-island_notch_location".to_string(),
            VIRTUAL_USB_DRIVERKIT_PATCH.to_string(),
            WATCH_COMPANION_PATCH.to_string(),
            HAPTICS_PATCH.to_string(),
            DISPLAY_NODES_PATCH.to_string(),
            MICROPHONE_ARRAY_PATCH.to_string(),
        ],
        Vec::new(),
    );
    let context = Context {
        gate,
        ..Context::unrestricted()
    };
    let payload = virtual_tree().serialize().unwrap();
    let patched = patcher(&context, TreeRole::Restore)
        .patch(&payload)
        .unwrap();
    assert!(patched.records.is_empty());
    assert_eq!(patched.data, payload);
}

#[test]
fn node_additions_are_added_once() {
    let context = Context::unrestricted();
    let mut tree = virtual_tree();
    tree.children[1].children.push(named("camera"));
    let payload = tree.serialize().unwrap();
    let identity = DeviceTreePatcher {
        include_identity_patches: true,
        ..patcher(&context, TreeRole::Shared)
    };
    // The identity patches need properties this small tree lacks.
    assert!(identity.patch(&payload).is_err());
    let mut root = tree.clone();
    let mut records = Vec::new();
    for addition in experimental_node_additions() {
        identity
            .apply_node_addition(&mut root, &addition, &mut records)
            .unwrap();
    }
    assert!(
        !records
            .iter()
            .any(|record| record.patch_id == "devicetree-cfw-product_camera_node")
    );
    let smc = root
        .resolve(&[
            "device-tree",
            "arm-io",
            "smc",
            "iop-smc-nub",
            "smc-ext-charger",
        ])
        .unwrap();
    assert_eq!(
        smc.property("camera-driver").unwrap().value,
        b"AppleH16CamIn\0"
    );
}

#[test]
fn a_foldable_guest_keeps_its_panels() {
    let mut root = with(virtual_tree(), "target-sub-type", 0, b"V68VM2025\0");
    assert_eq!(remove_secondary_displays(&mut root).unwrap(), None);
    let mut root = virtual_tree();
    let display1 = root.children[1].children[2].serialize().unwrap();
    assert_eq!(
        remove_secondary_displays(&mut root).unwrap(),
        Some(display1)
    );
}

#[test]
fn driverkit_needs_a_virtual_phone() {
    let mut root = virtual_tree();
    let change = enable_virtual_usb_driverkit(&mut root).unwrap().unwrap();
    assert_eq!((change.before, change.delta), (None, 40));
    assert_eq!(enable_virtual_usb_driverkit(&mut root).unwrap(), None);
    root.property_mut("model").unwrap().value = b"ComputeModule14,2\0".to_vec();
    assert!(matches!(
        enable_virtual_usb_driverkit(&mut root),
        Err(DeviceTreeError::NotVirtualPhone)
    ));
}

// vvv Oracle: vphone-cli 2.17.1's fw patch over Apple's own trees vvv

/// The payload of an IM4P, decompressed: `SEQUENCE { "IM4P", type, description, OCTET STRING }`.
fn im4p_payload(image: &[u8]) -> Vec<u8> {
    fn element(bytes: &[u8], offset: usize) -> (u8, usize, usize) {
        let tag = bytes[offset];
        let first = bytes[offset + 1];
        if first & 0x80 == 0 {
            return (tag, offset + 2, offset + 2 + usize::from(first));
        }
        let count = usize::from(first & 0x7f);
        let length = bytes[offset + 2..offset + 2 + count]
            .iter()
            .fold(0usize, |length, byte| length << 8 | usize::from(*byte));
        (tag, offset + 2 + count, offset + 2 + count + length)
    }
    let (_, mut cursor, _) = element(image, 0);
    for _ in 0..3 {
        cursor = element(image, cursor).2;
    }
    let (tag, start, end) = element(image, cursor);
    assert_eq!(tag, 0x04, "the IM4P's payload");
    let payload = &image[start..end];
    match payload.starts_with(b"bvx") {
        true => {
            let mut decoded = Vec::new();
            lzfse_rust::decode_bytes(payload, &mut decoded).unwrap();
            decoded
        }
        false => payload.to_vec(),
    }
}

/// The standard preset's gate, from `fw patches --json`.
fn standard_gate(oracle: &Path) -> Gate {
    let catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(oracle.join("catalog.json")).unwrap()).unwrap();
    let patches = catalog["patches"].as_array().unwrap();
    let identifier = |patch: &serde_json::Value| patch["identifier"].as_str().unwrap().to_string();
    Gate::plan(
        patches.iter().map(identifier),
        patches
            .iter()
            .filter(|patch| patch["enabled"].as_bool() == Some(true))
            .map(identifier),
    )
}

fn compare_in_order(expected: &[PatchRecord], actual: &[PatchRecord]) -> Vec<String> {
    let mut problems = Vec::new();
    if expected.len() != actual.len() {
        problems.push(format!(
            "{} records, expected {}",
            actual.len(),
            expected.len()
        ));
    }
    for (index, (want, have)) in expected.iter().zip(actual).enumerate() {
        if want.patch_id != have.patch_id
            || want.file_offset != have.file_offset
            || want.original_bytes != have.original_bytes
            || want.patched_bytes != have.patched_bytes
            || want.patch_description != have.patch_description
        {
            problems.push(format!(
                "record {index}: expected {} @ {:#x} {:?}, got {} @ {:#x} {:?}",
                want.patch_id,
                want.file_offset,
                want.patch_description,
                have.patch_id,
                have.file_offset,
                have.patch_description
            ));
        }
    }
    problems
}

#[test]
fn matches_vphone_cli_on_iphone17_3() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE is not set: skipping the device tree oracle");
            return;
        }
    };
    let all_flash = oracle.join("pristine/Firmware/all_flash");
    let patched_flash = oracle.join("vm/iPhone17,3_26.6.2_23G90_Restore/Firmware/all_flash");
    let read = |path: &Path| im4p_payload(&std::fs::read(path).unwrap());
    let expected: Vec<PatchRecord> = load_records(&oracle.join("records-standard-26.6.2.json"))
        .unwrap()
        .into_iter()
        .filter(|record| record.component == COMPONENT)
        .collect();
    let context = Context {
        gate: standard_gate(&oracle),
        ..Context::unrestricted()
    };
    let board = read(&all_flash.join("DeviceTree.d47ap.im4p"));
    // `fw patch` gives both trees the identity set (variant jb); the gate turns `-exp-` off.
    let restore = DeviceTreePatcher {
        include_identity_patches: true,
        ..patcher(&context, TreeRole::Restore)
    };
    let installed = DeviceTreePatcher {
        include_identity_patches: true,
        source_tree: Some(&board),
        ..patcher(&context, TreeRole::Installed)
    };
    let restore_tree = restore
        .patch(&read(&all_flash.join("DeviceTree.vphone600ap.im4p")))
        .unwrap();
    let installed_tree = installed
        .patch(&read(&all_flash.join("DeviceTree.vphone600ap.guest.im4p")))
        .unwrap();

    let ours: Vec<PatchRecord> = restore_tree
        .records
        .iter()
        .chain(&installed_tree.records)
        .cloned()
        .collect();
    let diff = OracleDiff::compare(&expected, &ours);
    eprintln!("devicetree oracle: {}", diff.report());
    let problems = compare_in_order(&expected, &ours);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        restore_tree.data == read(&patched_flash.join("DeviceTree.vphone600ap.im4p")),
        "the restore tree differs from vphone-cli's"
    );
    assert!(
        installed_tree.data == read(&patched_flash.join("DeviceTree.vphone600ap.guest.im4p")),
        "the installed tree differs from vphone-cli's"
    );
}

/// Every property of a tree by path, for comparing trees whose property order differs.
fn properties_by_path(node: &Node, path: &str, out: &mut BTreeMap<String, (u16, Vec<u8>)>) {
    let path = format!("{path}/{}", node.name());
    // The two trees number their nodes differently, so phandles and the references to them
    // cannot match; nor can the build stamp.
    let compared = |property: &&Property| {
        !matches!(
            property.name.as_str(),
            "AAPL,phandle"
                | "interrupt-parent"
                | "device-interrupt-parent"
                | "serial-device"
                | "time-stamp"
        )
    };
    for property in node.properties.iter().filter(compared) {
        out.insert(
            format!("{path}:{}", property.name),
            (property.flags, property.value.clone()),
        );
    }
    for child in &node.children {
        properties_by_path(child, &path, out);
    }
}

#[test]
fn converts_the_research_board_into_vphone600() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => {
            eprintln!("FIRMWARE_PATCH_ORACLE is not set: skipping the research board conversion");
            return;
        }
    };
    let all_flash = oracle.join("vm/iPhone17,3_26.6.2_23G90_Restore/Firmware/all_flash");
    let research = all_flash.join("DeviceTree.vresearch101ap.im4p");
    let vphone600 = oracle.join("pristine/Firmware/all_flash/DeviceTree.vphone600ap.im4p");
    let mut converted = Node::parse(&im4p_payload(&std::fs::read(research).unwrap())).unwrap();
    assert!(is_research_board_tree(&converted));
    convert_research_board(&mut converted).unwrap();
    let reference = Node::parse(&im4p_payload(&std::fs::read(vphone600).unwrap())).unwrap();

    let (mut ours, mut apple) = (BTreeMap::new(), BTreeMap::new());
    properties_by_path(&converted, "", &mut ours);
    properties_by_path(&reference, "", &mut apple);
    // Upstream checked the 26.1 and 26.4 betas: equal but for the build stamp and property order.
    let differing: Vec<&String> = apple
        .keys()
        .chain(ours.keys().filter(|key| !apple.contains_key(*key)))
        .filter(|key| ours.get(*key) != apple.get(*key))
        .collect();
    assert!(
        differing.is_empty(),
        "the converted tree differs from vphone600 at: {differing:?}"
    );
}

#[test]
fn patches_a_research_board_tree() {
    let oracle = match oracle_directory() {
        Some(oracle) => oracle,
        None => return,
    };
    let research = oracle.join(
        "vm/iPhone17,3_26.6.2_23G90_Restore/Firmware/all_flash/DeviceTree.vresearch101ap.im4p",
    );
    let context = Context::unrestricted();
    let patched = DeviceTreePatcher {
        include_identity_patches: true,
        ..patcher(&context, TreeRole::Shared)
    }
    .patch(&im4p_payload(&std::fs::read(research).unwrap()))
    .unwrap();
    assert_eq!(patched.records[0].patch_id, RESEARCH_BOARD_CONVERSION_PATCH);
    let root = Node::parse(&patched.data).unwrap();
    assert_eq!(root.property("model").unwrap().text(), "iPhone99,11");
    assert!(root.resolve(&["device-tree", "product", "camera"]).is_ok());
}
