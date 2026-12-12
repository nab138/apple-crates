use crate::info::{app_groups, apply_info_metadata, device_families, parse_plist};
use crate::read::{is_app_info_plist, nested_bundle_kind, profile_entitlements};
use crate::*;
use plist::{Dictionary, Value};
use std::fs;

fn metadata() -> Metadata {
    Metadata {
        name: "App".to_string(),
        bundle_id: "com.example.app".to_string(),
        version: "2.0".to_string(),
        build: "42".to_string(),
        executable: "App".to_string(),
        minimum_os: "16.0".to_string(),
        device_families: vec![DeviceFamily::IPhone, DeviceFamily::IPad],
    }
}

fn test_info() -> Dictionary {
    let mut info = Dictionary::new();
    apply_info_metadata(&mut info, &metadata());
    info
}

#[test]
fn replacement_plists_update_fields_preserve_custom_values_and_persist() {
    let app = App {
        path: "App.ipa".into(),
        size: 0,
        metadata: metadata(),
        info: test_info(),
        frameworks: Vec::new(),
        included_tweaks: Vec::new(),
        nested_bundles: vec![],
        icon: None,
        entitlements: None,
    };
    let mut replacement = test_info();
    replacement.insert(
        "CFBundleIdentifier".into(),
        Value::from("com.example.replacement"),
    );
    replacement.insert("CFBundleExecutable".into(), Value::from("Replacement"));
    replacement.insert(
        "CustomKey".into(),
        Value::Array(vec![Value::Boolean(true), Value::Integer(42.into())]),
    );
    let mut overrides = Overrides::default();
    overrides
        .set_info_plist(replacement.clone(), &app.metadata)
        .unwrap();
    assert_eq!(
        app.metadata(&overrides).bundle_id,
        "com.example.replacement"
    );
    assert_eq!(app.metadata(&overrides).executable, "Replacement");
    let stored = toml::to_string(&overrides).unwrap();
    let mut restored: Overrides = toml::from_str(&stored).unwrap();
    assert_eq!(app.info_plist(&restored).unwrap(), replacement);
    restored.restore_info_plist();
    assert_eq!(app.info_plist(&restored).unwrap(), app.info);
}

#[test]
fn replacement_plists_accept_xml_and_binary_dictionaries() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("Info.plist");
    let info = test_info();
    Value::Dictionary(info.clone())
        .to_file_binary(&path)
        .unwrap();
    assert_eq!(read_info_plist(&path).unwrap(), info);
    fs::write(&path, info_xml(info.clone()).unwrap()).unwrap();
    assert_eq!(read_info_plist(&path).unwrap(), info);
    let file = fs::File::create(&path).unwrap();
    file.set_len(MAX_METADATA_SIZE + 1).unwrap();
    assert!(matches!(read_info_plist(&path), Err(Error::TooLarge(_))));
}

#[test]
fn invalid_replacements_do_not_change_existing_overrides() {
    let mut overrides = Overrides {
        name: Some("Keep this".into()),
        ..Overrides::default()
    };
    assert!(
        overrides
            .set_info_plist(Dictionary::new(), &metadata())
            .is_err()
    );
    let mut unsafe_info = test_info();
    unsafe_info.insert("CFBundleExecutable".into(), Value::from("../Escape"));
    assert!(matches!(
        overrides.set_info_plist(unsafe_info, &metadata()),
        Err(Error::ExecutablePath(_))
    ));
    assert_eq!(overrides.name.as_deref(), Some("Keep this"));
    assert!(overrides.info_plist_xml.is_none());
}

#[test]
fn info_plist_paths_require_a_root_app() {
    assert!(is_app_info_plist("Payload/App.app/Info.plist"));
    assert!(!is_app_info_plist("Payload/Nested/App.app/Info.plist"));
    assert!(!is_app_info_plist("App.app/Info.plist"));
    assert!(!is_app_info_plist("Payload/App.app/Other.plist"));
}

#[test]
fn nested_bundles_include_extensions_and_apps() {
    let root = "Payload/App.app/";
    assert_eq!(
        nested_bundle_kind("Payload/App.app/PlugIns/Widget.appex/Info.plist", root),
        Some(BundleKind::Extension)
    );
    assert_eq!(
        nested_bundle_kind("Payload/App.app/Watch/WatchApp.app/Info.plist", root),
        Some(BundleKind::App)
    );
    assert_eq!(
        nested_bundle_kind("Payload/App.app/Frameworks/A.framework/Info.plist", root),
        None
    );
    assert_eq!(nested_bundle_kind("Payload/App.app/Info.plist", root), None);
}

#[test]
fn overrides_apply_and_reset_to_the_original() {
    let original = metadata();
    let app = App {
        path: "/tmp/App.ipa".into(),
        size: 0,
        metadata: original.clone(),
        info: Dictionary::new(),
        frameworks: Vec::new(),
        included_tweaks: Vec::new(),
        nested_bundles: Vec::new(),
        icon: None,
        entitlements: None,
    };
    let mut overrides = Overrides::default();
    overrides.set(Field::Name, "Renamed".to_string(), &original);
    overrides.set_device_families(vec![DeviceFamily::IPad], &original);
    let effective = app.metadata(&overrides);
    assert_eq!(effective.name, "Renamed");
    assert_eq!(effective.device_families, [DeviceFamily::IPad]);

    overrides.set(Field::Name, original.name.clone(), &original);
    overrides.set_device_families(original.device_families.clone(), &original);
    assert_eq!(overrides.get(Field::Name), None);
    assert_eq!(overrides.supported_devices, None);
}

#[test]
fn device_family_lists_round_trip() {
    let families = DeviceFamily::parse_list("iPad, iphone, Unknown, iPad");
    assert_eq!(families, [DeviceFamily::IPhone, DeviceFamily::IPad]);
    assert_eq!(DeviceFamily::display_list(&families), "iPhone, iPad");
}

#[test]
fn device_families_are_normalized() {
    let mut info = Dictionary::new();
    info.insert(
        "UIDeviceFamily".to_string(),
        Value::Array([2, 1, 2, 99].map(|id| Value::Integer(id.into())).into()),
    );
    assert_eq!(
        device_families(&info),
        [DeviceFamily::IPhone, DeviceFamily::IPad]
    );
}

#[test]
fn deeply_nested_plists_are_refused_before_parsing() {
    let nested = |depth: usize| {
        let mut value = Value::from("leaf");
        for _ in 0..depth {
            value = Value::Array(vec![value]);
        }
        let mut info = Dictionary::new();
        info.insert(String::from("key"), value);
        info
    };
    for depth in [MAX_PLIST_DEPTH - 1, MAX_PLIST_DEPTH] {
        let mut binary = Vec::new();
        Value::Dictionary(nested(depth))
            .to_writer_binary(&mut binary)
            .unwrap();
        let mut xml = Vec::new();
        Value::Dictionary(nested(depth))
            .to_writer_xml(&mut xml)
            .unwrap();
        for bytes in [binary, xml] {
            let parsed = parse_plist(&bytes, "Info.plist");
            // The outer dictionary takes one level.
            assert_eq!(
                matches!(parsed, Err(Error::PlistDepth(_))),
                depth == MAX_PLIST_DEPTH
            );
        }
    }
    let xml = format!(
        "<plist><dict><key>k</key>{}</dict></plist>",
        "<array>".repeat(100_000)
    );
    assert!(matches!(
        parse_plist(xml.as_bytes(), "Info.plist"),
        Err(Error::PlistDepth(_))
    ));
}

#[test]
fn team_replacement_reaches_nested_entitlement_values() {
    let values = Dictionary::from_iter([
        (
            "com.apple.developer.team-identifier",
            Value::from("OLDTEAM"),
        ),
        ("application-identifier", Value::from("OLDTEAM.com.example")),
        (
            "nested",
            Value::Dictionary(Dictionary::from_iter([(
                "groups",
                Value::Array(vec![
                    Value::from("group.OLDTEAM.example"),
                    Value::Boolean(true),
                ]),
            )])),
        ),
        ("unrelated", Value::from("com.example")),
    ]);
    let entitlements = Entitlements {
        source: EntitlementsSource::Executable,
        values,
    };
    let updated = entitlements.for_team("NEWTEAM");
    assert_eq!(
        updated["com.apple.developer.team-identifier"].as_string(),
        Some("NEWTEAM")
    );
    assert_eq!(
        updated["application-identifier"].as_string(),
        Some("NEWTEAM.com.example")
    );
    assert_eq!(
        updated["nested"].as_dictionary().unwrap()["groups"]
            .as_array()
            .unwrap(),
        &vec![Value::from("group.NEWTEAM.example"), Value::Boolean(true)]
    );
    assert_eq!(updated["unrelated"], entitlements.values["unrelated"]);
    assert_eq!(
        entitlements.values["com.apple.developer.team-identifier"].as_string(),
        Some("OLDTEAM")
    );
}

#[test]
fn profile_entitlements_are_found_inside_the_envelope() {
    let mut profile = b"\x30\x82binary prefix".to_vec();
    profile.extend_from_slice(
        br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Entitlements</key><dict>
<key>com.apple.security.application-groups</key><array><string>group.com.example</string></array>
</dict></dict></plist>"#,
    );
    profile.extend_from_slice(b"\x00signature");
    let entitlements = profile_entitlements(&profile).unwrap();
    assert_eq!(app_groups(&entitlements), ["group.com.example"]);
}
