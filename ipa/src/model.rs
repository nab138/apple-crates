use crate::info::{app_groups, apply_info_metadata, info_metadata, info_xml, parse_plist};
use crate::signing::{validate_executable_name, validate_metadata};
use crate::{Error, tweak};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeviceFamily {
    IPhone,
    IPad,
    AppleTV,
    AppleWatch,
    Mac,
}

impl DeviceFamily {
    pub const ALL: [DeviceFamily; 5] = [
        DeviceFamily::IPhone,
        DeviceFamily::IPad,
        DeviceFamily::AppleTV,
        DeviceFamily::AppleWatch,
        DeviceFamily::Mac,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DeviceFamily::IPhone => "iPhone",
            DeviceFamily::IPad => "iPad",
            DeviceFamily::AppleTV => "Apple TV",
            DeviceFamily::AppleWatch => "Apple Watch",
            DeviceFamily::Mac => "Mac",
        }
    }

    pub(crate) fn id(self) -> i64 {
        match self {
            DeviceFamily::IPhone => 1,
            DeviceFamily::IPad => 2,
            DeviceFamily::AppleTV => 3,
            DeviceFamily::AppleWatch => 4,
            DeviceFamily::Mac => 6,
        }
    }

    pub(crate) fn from_id(id: u64) -> Option<DeviceFamily> {
        DeviceFamily::ALL
            .into_iter()
            .find(|family| family.id() as u64 == id)
    }

    /// Parse a list such as "iPhone, iPad", as stored in settings.
    pub fn parse_list(value: &str) -> Vec<DeviceFamily> {
        let mut families: Vec<DeviceFamily> = value
            .split(',')
            .filter_map(|label| {
                DeviceFamily::ALL
                    .into_iter()
                    .find(|family| family.label().eq_ignore_ascii_case(label.trim()))
            })
            .collect();
        families.sort();
        families.dedup();
        families
    }

    pub fn display_list(families: &[DeviceFamily]) -> String {
        if families.is_empty() {
            String::from("Unspecified")
        } else {
            families
                .iter()
                .map(|family| family.label())
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub name: String,
    pub bundle_id: String,
    pub version: String,
    pub build: String,
    pub executable: String,
    pub minimum_os: String,
    pub device_families: Vec<DeviceFamily>,
}

/// The editable text fields of the app's Info.plist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    BundleID,
    Version,
    Build,
    Executable,
    MinimumOS,
}

impl Field {
    pub const ALL: [Field; 6] = [
        Field::Name,
        Field::BundleID,
        Field::Version,
        Field::Build,
        Field::Executable,
        Field::MinimumOS,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Field::Name => "Name",
            Field::BundleID => "Bundle ID",
            Field::Version => "Version",
            Field::Build => "Build",
            Field::Executable => "Executable",
            Field::MinimumOS => "Minimum OS",
        }
    }

    pub fn get(self, metadata: &Metadata) -> &str {
        match self {
            Field::Name => &metadata.name,
            Field::BundleID => &metadata.bundle_id,
            Field::Version => &metadata.version,
            Field::Build => &metadata.build,
            Field::Executable => &metadata.executable,
            Field::MinimumOS => &metadata.minimum_os,
        }
    }

    fn slot(self, overrides: &mut Overrides) -> &mut Option<String> {
        match self {
            Field::Name => &mut overrides.name,
            Field::BundleID => &mut overrides.bundle_id,
            Field::Version => &mut overrides.version,
            Field::Build => &mut overrides.build,
            Field::Executable => &mut overrides.executable,
            Field::MinimumOS => &mut overrides.minimum_os,
        }
    }

    fn value_mut(self, metadata: &mut Metadata) -> &mut String {
        match self {
            Field::Name => &mut metadata.name,
            Field::BundleID => &mut metadata.bundle_id,
            Field::Version => &mut metadata.version,
            Field::Build => &mut metadata.build,
            Field::Executable => &mut metadata.executable,
            Field::MinimumOS => &mut metadata.minimum_os,
        }
    }
}

/// Changes applied when signing. Field names match earlier settings files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Overrides {
    pub name: Option<String>,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub executable: Option<String>,
    pub minimum_os: Option<String>,
    pub supported_devices: Option<String>,
    #[serde(serialize_with = "utf8_path")]
    pub icon_path: Option<PathBuf>,
    pub strip_extensions: bool,
    /// Original bundle identifiers of extensions removed individually.
    pub removed_extensions: Vec<String>,
    /// A lossless plist snapshot of the user’s edited main-app entitlements.
    pub entitlements_xml: Option<String>,
    /// The selected replacement main-app Info.plist, stored independently of its file.
    pub info_plist_xml: Option<String>,
    /// Tweaks to inject, in order.
    pub tweaks: Vec<TweakChoice>,
    /// Changes to tweaks the IPA already has; the others are kept as they are.
    pub included_tweaks: Vec<IncludedTweakChoice>,
}

/// A change to a tweak the IPA already has, by its file in Frameworks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludedTweakChoice {
    pub file: String,
    #[serde(default)]
    pub removed: bool,
    /// Loaded weakly, so the app still launches without it.
    #[serde(default)]
    pub weak: bool,
}

/// A tweak chosen for the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TweakChoice {
    pub path: PathBuf,
    /// Linked so that the app still launches without it.
    #[serde(default)]
    pub weak: bool,
}

impl Overrides {
    /// Whether `tweak` is removed, and whether it is loaded weakly.
    pub fn included_tweak(&self, tweak: &tweak::IncludedTweak) -> (bool, bool) {
        match self
            .included_tweaks
            .iter()
            .find(|choice| choice.file == tweak.file)
        {
            Some(choice) => (choice.removed, choice.weak),
            None => (false, tweak.load.kind == macho::DependencyKind::Weak),
        }
    }

    /// Remember a change to `tweak`, or forget it when it matches the IPA.
    pub fn set_included_tweak(&mut self, tweak: &tweak::IncludedTweak, removed: bool, weak: bool) {
        self.included_tweaks
            .retain(|choice| choice.file != tweak.file);
        if removed || weak != (tweak.load.kind == macho::DependencyKind::Weak) {
            self.included_tweaks.push(IncludedTweakChoice {
                file: tweak.file.clone(),
                removed,
                weak,
            });
        }
    }

    pub fn set_info_plist(&mut self, info: Dictionary, original: &Metadata) -> Result<(), Error> {
        let metadata = info_metadata(&info)?;
        validate_metadata(&metadata)?;
        validate_executable_name(&metadata.executable)?;
        let xml = info_xml(info)?;
        for field in Field::ALL {
            self.set(field, field.get(&metadata).to_string(), original);
        }
        self.set_device_families(metadata.device_families, original);
        self.info_plist_xml = Some(xml);
        Ok(())
    }

    pub fn restore_info_plist(&mut self) {
        self.info_plist_xml = None;
        for field in Field::ALL {
            self.clear(field);
        }
        self.supported_devices = None;
    }

    pub fn removes_extension(&self, bundle_id: &str) -> bool {
        self.strip_extensions || self.removed_extensions.iter().any(|id| id == bundle_id)
    }

    pub fn get(&self, field: Field) -> Option<&String> {
        match field {
            Field::Name => self.name.as_ref(),
            Field::BundleID => self.bundle_id.as_ref(),
            Field::Version => self.version.as_ref(),
            Field::Build => self.build.as_ref(),
            Field::Executable => self.executable.as_ref(),
            Field::MinimumOS => self.minimum_os.as_ref(),
        }
    }

    /// Override `field`, or clear the override when `value` is the original.
    pub fn set(&mut self, field: Field, value: String, original: &Metadata) {
        *field.slot(self) = (value != field.get(original)).then_some(value);
    }

    pub fn clear(&mut self, field: Field) {
        *field.slot(self) = None;
    }

    pub fn set_device_families(&mut self, families: Vec<DeviceFamily>, original: &Metadata) {
        self.supported_devices =
            (families != original.device_families).then(|| DeviceFamily::display_list(&families));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    App,
    Extension,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedBundle {
    /// Path relative to the main app bundle.
    pub path: PathBuf,
    pub name: String,
    pub bundle_id: String,
    pub kind: BundleKind,
    pub app_groups: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementsSource {
    /// The provisioning profile the IPA was signed with.
    Profile,
    /// The code signature of the main executable.
    Executable,
}

#[derive(Debug, Clone)]
pub struct Entitlements {
    pub source: EntitlementsSource,
    pub values: Dictionary,
}

impl Entitlements {
    /// Desired values for the selected team; the profile still determines what can be signed.
    pub fn for_team(&self, team_id: &str) -> Dictionary {
        const TEAM: &str = "com.apple.developer.team-identifier";
        let original = self.values.get(TEAM).and_then(Value::as_string);
        fn replace(value: &mut Value, original: &str, team_id: &str) {
            match value {
                Value::String(text) => *text = text.replace(original, team_id),
                Value::Array(values) => values
                    .iter_mut()
                    .for_each(|value| replace(value, original, team_id)),
                Value::Dictionary(values) => values
                    .values_mut()
                    .for_each(|value| replace(value, original, team_id)),
                _ => {}
            }
        }
        let mut values = self.values.clone();
        if let Some(original) = original.filter(|id| !id.is_empty()) {
            for value in values.values_mut() {
                replace(value, original, team_id);
            }
        }
        values
    }
}

#[derive(Debug, Clone)]
pub struct App {
    pub path: PathBuf,
    pub size: u64,
    pub metadata: Metadata,
    pub info: Dictionary,
    pub nested_bundles: Vec<NestedBundle>,
    /// The app icon as a PNG that image decoders read, for display.
    pub icon: Option<Vec<u8>>,
    pub entitlements: Option<Entitlements>,
    /// The names directly in the app's Frameworks folder, such as `Kit.framework`.
    pub frameworks: Vec<String>,
    /// Tweaks injected before, which signing can remove or load differently.
    pub included_tweaks: Vec<tweak::IncludedTweak>,
}

impl App {
    /// The selected source dictionary with the app editor's current fields applied.
    pub fn info_plist(&self, overrides: &Overrides) -> Result<Dictionary, Error> {
        let mut info = match &overrides.info_plist_xml {
            Some(xml) => parse_plist(xml.as_bytes(), "replacement Info.plist")?,
            None => self.info.clone(),
        };
        apply_info_metadata(&mut info, &self.metadata(overrides));
        Ok(info)
    }

    /// The metadata with `overrides` applied.
    pub fn metadata(&self, overrides: &Overrides) -> Metadata {
        let mut metadata = self.metadata.clone();
        for field in Field::ALL {
            if let Some(value) = overrides.get(field) {
                *field.value_mut(&mut metadata) = value.clone();
            }
        }
        if let Some(families) = &overrides.supported_devices {
            metadata.device_families = DeviceFamily::parse_list(families);
        }
        metadata
    }

    pub fn extension_count(&self) -> usize {
        self.nested_bundles
            .iter()
            .filter(|bundle| bundle.kind == BundleKind::Extension)
            .count()
    }

    /// The nested bundles that remain after signing.
    pub fn signed_bundles<'a>(
        &'a self,
        overrides: &'a Overrides,
    ) -> impl Iterator<Item = &'a NestedBundle> {
        self.nested_bundles.iter().filter(move |bundle| {
            !self.nested_bundles.iter().any(|extension| {
                extension.kind == BundleKind::Extension
                    && overrides.removes_extension(&extension.bundle_id)
                    && bundle.path.starts_with(&extension.path)
            })
        })
    }

    /// The app groups the main app was built with.
    pub fn app_groups(&self) -> Vec<String> {
        self.entitlements
            .as_ref()
            .map(|entitlements| app_groups(&entitlements.values))
            .unwrap_or_default()
    }
}

/// Serialises a path as a string, and an absent or non-UTF-8 path as nothing.
pub fn utf8_path<S: serde::Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::Serialize as _;
    path.as_deref()
        .and_then(std::path::Path::to_str)
        .serialize(serializer)
}
