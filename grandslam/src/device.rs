use crate::bundle_information::BundleInformation;
use std::fmt;

/// A macOS version, as GrandSlam's `X-Mme-Client-Info` OS field asks for it
/// (`macOS;27.0.1;26A434`, via [`Display`](fmt::Display)).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct OperatingSystemInfo {
    /// The release version string, for example `27.0.1`.
    pub version: String,
    /// The build identifier, for example `26A434`.
    pub build: String,
}

impl OperatingSystemInfo {
    pub fn new(version: impl Into<String>, build: impl Into<String>) -> Self {
        OperatingSystemInfo {
            version: version.into(),
            build: build.into(),
        }
    }
}

impl fmt::Display for OperatingSystemInfo {
    /// GrandSlam's `X-Mme-Client-Info` OS field, for example `macOS;27.0.1;26A434`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "macOS;{};{}", self.version, self.build)
    }
}

/// The language and time zone the device tells GrandSlam it uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locale {
    /// The way GSA wants it (`X-Apple-Locale`, `loc`), with an underscore: `en_US`.
    pub language: String,
    /// An IANA time zone name, such as `Europe/Paris`.
    pub time_zone: String,
}

impl Default for Locale {
    fn default() -> Self {
        Locale {
            language: String::from("en_US"),
            time_zone: String::from("UTC"),
        }
    }
}

#[derive(Clone, Default)]
pub struct Device {
    pub model: String,
    pub operating_system: OperatingSystemInfo,
    pub uuid: String,
    pub locale: Locale,
}

impl Device {
    pub fn server_friendly_description(
        &self,
        authentication_framework: &BundleInformation,
        application_information: &BundleInformation,
    ) -> String {
        format!(
            "<{}> <{}> <{}/{} ({}/{})>",
            self.model,
            self.operating_system,
            authentication_framework.bundle_identifier,
            authentication_framework.bundle_version,
            application_information.bundle_identifier,
            application_information.bundle_version,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle_information::{AKD_BUNDLE_INFORMATION, AUTH_KIT_BUNDLE_INFORMATION};

    #[test]
    fn the_operating_system_formats_as_the_client_info_field() {
        assert_eq!(
            OperatingSystemInfo::new("27.0.1", "26A434").to_string(),
            "macOS;27.0.1;26A434"
        );
    }

    #[test]
    fn the_description_names_the_framework_and_the_application() {
        let device = Device {
            model: "Mac17,16".to_string(),
            operating_system: OperatingSystemInfo::new("27.0.1", "26A434"),
            ..Default::default()
        };
        assert_eq!(
            device
                .server_friendly_description(&AUTH_KIT_BUNDLE_INFORMATION, &AKD_BUNDLE_INFORMATION),
            "<Mac17,16> <macOS;27.0.1;26A434> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }
}
