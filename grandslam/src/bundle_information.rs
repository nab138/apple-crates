#[derive(Debug, Clone, Copy)]
pub struct BundleInformation {
    pub bundle_name: &'static str,
    pub bundle_identifier: &'static str,
    pub bundle_version: &'static str,
}

/// AuthKit from macOS 15.6.1
pub const AUTH_KIT_BUNDLE_INFORMATION: BundleInformation = BundleInformation {
    bundle_name: "AuthKit",
    bundle_identifier: "com.apple.AuthKit",
    bundle_version: "1",
};

/// akd
pub const AKD_BUNDLE_INFORMATION: BundleInformation = BundleInformation {
    bundle_name: "akd",
    bundle_identifier: "com.apple.akd",
    bundle_version: "1.0",
};

/// Apple TV 1.5.6 (macOS Sequoia 15.7.3)
pub const APPLE_TV_BUNDLE_INFORMATION: BundleInformation = BundleInformation {
    bundle_name: "TV",
    bundle_identifier: "com.apple.TV",
    bundle_version: "1.5.6",
};
