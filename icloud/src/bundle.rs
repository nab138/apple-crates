use grandslam::bundle_information::BundleInformation;

/// What Apple sees in `User-Agent` and `X-MMe-Client-Info` for the iCloud account: macOS's
/// accountsd signs in to iCloud, and the account's clients present the same bundle.
pub const ICLOUD_BUNDLE_INFORMATION: BundleInformation = BundleInformation {
    bundle_name: "accountsd",
    bundle_identifier: "com.apple.accountsd",
    bundle_version: "113",
};
