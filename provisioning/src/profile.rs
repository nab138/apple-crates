use plist::Value;

/// The app groups a provisioning profile grants.
pub fn profile_app_groups(profile: &[u8]) -> Vec<String> {
    apple_codesign_quick::ProvisioningProfile::parse(profile)
        .ok()
        .and_then(|profile| {
            profile
                .entitlements()
                .get("com.apple.security.application-groups")
                .and_then(Value::as_array)
                .map(|groups| {
                    groups
                        .iter()
                        .filter_map(Value::as_string)
                        .map(ToString::to_string)
                        .collect()
                })
        })
        .unwrap_or_default()
}
