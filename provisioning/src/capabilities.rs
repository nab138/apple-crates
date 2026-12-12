use crate::Error;
use crate::portal::{self, delete_api, perform_api};
use crate::team::AppID;
use plist::Dictionary;
use xcode::XcodeSession;
use xcode::v1::{
    BundleIDCapability, BundleIDCapabilityCreateAttributes, BundleIDCapabilityCreateRelationships,
    BundleIDCapabilityUpdateAttributes, CapabilityOption, CapabilityOptionKey, CapabilitySetting,
    CapabilitySettingKey, CapabilityType, CreateBundleIDCapabilityRequest,
    DeleteBundleIDCapabilityRequest, ListBundleIDCapabilitiesRequest, Page, Relationship,
    ResourceIdentifier, ResourceType, UpdateBundleIDCapabilityRequest,
};

/// A capability the developer API lets me switch, with the levels it offers.
pub struct EditableCapability {
    pub kind: CapabilityType,
    pub label: &'static str,
    /// The choices of its one setting, the first being the default.
    pub options: &'static [(CapabilityOptionKey, &'static str)],
}

pub const EDITABLE_CAPABILITIES: &[EditableCapability] = &[
    EditableCapability {
        kind: CapabilityType::AccessWiFiInformation,
        label: "Access Wi-Fi Information",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::AppGroups,
        label: "App Groups",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::ApplePay,
        label: "Apple Pay",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::AssociatedDomains,
        label: "Associated Domains",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::AutoFillCredentialProvider,
        label: "AutoFill Credential Provider",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::ClassKit,
        label: "ClassKit",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::DataProtection,
        label: "Data Protection",
        options: &[
            (
                CapabilityOptionKey::CompleteProtection,
                "Complete Protection",
            ),
            (
                CapabilityOptionKey::ProtectedUnlessOpen,
                "Protected Unless Open",
            ),
            (
                CapabilityOptionKey::ProtectedUntilFirstUserAuth,
                "Protected Until First User Authentication",
            ),
        ],
    },
    EditableCapability {
        kind: CapabilityType::GameCenter,
        label: "Game Center",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::HealthKit,
        label: "HealthKit",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::HomeKit,
        label: "HomeKit",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::HotSpot,
        label: "Hotspot",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::ICloud,
        label: "iCloud",
        options: &[
            (CapabilityOptionKey::Xcode6, "With CloudKit"),
            (CapabilityOptionKey::Xcode5, "Without CloudKit"),
        ],
    },
    EditableCapability {
        kind: CapabilityType::InAppPurchase,
        label: "In-App Purchase",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::IncreasedMemoryLimit,
        label: "Increased Memory Limit",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::InterAppAudio,
        label: "Inter-App Audio",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::Maps,
        label: "Maps",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::Multipath,
        label: "Multipath",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::NetworkExtensions,
        label: "Network Extensions",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::NFCTagReading,
        label: "NFC Tag Reading",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::PersonalVPN,
        label: "Personal VPN",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::PushNotifications,
        label: "Push Notifications",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::AppleIDAuth,
        label: "Sign in with Apple",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::SiriKit,
        label: "SiriKit",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::Wallet,
        label: "Wallet",
        options: &[],
    },
    EditableCapability {
        kind: CapabilityType::WirelessAccessoryConfiguration,
        label: "Wireless Accessory Configuration",
        options: &[],
    },
];

/// A capability to have on an App ID, with its level when it has one.
pub type CapabilityChoice = (CapabilityType, Option<CapabilityOptionKey>);

/// A capability enabled on an App ID, as the developer API reports it.
#[derive(Debug, Clone)]
pub struct EnabledCapability {
    /// The developer API's identifier for this capability on this App ID.
    pub id: String,
    pub kind: CapabilityType,
    /// The chosen level, for capabilities that have one.
    pub option: Option<CapabilityOptionKey>,
}

/// The capabilities enabled on `app_id`. The developer API shares the portal's App ID identifiers.
pub async fn capabilities(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
) -> Result<Vec<EnabledCapability>, Error> {
    let mut request = ListBundleIDCapabilitiesRequest {
        bundle_id_id: app_id.id.clone(),
        page: Page::default(),
    };
    let mut enabled = Vec::new();
    loop {
        let response =
            perform_api(xcode, team_id, "list the App ID's capabilities", &request).await?;
        enabled.extend(
            response
                .data
                .into_iter()
                .map(|capability| enabled_capability(capability, &app_id.id)),
        );
        match response.links.next_page() {
            Some(page) => request.page = page,
            None => return Ok(enabled),
        }
    }
}

/// Entitlements that only a capability grants, and which the classic `updateAppId` doesn't accept.
pub const ENTITLEMENT_CAPABILITIES: &[(&str, CapabilityType)] = &[(
    "com.apple.developer.kernel.increased-memory-limit",
    CapabilityType::IncreasedMemoryLimit,
)];

/// Ask for `values` on `app_id`: the classic call gets the entitlements, and the ones only a
/// capability grants are added as capabilities, last, so the classic call can't reset them.
pub async fn apply_entitlements(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    values: &Dictionary,
) -> Result<(), Error> {
    let mut classic = values.clone();
    let mut kinds = Vec::new();
    for (key, kind) in ENTITLEMENT_CAPABILITIES {
        if classic
            .remove(key)
            .is_some_and(|value| value.as_boolean() == Some(true))
        {
            kinds.push(kind.clone());
        }
    }
    portal::update_app_id(xcode, team_id, app_id, None, None, Some(classic)).await?;
    if kinds.is_empty() {
        Ok(())
    } else {
        add_capabilities(xcode, team_id, app_id, &kinds).await
    }
}

/// Add the capabilities in `kinds` that `app_id` doesn't have yet, leaving every other one alone.
pub async fn add_capabilities(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    kinds: &[CapabilityType],
) -> Result<(), Error> {
    let current = capabilities(xcode, team_id, app_id).await?;
    for kind in kinds
        .iter()
        .filter(|kind| !current.iter().any(|capability| capability.kind == **kind))
    {
        create_capability(xcode, team_id, app_id, kind, None).await?;
    }
    Ok(())
}

async fn create_capability(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    kind: &CapabilityType,
    option: Option<&CapabilityOptionKey>,
) -> Result<(), Error> {
    perform_api(
        xcode,
        team_id,
        "add the capability",
        &CreateBundleIDCapabilityRequest {
            attributes: BundleIDCapabilityCreateAttributes {
                capability_type: kind.clone(),
                settings: capability_settings(kind, option),
            },
            relationships: BundleIDCapabilityCreateRelationships {
                bundle_id: Relationship {
                    data: ResourceIdentifier {
                        kind: ResourceType::BundleIDs,
                        id: app_id.id.clone(),
                    },
                },
                capability: Relationship {
                    data: ResourceIdentifier {
                        kind: ResourceType::Capabilities,
                        id: kind.clone(),
                    },
                },
            },
        },
    )
    .await
    .map(drop)
}

/// Make `app_id`'s editable capabilities match `wanted`, leaving the others alone.
pub async fn change_capabilities(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    current: &[EnabledCapability],
    wanted: &[CapabilityChoice],
) -> Result<(), Error> {
    let editable = |kind: &CapabilityType| {
        EDITABLE_CAPABILITIES
            .iter()
            .any(|capability| capability.kind == *kind)
    };
    for capability in current
        .iter()
        .filter(|capability| editable(&capability.kind))
    {
        match wanted.iter().find(|(kind, _)| *kind == capability.kind) {
            None => {
                delete_api(
                    xcode,
                    team_id,
                    "remove the capability",
                    &DeleteBundleIDCapabilityRequest {
                        bundle_id_capability_id: capability.id.clone(),
                    },
                )
                .await?
            }
            Some((kind, option)) if *option != capability.option => perform_api(
                xcode,
                team_id,
                "change the capability",
                &UpdateBundleIDCapabilityRequest {
                    id: capability.id.clone(),
                    attributes: BundleIDCapabilityUpdateAttributes {
                        capability_type: Some(kind.clone()),
                        settings: Some(capability_settings(kind, option.as_ref())),
                    },
                },
            )
            .await
            .map(drop)?,
            Some(_) => {}
        }
    }
    for (kind, option) in wanted
        .iter()
        .filter(|(kind, _)| !current.iter().any(|capability| capability.kind == *kind))
    {
        create_capability(xcode, team_id, app_id, kind, option.as_ref()).await?;
    }
    Ok(())
}

fn enabled_capability(capability: BundleIDCapability, app_id_id: &str) -> EnabledCapability {
    // Keep unidentifiable entries outside the editable set, so they are not removed.
    let kind = capability
        .capability_type(app_id_id)
        .unwrap_or_else(|| CapabilityType::Other(capability.id.clone()));
    let option = capability
        .attributes
        .settings
        .iter()
        .flat_map(|setting| &setting.options)
        .find(|option| option.enabled == Some(true))
        .and_then(|option| option.key.clone());
    EnabledCapability {
        id: capability.id,
        kind,
        option,
    }
}

/// The one setting of iCloud and Data Protection, with `option` chosen.
fn capability_settings(
    kind: &CapabilityType,
    option: Option<&CapabilityOptionKey>,
) -> Vec<CapabilitySetting> {
    let key = match kind {
        CapabilityType::ICloud => Some(CapabilitySettingKey::ICloudVersion),
        CapabilityType::DataProtection => Some(CapabilitySettingKey::DataProtectionPermissionLevel),
        _ => None,
    };
    match (key, option) {
        (Some(key), Some(option)) => vec![CapabilitySetting {
            key: Some(key),
            options: vec![CapabilityOption {
                key: Some(option.clone()),
                enabled: Some(true),
                ..CapabilityOption::default()
            }],
            ..CapabilitySetting::default()
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capability_levels_round_trip_through_settings() {
        let settings = capability_settings(
            &CapabilityType::DataProtection,
            Some(&CapabilityOptionKey::ProtectedUnlessOpen),
        );
        assert_eq!(
            settings[0].key,
            Some(CapabilitySettingKey::DataProtectionPermissionLevel)
        );
        let enabled = enabled_capability(
            BundleIDCapability {
                id: String::from("ID_DATA_PROTECTION"),
                attributes: xcode::v1::BundleIDCapabilityAttributes {
                    capability_type: Some(CapabilityType::DataProtection),
                    settings,
                },
                relationships: Default::default(),
            },
            "ID",
        );
        assert_eq!(
            enabled.option,
            Some(CapabilityOptionKey::ProtectedUnlessOpen)
        );
        assert!(capability_settings(&CapabilityType::PushNotifications, None).is_empty());
    }

    #[test]
    fn capability_listing_accepts_entries_without_a_type_attribute() {
        let capability =
            serde_json::from_str(r#"{"id":"APP_HEALTHKIT","attributes":{"settings":null}}"#)
                .unwrap();
        assert_eq!(
            enabled_capability(capability, "APP").kind,
            CapabilityType::HealthKit
        );
        let capability =
            serde_json::from_str(r#"{"id":"opaque-resource","attributes":{}}"#).unwrap();
        let enabled = enabled_capability(capability, "APP");
        assert_eq!(
            enabled.kind,
            CapabilityType::Other("opaque-resource".into())
        );
        assert!(
            !EDITABLE_CAPABILITIES
                .iter()
                .any(|known| known.kind == enabled.kind)
        );
    }

    #[test]
    fn options_lead_with_their_default() {
        for capability in EDITABLE_CAPABILITIES {
            let has_setting = !capability_settings(
                &capability.kind,
                Some(&CapabilityOptionKey::CompleteProtection),
            )
            .is_empty();
            assert_eq!(
                has_setting,
                !capability.options.is_empty(),
                "{}",
                capability.label
            );
        }
    }
}
