use plist::{Dictionary, Value};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};
use xcode::AppIdFeature;

use crate::keys;

#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub email: String,
    pub teams: Vec<Team>,
}

#[derive(Debug, Clone)]
pub struct Team {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub app_ids: Vec<AppID>,
    pub available_app_ids: Option<u64>,
    pub max_app_ids: Option<u64>,
    /// None when Apple would not list them.
    pub app_groups: Option<Vec<AppGroup>>,
    pub certificates: Vec<Certificate>,
    /// When Apple listed these; another client may have changed them since.
    pub fetched: SystemTime,
}

impl Team {
    pub fn certificate(&self, serial_number: &str) -> Option<&Certificate> {
        self.certificates
            .iter()
            .find(|certificate| certificate.serial_number == serial_number)
    }

    pub fn app_id(&self, identifier: &str) -> Option<&AppID> {
        self.app_ids
            .iter()
            .find(|app_id| app_id.identifier == identifier)
    }

    pub fn app_group(&self, identifier: &str) -> Option<&AppGroup> {
        self.app_groups
            .iter()
            .flatten()
            .find(|group| group.identifier == identifier)
    }

    /// When the next App ID that has not expired yet will.
    pub fn next_app_id_expiry(&self, now: SystemTime) -> Option<SystemTime> {
        self.app_ids
            .iter()
            .filter_map(|app_id| app_id.expiration)
            .filter(|expiration| *expiration > now)
            .min()
    }

    /// Whether the App IDs listed may differ from Apple's now.
    pub fn is_stale(&self, now: SystemTime, max_age: Duration) -> bool {
        let old = now
            .duration_since(self.fetched)
            .is_ok_and(|age| age >= max_age);
        // Apple may go on listing an App ID that expired before, which is no reason to ask again.
        let expired = self.app_ids.iter().any(|app_id| {
            app_id
                .expiration
                .is_some_and(|expiration| self.fetched < expiration && expiration <= now)
        });
        old || expired
    }

    /// Note which certificates have their private key among `stored`, the fingerprints of the
    /// keys on this computer; one may have been imported since the team was loaded.
    pub fn refresh_keys(&mut self, stored: &BTreeSet<String>) {
        for certificate in &mut self.certificates {
            certificate.key_fingerprint = keys::certificate_key_fingerprint(&certificate.der)
                .filter(|fingerprint| stored.contains(fingerprint));
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppID {
    /// The portal's identifier for requests about this App ID.
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub features: Dictionary,
    /// When Apple frees the App ID, for free accounts' identifiers.
    pub expiration: Option<SystemTime>,
}

impl AppID {
    pub fn is_expired(&self, now: SystemTime) -> bool {
        self.expiration.is_some_and(|expiration| expiration <= now)
    }

    pub fn is_wildcard(&self) -> bool {
        self.identifier.ends_with('*')
    }

    /// Some capabilities are levels or versions rather than switches.
    pub fn has_capability(&self, feature: AppIdFeature) -> bool {
        match self.features.get(feature.as_str()) {
            Some(Value::Boolean(enabled)) => *enabled,
            Some(Value::String(level)) => !level.is_empty(),
            Some(Value::Integer(version)) => version.as_signed() != Some(0),
            _ => false,
        }
    }

    pub fn capability_count(&self) -> usize {
        FEATURES
            .iter()
            .copied()
            .chain([AppIdFeature::CloudKitVersion, AppIdFeature::DataProtection])
            .filter(|feature| self.has_capability(*feature))
            .count()
    }
}

#[derive(Debug, Clone)]
pub struct AppGroup {
    /// The portal's identifier for requests about this group.
    pub id: String,
    pub identifier: String,
    pub name: String,
}

/// The portal's plain capability switches; CloudKit and Data Protection take a version and a level.
const FEATURES: &[AppIdFeature] = &[
    AppIdFeature::AppGroup,
    AppIdFeature::AssociatedDomains,
    AppIdFeature::GameCenter,
    AppIdFeature::HealthKit,
    AppIdFeature::HomeKit,
    AppIdFeature::ICloud,
    AppIdFeature::InAppPurchase,
    AppIdFeature::InterAppAudio,
    AppIdFeature::Push,
    AppIdFeature::VpnConfiguration,
    AppIdFeature::Passbook,
    AppIdFeature::WirelessAccessory,
];

#[derive(Debug, Clone)]
pub struct Certificate {
    pub id: String,
    pub name: String,
    pub serial_number: String,
    pub machine_name: String,
    pub der: Vec<u8>,
    /// Names the private key, when it is stored on this computer.
    pub key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDevice {
    pub id: String,
    pub name: String,
    pub udid: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn levels_and_versions_count_as_enabled_capabilities() {
        let mut features = Dictionary::new();
        features.insert("dataProtection".to_string(), Value::from("complete"));
        features.insert("cloudKitVersion".to_string(), Value::from(2));
        features.insert("push".to_string(), Value::Boolean(false));
        let app_id = AppID {
            id: String::from("ID"),
            identifier: String::from("com.example.app"),
            name: String::from("App"),
            features,
            expiration: None,
        };
        assert!(app_id.has_capability(AppIdFeature::DataProtection));
        assert!(!app_id.has_capability(AppIdFeature::Push));
        assert_eq!(app_id.capability_count(), 2);
    }
}
