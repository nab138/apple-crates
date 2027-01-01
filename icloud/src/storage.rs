//! How much iCloud storage the account has and uses, from the Quota service the account settings
//! name (`com.apple.Dataclass.Quota`, `storageInfoURL`).

use crate::{AccountSettingsError, ICloudSession};
use adi::proxy::ADIError;
use reqwest::Method;
use serde::Deserialize;
use thiserror::Error;

/// Bytes of iCloud storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageUsage {
    pub total: u64,
    pub used: u64,
}

impl StorageUsage {
    pub fn available(&self) -> u64 {
        self.total.saturating_sub(self.used)
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    Settings(#[from] AccountSettingsError),
    #[error("Cannot generate device authentication data: {0}")]
    Anisette(#[from] ADIError),
    #[error("The account settings name no storage service")]
    NoService,
    #[error("Cannot ask the storage service: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot read the storage service's answer: {0}")]
    Parsing(#[from] plist::Error),
}

// The answer is a property list of nested dictionaries named with underscores.
#[derive(Deserialize)]
struct Answer {
    storage_data: Data,
}

#[derive(Deserialize)]
struct Data {
    quota_info_in_bytes: Quota,
}

#[derive(Deserialize)]
struct Quota {
    total_quota: u64,
    total_used: u64,
}

impl<'adi> ICloudSession<'adi> {
    /// The account's storage: its plan and what is used. The storage service is named by the
    /// account settings, which are fetched here.
    pub async fn storage_usage(&self) -> Result<StorageUsage, StorageError> {
        let settings = self.account_settings().await?;
        let url = settings
            .dataclasses()
            .get("com.apple.Dataclass.Quota")
            .and_then(|quota| quota.get("storageInfoURL").cloned())
            .ok_or(StorageError::NoService)?;
        let answer = self
            .icloud_request_builder(Method::GET, &url)?
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        let answer: Answer = plist::from_bytes(&answer)?;
        Ok(StorageUsage {
            total: answer.storage_data.quota_info_in_bytes.total_quota,
            used: answer.storage_data.quota_info_in_bytes.total_used,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_is_read_from_its_nested_dictionaries() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
 <key>storage_data</key><dict>
  <key>storage_info_in_bytes</key><dict><key>total_storage</key><integer>5</integer></dict>
  <key>quota_info_in_bytes</key><dict>
   <key>total_quota</key><integer>5368709120</integer>
   <key>total_used</key><integer>5000000000</integer>
   <key>total_available</key><integer>368709120</integer>
  </dict>
 </dict>
 <key>storage_usage_by_media</key><array/>
</dict></plist>"#;
        let answer: Answer = plist::from_bytes(xml.as_bytes()).unwrap();
        let usage = StorageUsage {
            total: answer.storage_data.quota_info_in_bytes.total_quota,
            used: answer.storage_data.quota_info_in_bytes.total_used,
        };
        assert_eq!(usage.available(), 368_709_120);
    }
}
