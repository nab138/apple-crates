use crate::error::KeyError;
use crate::header::Header;
use crate::key::{FCSResponse, Key, unwrap_key};
use thiserror::Error;

/// A failure fetching an archive's key.
#[derive(Debug, Error)]
pub enum FetchError {
    #[error("The key could not be derived: {0}")]
    Key(#[from] KeyError),

    // vvv Internal errors vvv
    #[error("Fetching the private key failed: {0}")]
    Network(#[from] reqwest::Error),
}

/// Downloads the one-time private key from `com.apple.wkms.fcs-key-url` (a single GET, no
/// credentials) and opens the archive's wrapped key with it.
pub async fn fetch_key(client: &reqwest::Client, header: &Header) -> Result<Key, FetchError> {
    let response: FCSResponse = FCSResponse::from_header(header)?;
    let url: &str = header
        .fcs_key_url()
        .ok_or(KeyError::MissingField("com.apple.wkms.fcs-key-url"))?;
    let pem: String = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    Ok(unwrap_key(&pem, &response)?)
}
