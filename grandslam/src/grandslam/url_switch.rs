use crate::grandslam::parse_url_bag_response;
use crate::http_session::{AppleError, HTTPSession, URLBagError};
use reqwest::Method;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum URLSwitchingError {
    #[error("Failed to connect to server: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("Failed to perform the URL switch: {0}")]
    AppleError(AppleError),
    #[error("Failed to parse the provided URL bag: {0}")]
    URLBag(#[from] URLBagError),
}

/// Fetches a replacement URL bag from the original bag lookup URL.
/// `idata` is the opaque data from `AuthOutcome::UrlSwitchingRequired`, not a URL.
pub async fn url_switch(
    http_session: &mut HTTPSession<'_>,
    bag_lookup_url: &str,
    idata: &str,
) -> Result<(), URLSwitchingError> {
    let url_bag_response = http_session
        .request_builder(Method::GET, bag_lookup_url)
        .query(&[("idata", idata)])
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let url_bag = parse_url_bag_response(&url_bag_response)?;

    http_session.url_switch(url_bag);

    Ok(())
}
