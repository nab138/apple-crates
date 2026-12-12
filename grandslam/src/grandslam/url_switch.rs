use crate::http_session::HTTPSession;
use crate::url_bag::URLBagError;
use reqwest::Method;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum URLSwitchingError {
    #[error("Failed to connect to server: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("Failed to parse the provided URL bag: {0}")]
    URLBag(#[from] URLBagError),
}

/// Fetches a replacement URL bag from the original bag lookup URL, in the format of the
/// session's current one. `idata` is the opaque data from `AuthOutcome::URLSwitchingRequired`,
/// not a URL.
pub async fn url_switch(
    http_session: &mut HTTPSession,
    bag_lookup_url: &str,
    idata: &str,
) -> Result<(), URLSwitchingError> {
    let url_bag_response = http_session
        .http_request_builder(Method::GET, bag_lookup_url)
        .query(&[("idata", idata)])
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let url_bag = http_session.url_bag.parse_replacement(&url_bag_response)?;

    http_session.replace_url_bag(url_bag);

    Ok(())
}
