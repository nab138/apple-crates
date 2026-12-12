use serde::Deserialize;

const BAG_URL: &str = "https://init-kt-prod.ess.apple.com/init/getBag?ix=5&p=atresearch";

/// Endpoints of the transparency log's researcher API.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Bag {
    #[serde(rename = "at-researcher-list-trees")]
    pub list_trees: String,
    #[serde(rename = "at-researcher-log-head")]
    pub log_head: String,
    #[serde(rename = "at-researcher-log-leaves")]
    pub log_leaves: String,
    #[serde(rename = "at-researcher-log-inclusion-proof")]
    pub inclusion_proof: String,
    #[serde(rename = "at-researcher-consistency-proof")]
    pub consistency_proof: String,
    #[serde(rename = "at-researcher-public-keys")]
    pub public_keys: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BagError {
    #[error("Could not reach the transparency log bag: {0}")]
    Network(#[from] reqwest::Error),
    #[error("The transparency log bag is malformed: {0}")]
    Parsing(#[from] plist::Error),
}

impl Bag {
    /// Parses a bag plist, XML or binary.
    pub fn from_bytes(bytes: &[u8]) -> Result<Bag, BagError> {
        Ok(plist::from_bytes(bytes)?)
    }
}

/// Fetches the researcher bag, which lists the log's endpoints.
pub async fn fetch_bag(client: &reqwest::Client) -> Result<Bag, BagError> {
    let bytes = client
        .get(BAG_URL)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    Bag::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_bag() {
        let bag = Bag::from_bytes(include_bytes!("../fixtures/bag.plist")).unwrap();

        assert_eq!(
            bag.list_trees,
            "https://kttcc-prod.ess.apple.com:443/at_researcher/list_trees"
        );
        assert_eq!(
            bag.log_leaves,
            "https://kttcc-prod.ess.apple.com:443/at_researcher/log_leaves"
        );
        assert!(bag.public_keys.ends_with("/public_keys"));
    }

    #[test]
    fn rejects_a_bag_without_endpoints() {
        assert!(matches!(
            Bag::from_bytes(b"<plist><dict/></plist>"),
            Err(BagError::Parsing(_))
        ));
    }
}
