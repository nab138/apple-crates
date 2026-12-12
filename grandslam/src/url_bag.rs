use plist::{Dictionary, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum URLBagError {
    #[error("Cannot parse the URL bag: {0}")]
    Parsing(#[from] plist::Error),
    #[error("The URL bag has no {0} dictionary")]
    Structure(&'static str),
    #[error("The URL bag has no entry named {0}")]
    MissingKey(String),
    #[error("The URL bag entry named {0} has no URL")]
    InvalidEntry(String),
}

/// The IDMS deployments GrandSlam runs in. Only production is reachable from outside Apple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IDMSEnvironment {
    Production,
    UAT,
    IT,
    IT3,
}

impl IDMSEnvironment {
    /// Where the format 1 URL bag (`urls` maps a key to a string) is looked up.
    pub fn bag_url_v1(self) -> &'static str {
        match self {
            IDMSEnvironment::Production => "https://gsa.apple.com/grandslam/GsService2/lookup",
            IDMSEnvironment::UAT => "https://grandslam-uat.apple.com/grandslam/GsService2/lookup",
            IDMSEnvironment::IT => "https://grandslam-it.apple.com/grandslam/GsService2/lookup",
            IDMSEnvironment::IT3 => "https://grandslam-it3.apple.com/grandslam/GsService2/lookup",
        }
    }

    /// Where the format 2 URL bag (`urls` maps a key to a dictionary) is looked up.
    pub fn bag_url_v2(self) -> &'static str {
        match self {
            IDMSEnvironment::Production => "https://gsa.apple.com/grandslam/GsService2/lookup/v2",
            IDMSEnvironment::UAT => {
                "https://grandslam-uat.apple.com/grandslam/GsService2/lookup/v2"
            }
            IDMSEnvironment::IT => "https://grandslam-it.apple.com/grandslam/GsService2/lookup/v2",
            IDMSEnvironment::IT3 => {
                "https://grandslam-it3.apple.com/grandslam/GsService2/lookup/v2"
            }
        }
    }
}

/// A format 1 URL bag, from `…/GsService2/lookup`: each key maps to a URL string.
#[derive(Clone, Default)]
pub struct URLBagV1 {
    urls: Dictionary,
    configuration: Dictionary,
    environment: Dictionary,
}

/// A format 2 URL bag, from `…/GsService2/lookup/v2`: each key maps to a dictionary with
/// the `url`, and sometimes a `uiType` and `baa`.
#[derive(Clone, Default)]
pub struct URLBagV2 {
    urls: Dictionary,
    configuration: Dictionary,
    environment: Dictionary,
}

/// What the format 2 URL bag says about a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BagEntry<'lt> {
    pub url: &'lt str,
    pub ui_type: Option<i64>,
    /// Whether the request is expected to carry a BAA (Basic Attestation Authority) signature.
    pub baa: bool,
}

/// Either format. The two are never told apart from their content: the caller knows which
/// lookup URL it asked.
#[derive(Clone)]
pub enum URLBag {
    V1(URLBagV1),
    V2(URLBagV2),
}

impl From<URLBagV1> for URLBag {
    fn from(url_bag: URLBagV1) -> Self {
        URLBag::V1(url_bag)
    }
}

impl From<URLBagV2> for URLBag {
    fn from(url_bag: URLBagV2) -> Self {
        URLBag::V2(url_bag)
    }
}

/// The three dictionaries both formats share: `urls`, `cfgs` and `env`.
fn parse_response(bytes: &[u8]) -> Result<(Dictionary, Dictionary, Dictionary), URLBagError> {
    let mut response: Dictionary = plist::from_bytes(bytes)?;
    let urls = response
        .remove("urls")
        .and_then(Value::into_dictionary)
        .ok_or(URLBagError::Structure("urls"))?;
    // Older servers may not have those two.
    let configuration = response
        .remove("cfgs")
        .and_then(Value::into_dictionary)
        .unwrap_or_default();
    let environment = response
        .remove("env")
        .and_then(Value::into_dictionary)
        .unwrap_or_default();

    Ok((urls, configuration, environment))
}

impl URLBagV1 {
    pub fn new(urls: Dictionary, configuration: Dictionary, environment: Dictionary) -> Self {
        URLBagV1 {
            urls,
            configuration,
            environment,
        }
    }

    pub fn from_response(bytes: &[u8]) -> Result<Self, URLBagError> {
        let (urls, configuration, environment) = parse_response(bytes)?;
        Ok(URLBagV1::new(urls, configuration, environment))
    }

    pub fn url(&self, key: &str) -> Result<&str, URLBagError> {
        self.urls
            .get(key)
            .ok_or_else(|| URLBagError::MissingKey(key.to_string()))?
            .as_string()
            .ok_or_else(|| URLBagError::InvalidEntry(key.to_string()))
    }

    pub fn configuration(&self, key: &str) -> Option<&Value> {
        self.configuration.get(key)
    }

    pub fn environment(&self, key: &str) -> Option<&str> {
        self.environment.get(key).and_then(Value::as_string)
    }
}

impl URLBagV2 {
    pub fn new(urls: Dictionary, configuration: Dictionary, environment: Dictionary) -> Self {
        URLBagV2 {
            urls,
            configuration,
            environment,
        }
    }

    pub fn from_response(bytes: &[u8]) -> Result<Self, URLBagError> {
        let (urls, configuration, environment) = parse_response(bytes)?;
        Ok(URLBagV2::new(urls, configuration, environment))
    }

    pub fn entry(&self, key: &str) -> Result<BagEntry<'_>, URLBagError> {
        let entry = self
            .urls
            .get(key)
            .ok_or_else(|| URLBagError::MissingKey(key.to_string()))?
            .as_dictionary()
            .ok_or_else(|| URLBagError::InvalidEntry(key.to_string()))?;
        let url = entry
            .get("url")
            .and_then(Value::as_string)
            .ok_or_else(|| URLBagError::InvalidEntry(key.to_string()))?;

        Ok(BagEntry {
            url,
            ui_type: entry.get("uiType").and_then(Value::as_signed_integer),
            // Apple sends it as an integer; accept a boolean too.
            baa: entry
                .get("baa")
                .and_then(|baa| {
                    baa.as_boolean()
                        .or_else(|| baa.as_signed_integer().map(|baa| baa != 0))
                })
                .unwrap_or(false),
        })
    }

    pub fn url(&self, key: &str) -> Result<&str, URLBagError> {
        self.entry(key).map(|entry| entry.url)
    }

    pub fn configuration(&self, key: &str) -> Option<&Value> {
        self.configuration.get(key)
    }

    pub fn environment(&self, key: &str) -> Option<&str> {
        self.environment.get(key).and_then(Value::as_string)
    }
}

impl URLBag {
    pub fn url(&self, key: &str) -> Result<&str, URLBagError> {
        match self {
            URLBag::V1(url_bag) => url_bag.url(key),
            URLBag::V2(url_bag) => url_bag.url(key),
        }
    }

    pub fn configuration(&self, key: &str) -> Option<&Value> {
        match self {
            URLBag::V1(url_bag) => url_bag.configuration(key),
            URLBag::V2(url_bag) => url_bag.configuration(key),
        }
    }

    pub fn environment(&self, key: &str) -> Option<&str> {
        match self {
            URLBag::V1(url_bag) => url_bag.environment(key),
            URLBag::V2(url_bag) => url_bag.environment(key),
        }
    }

    /// Parses a lookup response in the same format as this bag, to replace it.
    pub(crate) fn parse_replacement(&self, bytes: &[u8]) -> Result<URLBag, URLBagError> {
        match self {
            URLBag::V1(_) => URLBagV1::from_response(bytes).map(URLBag::from),
            URLBag::V2(_) => URLBagV2::from_response(bytes).map(URLBag::from),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist_macros::dict;

    // Trimmed copies of the production lookups, which are public server configuration.
    const V1: &[u8] = include_bytes!("url_bag/lookup-v1.plist");
    const V2: &[u8] = include_bytes!("url_bag/lookup-v2.plist");

    #[test]
    fn a_format_1_bag_maps_keys_to_urls() {
        let url_bag = URLBagV1::from_response(V1).unwrap();

        assert_eq!(
            url_bag.url("gsService").unwrap(),
            "https://gsa.apple.com/grandslam/GsService2"
        );
        assert_eq!(
            url_bag.url("midStartProvisioning").unwrap(),
            "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning"
        );
        assert!(matches!(
            url_bag.url("noSuchKey"),
            Err(URLBagError::MissingKey(key)) if key == "noSuchKey"
        ));
    }

    #[test]
    fn a_format_2_bag_carries_the_ui_type_and_baa() {
        let url_bag = URLBagV2::from_response(V2).unwrap();

        assert_eq!(
            url_bag.entry("gsService").unwrap(),
            BagEntry {
                url: "https://gsa.apple.com/grandslam/GsService2",
                ui_type: None,
                baa: false,
            }
        );
        assert_eq!(
            url_bag.entry("loadPersonalInfoUI").unwrap(),
            BagEntry {
                url: "https://gsa.apple.com/appleid/settings/account/manage",
                ui_type: Some(1),
                baa: false,
            }
        );
        assert_eq!(
            url_bag.entry("midStartProvisioning").unwrap(),
            BagEntry {
                url: "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning",
                ui_type: None,
                baa: true,
            }
        );
        assert_eq!(
            url_bag.url("validateCode").unwrap(),
            url_bag.entry("validateCode").unwrap().url
        );
        assert!(matches!(
            url_bag.entry("noSuchKey"),
            Err(URLBagError::MissingKey(key)) if key == "noSuchKey"
        ));
    }

    #[test]
    fn both_formats_expose_the_configuration_and_the_environment() {
        let v1: URLBag = URLBagV1::from_response(V1).unwrap().into();
        let v2: URLBag = URLBagV2::from_response(V2).unwrap().into();

        for url_bag in [v1, v2] {
            assert_eq!(
                url_bag
                    .configuration("abs-enable")
                    .and_then(Value::as_signed_integer),
                Some(1)
            );
            assert_eq!(
                url_bag
                    .configuration("custodian")
                    .and_then(Value::as_dictionary)
                    .and_then(|custodian| custodian.get("codeLength")?.as_signed_integer()),
                Some(6)
            );
            assert!(url_bag.configuration("noSuchKey").is_none());
            assert_eq!(url_bag.environment("idmsEnv"), Some("IdMS"));
            assert_eq!(url_bag.environment("apsEnv"), Some("production"));
            assert_eq!(url_bag.environment("noSuchKey"), None);
            assert!(url_bag.url("gsService").is_ok());
        }
    }

    #[test]
    fn the_formats_are_not_interchangeable() {
        // A format 1 bag has strings where format 2 wants dictionaries, and the other way round.
        assert!(matches!(
            URLBagV2::from_response(V1).unwrap().url("gsService"),
            Err(URLBagError::InvalidEntry(key)) if key == "gsService"
        ));
        assert!(matches!(
            URLBagV1::from_response(V2).unwrap().url("gsService"),
            Err(URLBagError::InvalidEntry(key)) if key == "gsService"
        ));
    }

    #[test]
    fn a_response_without_urls_or_plist_is_an_error() {
        assert!(matches!(
            URLBagV1::from_response(b"not a plist"),
            Err(URLBagError::Parsing(_))
        ));

        let mut without_urls = Vec::new();
        plist::to_writer_xml(&mut without_urls, &dict! { "env": Dictionary::new() }).unwrap();
        assert!(matches!(
            URLBagV2::from_response(&without_urls),
            Err(URLBagError::Structure("urls"))
        ));
    }

    #[test]
    fn a_replacement_is_parsed_in_the_format_of_the_bag() {
        let v2: URLBag = URLBagV2::from_response(V2).unwrap().into();
        assert!(matches!(v2.parse_replacement(V2), Ok(URLBag::V2(_))));
        assert!(v2.parse_replacement(V2).unwrap().url("gsService").is_ok());

        let v1: URLBag = URLBagV1::from_response(V1).unwrap().into();
        assert!(matches!(v1.parse_replacement(V1), Ok(URLBag::V1(_))));
    }

    #[test]
    fn environments_have_their_own_lookup_urls() {
        assert_eq!(
            IDMSEnvironment::Production.bag_url_v1(),
            "https://gsa.apple.com/grandslam/GsService2/lookup"
        );
        for environment in [
            IDMSEnvironment::Production,
            IDMSEnvironment::UAT,
            IDMSEnvironment::IT,
            IDMSEnvironment::IT3,
        ] {
            assert_eq!(
                environment.bag_url_v2(),
                format!("{}/v2", environment.bag_url_v1())
            );
        }
    }
}
