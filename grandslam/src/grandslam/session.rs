use apple_certificates::APPLE_ROOT_CA;
use crate::bundle_information::BundleInformation;
use crate::device::Device;
use crate::http_session::{BasicHTTPSession, HTTPSession, HTTPSessionCreationError};
use crate::url_bag::{IDMSEnvironment, URLBagV1, URLBagV2};
use reqwest::{Certificate, Client, ClientBuilder, Method};

/// A client builder that trusts the Apple root CA GrandSlam's servers chain to. Extend it
/// (proxy, timeouts…) before handing it to `BasicHTTPSession::new`.
pub fn client_builder() -> ClientBuilder {
    Client::builder().add_root_certificate(
        Certificate::from_der(APPLE_ROOT_CA).expect("the bundled certificate is not valid??"),
    )
}

/// Build an HTTP session for interacting with GrandSlam endpoints, from the production
/// servers' format 1 URL bag. It identifies itself as the application described in
/// `application_information` running on `device`.
///
/// ```no_run
/// use grandslam::bundle_information::AUTH_KIT_BUNDLE_INFORMATION;
/// use grandslam::device::{Device, OperatingSystemInfo};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let device = Device {
///     model: "MacBookPro13,2".to_string(),
///     operating_system: OperatingSystemInfo::new("15.6.1", "24G90"),
///     uuid: "A8B31C86-359B-4D95-8950-BA5DD8FFC46F".to_string(),
///     ..Default::default()
/// };
///
/// let http_session = grandslam::http_session(device, AUTH_KIT_BUNDLE_INFORMATION).await?;
/// # Ok(())
/// # }
/// ```
pub async fn http_session(
    device: Device,
    application_information: BundleInformation,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    http_session_with_idms_env_v1(device, application_information, IDMSEnvironment::Production)
        .await
}

/// Like `http_session`, with the format 2 URL bag.
pub async fn http_session_v2(
    device: Device,
    application_information: BundleInformation,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    http_session_with_idms_env_v2(device, application_information, IDMSEnvironment::Production)
        .await
}

pub async fn http_session_with_idms_env_v1(
    device: Device,
    application_information: BundleInformation,
    idms_env: IDMSEnvironment,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    http_session_with_bag_url_v1(device, application_information, idms_env.bag_url_v1()).await
}

pub async fn http_session_with_idms_env_v2(
    device: Device,
    application_information: BundleInformation,
    idms_env: IDMSEnvironment,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    http_session_with_bag_url_v2(device, application_information, idms_env.bag_url_v2()).await
}

pub async fn http_session_with_bag_url_v1(
    device: Device,
    application_information: BundleInformation,
    bag_url: &str,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    let basic_http_session =
        BasicHTTPSession::new(client_builder(), device, application_information)?;
    let url_bag_response = fetch_url_bag(&basic_http_session, bag_url).await?;
    let url_bag = URLBagV1::from_response(&url_bag_response)?;

    Ok(HTTPSession::new(basic_http_session, url_bag.into()))
}

pub async fn http_session_with_bag_url_v2(
    device: Device,
    application_information: BundleInformation,
    bag_url: &str,
) -> Result<HTTPSession, HTTPSessionCreationError> {
    let basic_http_session =
        BasicHTTPSession::new(client_builder(), device, application_information)?;
    let url_bag_response = fetch_url_bag(&basic_http_session, bag_url).await?;
    let url_bag = URLBagV2::from_response(&url_bag_response)?;

    Ok(HTTPSession::new(basic_http_session, url_bag.into()))
}

async fn fetch_url_bag(
    basic_http_session: &BasicHTTPSession,
    bag_url: &str,
) -> Result<Vec<u8>, reqwest::Error> {
    basic_http_session
        .basic_request_builder(Method::GET, bag_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await
        .map(|bytes| bytes.to_vec())
}
