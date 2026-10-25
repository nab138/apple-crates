use crate::http_session::{AnisetteHTTPSession, AppleError, parse_status};
use crate::plist_request::dict_to_body;
use adi::proxy::ADIError;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use plist::{Dictionary, Value};
use plist_macros::dict;
use reqwest::Method;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProvisioningError {
    #[error("An internal error has been encountered while provisioning the device: {0}")]
    ADIError(ADIError),
    #[error("Provisioning failed: {0:?}")]
    AppleError(AppleError),
    #[error("Endpoint not found in the URL bag: {0}")]
    URLNotFound(String),
    #[error("The first provisioning request errored: {0}")]
    StartProvisioningRequest(reqwest::Error),
    #[error("The first provisioning request could not be parsed: {0}")]
    StartProvisioningRequestPlist(plist::Error),
    #[error("The first provisioning request could not be parsed: {0:?}")]
    StartProvisioningRequestStructure(Dictionary),
    #[error("The second provisioning request errored: {0}")]
    FinishProvisioningRequest(reqwest::Error),
    #[error("The second provisioning request could not be parsed: {0}")]
    FinishProvisioningRequestPlist(plist::Error),
    #[error("The second provisioning request could not be parsed: {0:?}")]
    FinishProvisioningRequestStructure(Dictionary),
}

pub const GRANDSLAM_DSID: i64 = -2;

pub async fn provision(
    http_session: &AnisetteHTTPSession<'_, '_>,
) -> Result<(), ProvisioningError> {
    let adi_proxy = http_session.adi_proxy();

    let mid_start_provisioning_url = http_session
        .url_bag()
        .get("midStartProvisioning")
        .and_then(Value::as_string)
        .ok_or_else(|| ProvisioningError::URLNotFound("midStartProvisioning".to_string()))?;

    let mid_finish_provisioning_url = http_session
        .url_bag()
        .get("midFinishProvisioning")
        .and_then(Value::as_string)
        .ok_or_else(|| ProvisioningError::URLNotFound("midFinishProvisioning".to_string()))?;

    let start_provisioning_response = http_session
        .simple_request_builder(Method::GET, mid_start_provisioning_url)
        .send()
        .await
        .map_err(ProvisioningError::StartProvisioningRequest)?
        .bytes()
        .await
        .map_err(ProvisioningError::StartProvisioningRequest)?;

    let start_provisioning_plist: Dictionary = plist::from_bytes(&start_provisioning_response)
        .map_err(ProvisioningError::StartProvisioningRequestPlist)?;

    let spim = start_provisioning_plist
        .get("Response")
        .and_then(Value::as_dictionary)
        .and_then(|response| response.get("spim"))
        .and_then(Value::as_string)
        .and_then(|spim| BASE64_STANDARD.decode(spim).ok())
        .ok_or_else(|| {
            ProvisioningError::StartProvisioningRequestStructure(start_provisioning_plist.clone())
        })?;

    let (cpim, session) = adi_proxy
        .start_provisioning(GRANDSLAM_DSID, &spim)
        .map_err(ProvisioningError::ADIError)?;

    // Soon try blocks will come to Rust :,)
    let ptm_tk_result = async {
        let finish_provisioning_request = dict! {
            "Request": dict! {
                "cpim": BASE64_STANDARD.encode(cpim),
            },
        };

        let finish_provisioning_response = http_session
            .simple_request_builder(Method::POST, mid_finish_provisioning_url)
            .body(dict_to_body(finish_provisioning_request))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send()
            .await
            .map_err(ProvisioningError::FinishProvisioningRequest)?
            .bytes()
            .await
            .map_err(ProvisioningError::FinishProvisioningRequest)?;

        let finish_provisioning_plist: Dictionary =
            plist::from_bytes(&finish_provisioning_response)
                .map_err(ProvisioningError::FinishProvisioningRequestPlist)?;

        let finish_provisioning_response_plist = finish_provisioning_plist
            .get("Response")
            .and_then(Value::as_dictionary)
            .ok_or_else(|| {
                ProvisioningError::FinishProvisioningRequestStructure(
                    finish_provisioning_plist.clone(),
                )
            })?;

        finish_provisioning_response_plist
            .get("Status")
            .and_then(Value::as_dictionary)
            .map(parse_status)
            .transpose()
            .map_err(ProvisioningError::AppleError)?;

        let ptm = finish_provisioning_response_plist
            .get("ptm")
            .and_then(Value::as_string)
            .and_then(|ptm| BASE64_STANDARD.decode(ptm).ok())
            .ok_or_else(|| {
                ProvisioningError::FinishProvisioningRequestStructure(
                    finish_provisioning_plist.clone(),
                )
            })?;

        let tk = finish_provisioning_response_plist
            .get("tk")
            .and_then(Value::as_string)
            .and_then(|tk| BASE64_STANDARD.decode(tk).ok())
            .ok_or_else(|| {
                ProvisioningError::FinishProvisioningRequestStructure(
                    finish_provisioning_plist.clone(),
                )
            })?;

        let routing_info = finish_provisioning_response_plist
            .get("X-Apple-I-MD-RINFO")
            .and_then(Value::as_string)
            .and_then(|routing_info| routing_info.parse().ok())
            .ok_or_else(|| {
                ProvisioningError::FinishProvisioningRequestStructure(
                    finish_provisioning_plist.clone(),
                )
            })?;

        Ok((ptm, tk, routing_info))
    }
    .await;

    match ptm_tk_result {
        Ok((ptm, tk, routing_info)) => {
            adi_proxy
                .end_provisioning(session, &ptm, &tk)
                .map_err(ProvisioningError::ADIError)?;

            adi_proxy
                .set_idms_routing(GRANDSLAM_DSID, routing_info)
                .map_err(ProvisioningError::ADIError)
        }
        Err(e) => {
            adi_proxy
                .destroy_provisioning_session(session)
                .map_err(ProvisioningError::ADIError)?;

            Err(e)
        }
    }
}

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("Cannot synchronize the device authentication data: {0}")]
    ADI(#[from] ADIError),
    #[error("Could not synchronize the device: {0}")]
    Apple(#[from] AppleError),
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("Cannot parse the synchronization response: {0}")]
    Parsing(#[from] plist::Error),
    #[error("Invalid synchronization response: {0:?}")]
    ResponseStructure(Dictionary),
    #[error("Endpoint not found in the URL bag: midSyncMachine")]
    URLNotFound,
}

pub async fn sync_machine(
    http_session: &AnisetteHTTPSession<'_, '_>,
    sim: &[u8],
) -> Result<(), SyncError> {
    let adi_proxy = http_session.adi_proxy();

    let mid_sync_machine_url = http_session
        .url_bag()
        .get("midSyncMachine")
        .and_then(Value::as_string)
        .ok_or(SyncError::URLNotFound)?;

    let (mid, srm) = adi_proxy.synchronize(GRANDSLAM_DSID, sim)?;

    let sync_machine_request = dict! {
        "Header": Dictionary::new(),
        "Request": dict! {
            "X-Apple-I-MD-M": BASE64_STANDARD.encode(mid),
            "srm": BASE64_STANDARD.encode(srm),
        },
    };

    let sync_machine_response = http_session
        .simple_request_builder(Method::POST, mid_sync_machine_url)
        .body(dict_to_body(sync_machine_request))
        .header("Content-Type", "text/x-xml-plist")
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    let sync_machine_response_plist: Dictionary = plist::from_bytes(&sync_machine_response)?;

    let response = sync_machine_response_plist
        .get("Response")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| SyncError::ResponseStructure(sync_machine_response_plist.clone()))?;

    let status = response
        .get("Status")
        .and_then(Value::as_dictionary)
        .ok_or_else(|| SyncError::ResponseStructure(sync_machine_response_plist.clone()))?;

    // Without a status code, I can't tell whether the synchronization worked.
    match status.get("ec").and_then(Value::as_signed_integer) {
        None => Err(SyncError::ResponseStructure(
            sync_machine_response_plist.clone(),
        )),
        Some(_) => parse_status(status).map_err(SyncError::Apple),
    }?;

    if let Some(routing_info) = response.get("X-Apple-I-MD-RINFO") {
        let routing_info = routing_info
            .as_unsigned_integer()
            .or_else(|| routing_info.as_string()?.parse().ok())
            .ok_or_else(|| SyncError::ResponseStructure(sync_machine_response_plist.clone()))?;

        adi_proxy.set_idms_routing(GRANDSLAM_DSID, routing_info)?;
    }

    Ok(())
}
