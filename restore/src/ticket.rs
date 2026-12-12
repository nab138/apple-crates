//! The AP ticket: Apple's signature (an IM4M) over the build identity's components, for one
//! device (its ECID) and one boot (its nonces). Every component the device loads is personalised
//! with it.

use idevice::services::restore::DeviceInfo;
use idevice::tss::{TSSRequest, extract_img4_ticket};
use plist::{Dictionary, Value};

#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    #[error("The device did not say its {0}")]
    Unidentified(&'static str),
    #[error("The build identity cannot be signed: {0}")]
    Manifest(idevice::IdeviceError),
    #[error("Apple's signing server did not sign the restore: {0}")]
    Signing(idevice::IdeviceError),
}

/// The request for `identity` (one of the BuildManifest's build identities) and `device`.
pub fn request(identity: &Dictionary, device: &DeviceInfo) -> Result<TSSRequest, TicketError> {
    let chip = device.cpid.ok_or(TicketError::Unidentified("chip"))?;
    let board = device.bdid.ok_or(TicketError::Unidentified("board"))?;
    let ecid = device.ecid.ok_or(TicketError::Unidentified("ECID"))?;
    // What the components' restore-request rules are evaluated against, as idevicerestore sets it.
    let mut parameters = Dictionary::new();
    parameters.insert("ApECID".into(), Value::from(ecid));
    parameters.insert("ApProductionMode".into(), true.into());
    parameters.insert("ApSecurityMode".into(), true.into());
    parameters.insert("ApSupportsImg4".into(), true.into());
    if let Some(nonce) = &device.ap_nonce {
        parameters.insert("ApNonce".into(), Value::Data(nonce.clone()));
    }
    if let Some(nonce) = &device.sep_nonce {
        parameters.insert("ApSepNonce".into(), Value::Data(nonce.clone()));
    }

    let mut request = TSSRequest::new();
    request.add_common_tags(
        board,
        chip,
        ecid,
        device.ap_nonce.clone(),
        device.sep_nonce.clone(),
    );
    request.add_ap_tags(identity);
    request.set_ap_img4_ticket(true);
    request
        .populate_from_manifest(identity, &parameters, None)
        .map_err(TicketError::Manifest)?;
    Ok(request)
}

/// Ask Apple's signing server for the ticket.
pub async fn ap_ticket(identity: &Dictionary, device: &DeviceInfo) -> Result<Vec<u8>, TicketError> {
    let response = request(identity, device)?
        .send()
        .await
        .map_err(TicketError::Signing)?;
    let response = response.as_dictionary().ok_or_else(|| {
        TicketError::Signing(idevice::IdeviceError::UnexpectedResponse(
            "the signing server's answer is not a dictionary".into(),
        ))
    })?;
    extract_img4_ticket(response).map_err(TicketError::Signing)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Dictionary {
        let component = |trusted: bool| {
            let mut info = Dictionary::new();
            info.insert("Path".into(), "Firmware/dfu/iBSS.im4p".into());
            let mut component = Dictionary::new();
            component.insert("Info".into(), Value::Dictionary(info));
            component.insert("Trusted".into(), trusted.into());
            component.insert("Digest".into(), Value::Data(vec![1, 2, 3]));
            Value::Dictionary(component)
        };
        let mut manifest = Dictionary::new();
        manifest.insert("iBSS".into(), component(true));
        manifest.insert("Unsigned".into(), component(false));
        let mut identity = Dictionary::new();
        identity.insert("ApBoardID".into(), "0x90".into());
        identity.insert("ApChipID".into(), "0xFE01".into());
        identity.insert("UniqueBuildID".into(), Value::Data(vec![9; 4]));
        identity.insert("Manifest".into(), Value::Dictionary(manifest));
        identity
    }

    fn device() -> DeviceInfo {
        DeviceInfo::parse("CPID:FE01 BDID:90 ECID:20A1D37BF7C690A3 NONC:00112233 SNON:44556677")
    }

    #[test]
    fn the_request_names_the_device_its_boot_and_the_trusted_components() {
        let mut request = request(&identity(), &device()).unwrap();
        assert_eq!(
            request
                .remove("ApECID")
                .and_then(|ecid| ecid.as_unsigned_integer()),
            Some(0x20A1_D37B_F7C6_90A3)
        );
        assert_eq!(
            request.remove("ApNonce"),
            Some(Value::Data(vec![0x00, 0x11, 0x22, 0x33]))
        );
        assert_eq!(request.remove("@ApImg4Ticket"), Some(true.into()));
        assert_eq!(
            request
                .remove("ApBoardID")
                .and_then(|id| id.as_unsigned_integer()),
            Some(0x90)
        );
        let ibss = request
            .remove("iBSS")
            .expect("the trusted component is signed");
        assert!(ibss.as_dictionary().unwrap().get("Info").is_none());
        assert!(request.remove("Unsigned").is_none());
    }

    #[test]
    fn a_device_that_did_not_identify_itself_is_refused() {
        assert!(matches!(
            request(&identity(), &DeviceInfo::parse("CPID:FE01")),
            Err(TicketError::Unidentified(_))
        ));
    }
}
