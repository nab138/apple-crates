use crate::profile::profile_app_groups;
use crate::team::{Account, AppGroup, AppID, Certificate, RegisteredDevice, Team};
use crate::{Error, keys};
use plist::{Dictionary, Value};
use std::time::{Duration, SystemTime};
use xcode::v1::{
    CertificateCreateAttributes, CertificateType, CreateCertificateRequest,
    DeleteCertificateRequest, DeveloperAPIRequest,
};
use xcode::{
    AddAppIdAction, AddApplicationGroupAction, AddDeviceAction, AppIdFeature,
    AssignApplicationGroupToAppIdAction, DeleteAppIdAction, DeleteDeviceAction, DeveloperAction,
    DownloadTeamProvisioningProfileAction, IOSRequest, ListAllDevelopmentCertsAction,
    ListAppIdsAction, ListApplicationGroupsAction, ListDevicesAction, ListTeamsAction,
    RevokeDevelopmentCertAction, SubmitDevelopmentCsrAction, TeamID, UpdateAppIdAction,
    ViewDeveloperAction, XcodeError, XcodeSession,
};

// GrandSlam's client has no timeout of its own, and a stopped server would hold the caller forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) async fn perform<T, A: DeveloperAction<Result = Result<T, plist::Error>>>(
    xcode: &XcodeSession<'_>,
    action: &'static str,
    request: A,
) -> Result<T, Error> {
    tokio::time::timeout(REQUEST_TIMEOUT, xcode.perform_developer_action(request))
        .await
        .map_err(|_| Error::Timeout(action))?
        .map_err(|source| Error::DeveloperPortal { action, source })?
        .map_err(|source| Error::Parsing { action, source })
}

pub(crate) async fn perform_api<
    T,
    R: DeveloperAPIRequest<Result = Result<T, serde_json::Error>>,
>(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    action: &'static str,
    request: &R,
) -> Result<T, Error> {
    tokio::time::timeout(
        REQUEST_TIMEOUT,
        xcode.perform_developer_api_request(&TeamID::from(team_id), request),
    )
    .await
    .map_err(|_| Error::Timeout(action))?
    .map_err(|source| Error::DeveloperPortal { action, source })?
    .map_err(|source| Error::JSON { action, source })
}

pub(crate) async fn delete_api<R: DeveloperAPIRequest<Result = ()>>(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    action: &'static str,
    request: &R,
) -> Result<(), Error> {
    tokio::time::timeout(
        REQUEST_TIMEOUT,
        xcode.perform_developer_api_request(&TeamID::from(team_id), request),
    )
    .await
    .map_err(|_| Error::Timeout(action))?
    .map_err(|source| Error::DeveloperPortal { action, source })
}

pub async fn account(xcode: &XcodeSession<'_>) -> Result<Account, Error> {
    let developer = perform(xcode, "load your developer profile", ViewDeveloperAction {})
        .await?
        .developer;
    let listed = perform(xcode, "list your developer teams", ListTeamsAction {})
        .await?
        .teams;
    if listed.is_empty() {
        return Err(Error::NoTeams);
    }

    let mut teams = Vec::with_capacity(listed.len());
    for team in listed {
        let kind = team
            .team_type
            .filter(|kind| !kind.trim().is_empty())
            .unwrap_or_else(|| String::from("Developer"));
        teams.push(self::team(xcode, team.team_id.as_str(), &team.name, &kind).await?);
    }

    let name = [
        (&developer.first_name, &developer.last_name),
        (&developer.ds_first_name, &developer.ds_last_name),
    ]
    .into_iter()
    .map(|(first, last)| {
        format!("{} {}", first.trim(), last.trim())
            .trim()
            .to_string()
    })
    .find(|name| !name.is_empty())
    .unwrap_or_else(|| developer.email.clone());
    Ok(Account {
        name,
        email: developer.email,
        teams,
    })
}

/// Load a team's certificates, App IDs and app groups.
pub async fn team(
    xcode: &XcodeSession<'_>,
    id: &str,
    name: &str,
    kind: &str,
) -> Result<Team, Error> {
    let certificates = perform(
        xcode,
        "list development certificates",
        IOSRequest::new(ListAllDevelopmentCertsAction { team_id: id.into() }),
    )
    .await?
    .certificates
    .into_iter()
    .map(|certificate| Certificate {
        id: certificate.certificate_id,
        name: certificate.name,
        serial_number: certificate.serial_number,
        machine_name: certificate.machine_name,
        der: certificate.cert_content,
        key_fingerprint: None,
    })
    .collect();

    let app_ids = perform(
        xcode,
        "list App IDs",
        IOSRequest::new(ListAppIdsAction { team_id: id.into() }),
    )
    .await?;

    // Only apps using app groups need them, so the rest can still be signed without.
    let app_groups = perform(
        xcode,
        "list app groups",
        IOSRequest::new(ListApplicationGroupsAction { team_id: id.into() }),
    )
    .await
    .inspect_err(|error| log::warn!("{error}"))
    .ok()
    .map(|response| {
        response
            .application_group_list
            .into_iter()
            .map(app_group)
            .collect()
    });

    let known = |quantity| (quantity != u64::MAX).then_some(quantity);
    Ok(Team {
        id: id.to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
        available_app_ids: known(app_ids.available_quantity),
        max_app_ids: known(app_ids.max_quantity),
        app_ids: app_ids
            .app_ids
            .into_iter()
            .map(|app_id| AppID {
                id: app_id.app_id_id,
                identifier: app_id.identifier,
                name: app_id.name,
                features: app_id.features,
                expiration: app_id.expiration_date.map(SystemTime::from),
            })
            .collect(),
        app_groups,
        certificates,
        fetched: SystemTime::now(),
    })
}

pub async fn refresh_team(xcode: &XcodeSession<'_>, team: &Team) -> Result<Team, Error> {
    self::team(xcode, &team.id, &team.name, &team.kind).await
}

pub async fn add_app_id(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    identifier: &str,
    name: &str,
) -> Result<(), Error> {
    perform(
        xcode,
        "add the App ID",
        IOSRequest::new(AddAppIdAction {
            identifier: identifier.to_string(),
            name: portal_name(name, identifier),
            team_id: team_id.into(),
        }),
    )
    .await?;
    Ok(())
}

pub async fn update_app_id(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    name: Option<String>,
    features: Option<Dictionary>,
    entitlements: Option<Dictionary>,
) -> Result<(), Error> {
    perform(
        xcode,
        "update the App ID",
        IOSRequest::new(UpdateAppIdAction {
            app_id_id: app_id.id.clone(),
            team_id: team_id.into(),
            name: name.map(|name| portal_name(&name, &app_id.identifier)),
            features,
            entitlements,
        }),
    )
    .await?;
    Ok(())
}

pub async fn delete_app_id(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
) -> Result<(), Error> {
    perform(
        xcode,
        "delete the App ID",
        IOSRequest::new(DeleteAppIdAction {
            app_id_id: app_id.id.clone(),
            team_id: team_id.into(),
        }),
    )
    .await?;
    Ok(())
}

pub async fn add_app_group(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    identifier: &str,
    name: &str,
) -> Result<AppGroup, Error> {
    let response = perform(
        xcode,
        "add the app group",
        IOSRequest::new(AddApplicationGroupAction {
            identifier: identifier.to_string(),
            name: portal_name(name, identifier),
            team_id: team_id.into(),
        }),
    )
    .await?;
    Ok(app_group(response.application_group))
}

pub async fn enable_app_groups(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
) -> Result<(), Error> {
    let features = features(&[(AppIdFeature::AppGroup, true)]);
    update_app_id(xcode, team_id, app_id, None, Some(features), None).await
}

/// Let apps signed with `app_id` use exactly `groups`, once it has the App Groups capability.
pub async fn assign_app_groups(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
    groups: &[&AppGroup],
) -> Result<(), Error> {
    perform(
        xcode,
        "assign the app groups",
        IOSRequest::new(AssignApplicationGroupToAppIdAction {
            app_id_id: app_id.id.clone(),
            application_groups: groups.iter().map(|group| group.id.clone()).collect(),
            team_id: team_id.into(),
        }),
    )
    .await?;
    Ok(())
}

/// The App ID's provisioning profile for this team's certificates and devices.
pub async fn provisioning_profile(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
) -> Result<Vec<u8>, Error> {
    let response = perform(
        xcode,
        "download the provisioning profile",
        IOSRequest::new(DownloadTeamProvisioningProfileAction {
            app_id_id: app_id.id.clone(),
            team_id: team_id.into(),
        }),
    )
    .await?;
    Ok(response.provisioning_profile.encoded_profile)
}

/// The app groups assigned to `app_id`, as its profile lists them.
pub async fn assigned_app_groups(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    app_id: &AppID,
) -> Result<Vec<String>, Error> {
    Ok(profile_app_groups(
        &provisioning_profile(xcode, team_id, app_id).await?,
    ))
}

/// Ask Apple to certify `request`'s key, and return the refreshed team with the new
/// certificate's serial number. The certificate may exist even if its reply gets lost, so
/// keep the private key before calling this.
pub async fn create_certificate(
    xcode: &XcodeSession<'_>,
    team: &Team,
    request: &keys::SigningRequest,
) -> Result<(Team, String), Error> {
    let created = perform_api(
        xcode,
        &team.id,
        "request a development certificate",
        &CreateCertificateRequest {
            attributes: CertificateCreateAttributes {
                csr_content: request.csr.clone(),
                certificate_type: CertificateType::Development,
            },
        },
    )
    .await;
    match created {
        Ok(response) => {
            // The developer API answers with the certificate itself, so there is nothing to wait for.
            let certificate = response.data;
            let serial_number = certificate.attributes.serial_number.clone();
            let mut team = refresh_team(xcode, team).await?;
            if team.certificate(&serial_number).is_none() {
                team.certificates.push(Certificate {
                    id: certificate.id,
                    name: certificate.attributes.name,
                    serial_number: serial_number.clone(),
                    machine_name: request.machine_name.clone(),
                    der: certificate.attributes.certificate_content,
                    key_fingerprint: None,
                });
            }
            Ok((team, serial_number))
        }
        // Free teams may not be allowed on the developer API; the older endpoint serves them.
        Err(Error::DeveloperPortal {
            source: XcodeError::DeveloperAPI { status, .. },
            ..
        }) if status == reqwest::StatusCode::FORBIDDEN => {
            create_certificate_base(xcode, team, request).await
        }
        Err(error) => Err(error),
    }
}

async fn create_certificate_base(
    xcode: &XcodeSession<'_>,
    team: &Team,
    request: &keys::SigningRequest,
) -> Result<(Team, String), Error> {
    let response = perform(
        xcode,
        "request a development certificate",
        IOSRequest::new(SubmitDevelopmentCsrAction {
            team_id: team.id.as_str().into(),
            machine_id: request.machine_id.clone(),
            machine_name: request.machine_name.clone(),
            csr_content: request.csr.clone(),
        }),
    )
    .await?;

    // The portal can take a moment to list a new certificate.
    let id = response.cert_request.cert_request_id;
    for _ in 0..5 {
        let team = refresh_team(xcode, team).await?;
        if let Some(certificate) = team
            .certificates
            .iter()
            .find(|certificate| certificate.id == id)
        {
            let serial_number = certificate.serial_number.clone();
            return Ok((team, serial_number));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(Error::CertificatePending)
}

pub async fn revoke_certificate(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    certificate: &Certificate,
) -> Result<(), Error> {
    let revoked = delete_api(
        xcode,
        team_id,
        "revoke the certificate",
        &DeleteCertificateRequest {
            certificate_id: certificate.id.clone(),
        },
    )
    .await;
    match revoked {
        Ok(()) => Ok(()),
        // Free teams may not be allowed on the developer API; the older endpoint serves them.
        Err(Error::DeveloperPortal {
            source: XcodeError::DeveloperAPI { status, .. },
            ..
        }) if status == reqwest::StatusCode::FORBIDDEN => perform(
            xcode,
            "revoke the certificate",
            IOSRequest::new(RevokeDevelopmentCertAction {
                team_id: team_id.into(),
                serial_number: certificate.serial_number.clone(),
            }),
        )
        .await
        .map(drop),
        Err(error) => Err(error),
    }
}

pub async fn devices(
    xcode: &XcodeSession<'_>,
    team_id: &str,
) -> Result<Vec<RegisteredDevice>, Error> {
    let mut devices: Vec<RegisteredDevice> = perform(
        xcode,
        "list registered devices",
        IOSRequest::new(ListDevicesAction {
            team_id: team_id.into(),
        }),
    )
    .await?
    .devices
    .into_iter()
    .map(|device| RegisteredDevice {
        id: device.device_id,
        name: device.name,
        udid: device.device_number,
    })
    .collect();
    sort_devices(&mut devices);
    Ok(devices)
}

pub async fn add_device(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    name: &str,
    udid: &str,
) -> Result<(), Error> {
    perform(
        xcode,
        "register the device",
        IOSRequest::new(AddDeviceAction {
            team_id: team_id.into(),
            name: name.to_string(),
            device_number: udid.to_string(),
        }),
    )
    .await?;
    Ok(())
}

pub async fn delete_device(
    xcode: &XcodeSession<'_>,
    team_id: &str,
    device: &RegisteredDevice,
) -> Result<(), Error> {
    perform(
        xcode,
        "remove the device",
        IOSRequest::new(DeleteDeviceAction {
            team_id: team_id.into(),
            device_id: device.id.clone(),
        }),
    )
    .await?;
    Ok(())
}

/// The capability switches to change when updating an App ID; the portal keeps the others.
pub fn features(changes: &[(AppIdFeature, bool)]) -> Dictionary {
    changes
        .iter()
        .map(|(feature, enabled)| (feature.as_str().to_string(), Value::Boolean(*enabled)))
        .collect()
}

fn app_group(group: xcode::ApplicationGroup) -> AppGroup {
    AppGroup {
        id: group.application_group,
        identifier: group.identifier,
        name: group.name,
    }
}

// The portal only takes ASCII letters, digits and spaces in names, like Xcode's
// "XC com example app". Without any, I fall back to the identifier's words.
fn portal_name(name: &str, identifier: &str) -> String {
    let words = |text: &str| {
        text.split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    match (words(name), words(identifier)) {
        (name, _) if !name.is_empty() => name,
        (_, identifier) if !identifier.is_empty() => identifier,
        _ => String::from("Sideloaded App"),
    }
}

fn sort_devices(devices: &mut [RegisteredDevice]) {
    devices.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.udid.cmp(&right.udid))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str, name: &str, udid: &str) -> RegisteredDevice {
        RegisteredDevice {
            id: id.to_string(),
            name: name.to_string(),
            udid: udid.to_string(),
        }
    }
    #[test]
    fn devices_are_sorted_by_name_then_udid() {
        let mut devices = vec![
            device("3", "iPhone", "B"),
            device("1", "iPad", "Z"),
            device("2", "iphone", "A"),
        ];
        sort_devices(&mut devices);
        let ids: Vec<&str> = devices.iter().map(|device| device.id.as_str()).collect();
        assert_eq!(ids, ["1", "2", "3"]);
    }

    #[test]
    fn features_change_only_the_given_capabilities() {
        let features = features(&[(AppIdFeature::Push, true), (AppIdFeature::ICloud, false)]);
        assert_eq!(features.len(), 2);
        assert_eq!(features.get("push").and_then(Value::as_boolean), Some(true));
        assert_eq!(
            features.get("iCloud").and_then(Value::as_boolean),
            Some(false)
        );
    }

    #[test]
    fn portal_names_keep_only_words() {
        assert_eq!(
            portal_name("YouTube - Music!", "com.google"),
            "YouTube Music"
        );
        assert_eq!(portal_name("Café", "com.example"), "Caf");
        assert_eq!(
            portal_name("音乐", "com.example.music"),
            "com example music"
        );
        assert_eq!(portal_name("…", ""), "Sideloaded App");
    }
}
