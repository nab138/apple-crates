use adi::ADIProxy;
use adi::core_adi::AndroidID;
use grandslam::bundle_information::AKD_BUNDLE_INFORMATION;
use grandslam::device::{Device, OperatingSystemInfo};
use grandslam::http_session::AnisetteHTTPSession;
use grandslam::url_bag::IDMSEnvironment;
use grandslam::{
    AccountHTTPSession, AccountIdentifier, Authentication, LoginCredential, LoginPurpose,
    authenticate,
};
use std::env;
use xcode::{ViewDeveloperAction, XcodeSession};

fn build_device() -> Device {
    // Fake mac
    Device {
        model: "Mac16,8".to_string(),
        operating_system: OperatingSystemInfo::new("15.7.3", "24G419"),
        uuid: "229B41B5-93B0-5632-9E1A-D4EF0669C3C1".to_string(),
        ..Default::default()
    }
}

async fn grandslam_test(
    proxy: &dyn ADIProxy,
    apple_id: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let device = build_device();

    // println!("{:#02X?}", proxy.get_all_provisioned_accounts());

    let mut anisette_http_session = AnisetteHTTPSession::new(
        grandslam::http_session(device, AKD_BUNDLE_INFORMATION).await?,
        proxy,
    );

    // Here we should fetch_auth_mode first to know if we should log in with a password.
    let authentication = authenticate(
        &mut anisette_http_session,
        IDMSEnvironment::Production.bag_url_v1(),
        &AccountIdentifier::AppleID(apple_id.to_string()),
        LoginCredential::Password(password),
        LoginPurpose::SIGN_IN,
    )
    .await?;

    match &authentication {
        Authentication::Success(server_provided_data)
        | Authentication::SecondaryActionRequired {
            data: Some(server_provided_data),
            ..
        } => {
            if let (Some(alt_dsid), Some(master)) = (
                server_provided_data.alt_dsid(),
                server_provided_data.master_token(),
            ) {
                let account_http_session = AccountHTTPSession::new(anisette_http_session, alt_dsid);
                let xcode_token = account_http_session.get_app_token(&master).await?;
                let xcode_session = XcodeSession::new(account_http_session, xcode_token);

                let developer = xcode_session
                    .perform_developer_action(ViewDeveloperAction {})
                    .await??;

                println!("{:?}", developer);
            } else {
                todo!()
            }
        }
        Authentication::SecondaryActionRequired { data: None, .. }
        | Authentication::NativeSecondaryActionRequired(_) => todo!(),
    }

    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let apple_id = env::var("APPLE_ID")?;
    let password = env::var("APPLE_PASSWORD")?;

    let proxy = {
        let core_adi_data = std::fs::read("nodistrib/lib/arm64-v8a/libCoreADI.so")?;
        let proxy = android_coreadi::AndroidDispatch::load_library(core_adi_data)?;
        proxy.set_android_id(AndroidID::from(*b"0123456789012345"))?;
        proxy.set_provisioning_path(c"./adi_files")?;

        proxy
    };

    println!("{:#?}", proxy.get_all_provisioned_accounts());

    grandslam_test(&proxy, &apple_id, &password).await?;

    Ok(())
}
