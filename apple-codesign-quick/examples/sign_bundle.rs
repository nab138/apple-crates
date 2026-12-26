//! SIGN_BUNDLE=App.app SIGN_CERTIFICATE=signer.pem SIGN_PRIVATE_KEY=signer.key SIGN_PROFILE=app.mobileprovision cargo run -p apple-codesign-quick --example sign_bundle
use apple_codesign_quick::{
    Bundle, BundleInputs, BundleSigner, CodeSignError, ProvisioningProfile, Result,
    RustCryptoCmsSigner, SigningIdentity,
};
use std::collections::BTreeMap;
use isideload_vfs::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<()> {
    let bundle_path = env_path("SIGN_BUNDLE")?;
    let certificate = read_der_or_pem(&env_path("SIGN_CERTIFICATE")?, "CERTIFICATE")?;
    let private_key = read_der_or_pem(&env_path("SIGN_PRIVATE_KEY")?, "PRIVATE KEY")?;
    let profile_path = env_path("SIGN_PROFILE")?;

    let mobileprovision = fs::read(&profile_path).map_err(|source| CodeSignError::Io {
        path: profile_path,
        source,
    })?;
    let profile = ProvisioningProfile::parse(&mobileprovision)?;

    // The profile ships the developer certificates, which is enough to build the chain.
    let signer =
        RustCryptoCmsSigner::from_der(&private_key, &certificate, profile.certificate_chain_der())?;
    // The team comes from the certificate, so it can't disagree with the signature.
    let identity = SigningIdentity::certificate(&signer)?;

    let mut bundle = Bundle::open(&bundle_path)?;
    println!(
        "signing {} ({}) with a profile of team {}",
        bundle.executable_path().display(),
        bundle.identifier(),
        profile.team_id(),
    );

    // Only the root gets the profile here; nested bundles are signed with no entitlements.
    let signer = BundleSigner {
        identity,
        bundles: BTreeMap::from([(
            PathBuf::new(),
            BundleInputs {
                entitlements: profile.entitlements().clone(),
                profile: Some(mobileprovision),
            },
        )]),
    };
    signer.sign(&mut bundle)?;
    println!("signed {}", bundle_path.display());
    Ok(())
}

fn env_path(name: &str) -> Result<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| CodeSignError::Argument(format!("missing environment variable {name}")))
}

fn read_der_or_pem(path: &Path, label: &str) -> Result<Vec<u8>> {
    let data = fs::read(path).map_err(|source| CodeSignError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if data.starts_with(b"-----BEGIN ") {
        let (found, der) = pem_rfc7468::decode_vec(&data).map_err(|err| {
            CodeSignError::Argument(format!("failed to decode PEM {path:?}: {err}"))
        })?;
        if found == label {
            Ok(der)
        } else {
            Err(CodeSignError::Argument(format!(
                "unsupported PEM label {found:?} in {path:?}; expected {label:?}"
            )))
        }
    } else {
        Ok(data)
    }
}
