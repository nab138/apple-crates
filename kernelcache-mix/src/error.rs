use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum MixError {
    #[error("The kernelcache recipes at {0} cannot be read: {1}")]
    Recipes(PathBuf, std::io::Error),
    #[error("The recipe {0} is not valid: {1}")]
    Manifest(PathBuf, serde_json::Error),
    #[error(
        "No recipe covers this kernelcache (SHA-256 {0}) for a {1} guest; recipes exist for {2}"
    )]
    NoBase(String, String, String),
    #[error("The kernelcache recipe donor {0} does not exist")]
    NoDonor(String),
    #[error("The recipe {0} names the source {1}, which it does not list")]
    NoSource(String, String),
    #[error("The kernelcache donor {0} was not supplied")]
    DonorMissing(String),
    #[error("{0} has SHA-256 {1}, the recipe expects {2}")]
    Digest(String, String, String),
    #[error("Kexts in none of the mix's sources: {}", .0.join(", "))]
    MissingKexts(Vec<String>),
    #[error("{0} is pinned to a source that does not have it")]
    Pinned(String),
    #[error("The linked kernelcache lacks the kexts {}", .0.join(", "))]
    Linked(Vec<String>),
    #[error("The kernelcache symbol map of {0} is not valid: {1}")]
    Symbols(String, kernelcache_unlink::KnownSymbolsError),
    #[error("The kernelcache {0} cannot be unlinked: {1}")]
    Unlink(String, kernelcache_unlink::Error),
    #[error("The kernelcache {0} is not an IM4P or a kernel collection: {1}")]
    Unwrap(String, kernelcache_unlink::UnwrapError),
    #[error("The kernelcache's own kext plists are unusable: {0}")]
    Plist(String),
    #[error("The kernelcache cannot be linked: {0}")]
    Link(#[from] kernel_collection::BuildError),
}

pub type Result<T> = std::result::Result<T, MixError>;
