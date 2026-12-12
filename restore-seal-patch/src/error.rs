pub type Result<T> = std::result::Result<T, SealError>;

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("the object map or file system could not be read: {0}")]
    Apfs(#[from] apfs_patch::ApfsError),
    #[error("apfs_sealvolume is not a Mach-O we can read: {0}")]
    Macho(#[from] macho::Error),
    // vvv Internal errors vvv
    #[error("apfs_sealvolume is not the shape we expect: {0}")]
    Format(&'static str),
    #[error("apfs_sealvolume has {found} candidate hash-type fields, expected exactly one")]
    Ambiguous { found: usize },
    #[error("the hash-type field at {offset:#x} is {value:#x}, expected sha256 (1)")]
    AlreadyPatched { offset: usize, value: u32 },
    #[error("apfs_sealvolume has no SHA-256 CodeDirectory to re-attest")]
    NoCodeDirectory,
    #[error(
        "retyping the hash field changed no CodeDirectory page, so the binary would be rejected"
    )]
    NoReattest,
    #[error("the cdhash did not change after re-attestation")]
    CdhashUnchanged,
    #[error("the restore trust cache is not a v1 trust cache")]
    NotATrustCache,
    #[error("the old cdhash occurs {found} times in the trust cache, expected exactly one")]
    TrustCacheMatches { found: usize },
}
