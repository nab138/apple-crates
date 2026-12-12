use crate::error::{MixError, Result};
use kernel_collection::{BuildOptions, Kext, read_prelink_info};
use kernelcache_unlink::{KernelCollection, KnownSymbols};
use plist::Dictionary;
use std::collections::BTreeMap;

const KERNEL_ID: &str = "com.apple.kernel";

/// A kernel collection taken apart: the kernel and every kext, ready to be linked again.
pub(crate) struct Unlinked {
    pub kernel: Vec<u8>,
    pub kexts: BTreeMap<String, Kext>,
}

impl Unlinked {
    pub fn new(name: &str, collection: &[u8], known: &KnownSymbols) -> Result<Unlinked> {
        let unlink = |error| MixError::Unlink(name.to_string(), error);
        let parsed = KernelCollection::parse(collection).map_err(unlink)?;
        let images = parsed
            .analyse(known)
            .and_then(|analysis| analysis.extract_all())
            .map_err(unlink)?;
        let info = read_prelink_info(collection).map_err(MixError::Link)?;
        let mut plists: BTreeMap<String, Dictionary> = BTreeMap::new();
        for bundle in info
            .get("_PrelinkInfoDictionary")
            .and_then(|value| value.as_array())
            .into_iter()
            .flatten()
        {
            let dictionary = bundle.as_dictionary().ok_or_else(|| {
                MixError::Plist(format!("{name} has a bundle that is no dictionary"))
            })?;
            let id = dictionary
                .get("CFBundleIdentifier")
                .and_then(|value| value.as_string())
                .ok_or_else(|| {
                    MixError::Plist(format!("{name} has a bundle without an identifier"))
                })?;
            plists.insert(id.to_string(), dictionary.clone());
        }
        let mut kernel = Vec::new();
        let mut kexts = BTreeMap::new();
        for image in images {
            if image.entry_id == KERNEL_ID {
                kernel = image.macho;
            } else {
                let plist = plists.remove(&image.entry_id).ok_or_else(|| {
                    MixError::Plist(format!("{name} has no plist for {}", image.entry_id))
                })?;
                let bundle_path = path_of(name, &plist, "_PrelinkBundlePath")?;
                let relative = path_of(name, &plist, "_PrelinkExecutableRelativePath")?;
                kexts.insert(
                    image.entry_id.clone(),
                    Kext {
                        bundle_id: image.entry_id,
                        macho: Some(image.macho),
                        executable_path: format!("{bundle_path}/{relative}"),
                        bundle_path,
                        info_plist: plist,
                    },
                );
            }
        }
        // What is left has no code: a bundle that only names other kexts.
        for (id, plist) in plists {
            let bundle_path = path_of(name, &plist, "_PrelinkBundlePath")?;
            kexts.insert(
                id.clone(),
                Kext {
                    bundle_id: id,
                    macho: None,
                    executable_path: String::new(),
                    bundle_path,
                    info_plist: plist,
                },
            );
        }
        Ok(Unlinked { kernel, kexts })
    }
}

fn path_of(name: &str, plist: &Dictionary, key: &str) -> Result<String> {
    plist
        .get(key)
        .and_then(|value| value.as_string())
        .map(String::from)
        .ok_or_else(|| MixError::Plist(format!("{name} has a bundle without {key}")))
}

pub(crate) fn options(collection: &[u8]) -> Result<BuildOptions> {
    BuildOptions::from_base(collection).map_err(MixError::Link)
}
