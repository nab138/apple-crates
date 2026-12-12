use crate::error::{MixError, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The name of the directory vphone-cli keeps its recipes in.
pub const DIRECTORY_NAME: &str = "kernelcache_recipes";

/// Guest families that have recipes of their own; the others share the iPhone's.
const OWN_RECIPE_GUESTS: [&str; 2] = ["watch", "homePod"];

/// A kernelcache a recipe names, identified by its SHA-256.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelcacheFile {
    /// The file name in the cloudOS restore tree.
    pub file: String,
    /// SHA-256 of the IM4P as shipped.
    pub sha256: String,
    /// SHA-256 of the decompressed kernel collection.
    #[serde(rename = "decompressedSHA256")]
    pub decompressed_sha256: String,
    pub kdk: String,
}

impl KernelcacheFile {
    fn matches(&self, sha256: &str) -> bool {
        sha256 == self.sha256 || sha256 == self.decompressed_sha256
    }
}

/// Where the builder puts the kernel's `__TEXT_EXEC`: a kernel only boots in the layout Apple linked it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum BuilderLayout {
    #[serde(rename = "kernel-first")]
    KernelFirst,
    #[serde(rename = "kernel-last")]
    KernelLast,
}

/// The research board's kernelcache of a cloudOS, and how to turn it into the mix.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Base {
    pub id: String,
    pub product_version: String,
    pub kernel: KernelcacheFile,
    /// The symbol map of the stripped kernelcache, gzipped JSON beside the manifest.
    pub symbols: String,
    /// The bundle identifiers of the mix, one per line, in a file beside the manifest.
    pub kexts: String,
    /// The guest family, when it is not an iPhone or iPad.
    pub guest: Option<String>,
    /// Where the kexts come from, in order: `base` and donor ids. Each kext is taken from the
    /// first that has it; the kernel and its KPI bundles always from the base.
    pub sources: Option<Vec<String>>,
    /// Kexts taken from a named source although an earlier one has them too.
    pub kext_overrides: Option<BTreeMap<String, String>>,
    pub donor: Option<String>,
    pub builder_layout: BuilderLayout,
    #[serde(skip)]
    pub directory: PathBuf,
}

/// A kernelcache that supplies kexts the base lacks.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Donor {
    pub id: String,
    pub description: Option<String>,
    pub kernel: KernelcacheFile,
    /// The cloudOS IPSW the donor is read from; none for one the guest's own IPSW ships.
    #[serde(rename = "cloudOSSource")]
    pub cloud_os_source: Option<String>,
    pub symbols: Option<String>,
    #[serde(skip)]
    pub directory: PathBuf,
}

pub(crate) const BASE_SOURCE: &str = "base";

impl Base {
    /// `sources`, or the base and its one donor.
    pub fn kext_sources(&self) -> Vec<String> {
        self.sources.clone().unwrap_or_else(|| {
            [BASE_SOURCE.to_string()]
                .into_iter()
                .chain(self.donor.clone())
                .collect()
        })
    }

    /// The donor ids among the sources.
    pub fn donors(&self) -> Vec<String> {
        self.kext_sources()
            .into_iter()
            .filter(|source| source != BASE_SOURCE)
            .collect()
    }

    pub fn kext_identifiers(&self) -> Result<Vec<String>> {
        let path = self.directory.join(&self.kexts);
        let text =
            std::fs::read_to_string(&path).map_err(|error| MixError::Recipes(path, error))?;
        Ok(text.split_whitespace().map(String::from).collect())
    }

    pub(crate) fn symbol_map(&self) -> Result<Vec<u8>> {
        gunzip(&self.directory.join(&self.symbols))
    }

    /// What the mix depends on besides the kernelcaches, for a cache key: the recipe's files and
    /// choices.
    fn key_material(&self) -> Result<Vec<u8>> {
        let mut material = Vec::new();
        for file in [&self.symbols, &self.kexts] {
            let path = self.directory.join(file);
            material.extend(std::fs::read(&path).map_err(|error| MixError::Recipes(path, error))?);
        }
        material.extend(format!("{:?}|{:?}|", self.builder_layout, self.kext_sources()).bytes());
        material.extend(format!("{:?}", self.kext_overrides).bytes());
        Ok(material)
    }
}

impl Donor {
    pub(crate) fn symbol_map(&self) -> Result<Option<Vec<u8>>> {
        self.symbols
            .as_ref()
            .map(|file| gunzip(&self.directory.join(file)))
            .transpose()
    }
}

fn gunzip(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| flate2::read::GzDecoder::new(file).read_to_end(&mut bytes))
        .map_err(|error| MixError::Recipes(path.to_path_buf(), error))?;
    Ok(bytes)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// vphone-cli's `kernelcache_recipes` directory.
#[derive(Debug, Clone)]
pub struct Recipes {
    pub root: PathBuf,
}

impl Recipes {
    /// The first of `candidates` that holds recipes.
    pub fn search(candidates: impl IntoIterator<Item = PathBuf>) -> Option<Recipes> {
        candidates
            .into_iter()
            .find(|candidate| candidate.join("bases").is_dir())
            .map(|root| Recipes { root })
    }

    pub fn bases(&self) -> Result<Vec<Base>> {
        manifests(&self.root.join("bases"))?
            .into_iter()
            .map(|path| {
                let mut base: Base = read_manifest(&path)?;
                base.directory = parent(&path);
                Ok(base)
            })
            .collect()
    }

    pub fn donor(&self, id: &str) -> Result<Donor> {
        let path = self.root.join("donors").join(id).join("manifest.json");
        if path.is_file() {
            let mut donor: Donor = read_manifest(&path)?;
            donor.directory = parent(&path);
            Ok(donor)
        } else {
            Err(MixError::NoDonor(id.to_string()))
        }
    }

    /// The recipe for a kernelcache, given as its IM4P or its decompressed bytes, and the guest
    /// family it boots (`None` for an iPhone or iPad).
    pub fn base_for(&self, kernelcache: &[u8], guest: Option<&str>) -> Result<Base> {
        let sha256 = sha256_hex(kernelcache);
        let own = guest.filter(|guest| OWN_RECIPE_GUESTS.contains(guest));
        let bases = self.bases()?;
        match bases
            .iter()
            .find(|base| base.kernel.matches(&sha256) && base.guest.as_deref() == own)
        {
            Some(base) => Ok(base.clone()),
            None => Err(MixError::NoBase(
                sha256,
                own.unwrap_or("iPhone").to_string(),
                bases
                    .iter()
                    .map(|base| format!("{}{}", base.guest.as_deref().unwrap_or("iOS "), base.id))
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
        }
    }

    /// The key a finished mix is cached under: it changes with the kernelcaches, the recipe's
    /// files and this crate's steps.
    pub fn cache_key(&self, base: &Base, donors: &[Donor]) -> Result<String> {
        let mut material = identity(&base.kernel).into_bytes();
        for donor in donors {
            material.extend(identity(&donor.kernel).bytes());
            material.extend(donor.symbol_map()?.unwrap_or_default());
        }
        material.extend(base.key_material()?);
        material.extend(
            format!(
                "|{}|{}|{}|{}",
                crate::REVISION,
                env!("CARGO_PKG_VERSION"),
                kernel_collection::VERSION,
                kernelcache_unlink::VERSION
            )
            .bytes(),
        );
        Ok(sha256_hex(&material)[..16].to_string())
    }
}

fn identity(kernel: &KernelcacheFile) -> String {
    format!(
        "{}|{}|{}|{}|",
        kernel.file, kernel.sha256, kernel.decompressed_sha256, kernel.kdk
    )
}

fn parent(path: &Path) -> PathBuf {
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

fn manifests(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|error| MixError::Recipes(directory.to_path_buf(), error))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().join("manifest.json"))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    Ok(paths)
}

fn read_manifest<Manifest: for<'lt> Deserialize<'lt>>(path: &Path) -> Result<Manifest> {
    let bytes =
        std::fs::read(path).map_err(|error| MixError::Recipes(path.to_path_buf(), error))?;
    serde_json::from_slice(&bytes).map_err(|error| MixError::Manifest(path.to_path_buf(), error))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_ZERO: &[u8] = b"one kernelcache";

    fn write_recipe(root: &Path, id: &str, guest: Option<&str>, sha256: &str) {
        let directory = root.join("bases").join(id);
        std::fs::create_dir_all(&directory).unwrap();
        let guest = guest.map_or(String::new(), |guest| format!(r#""guest": "{guest}","#));
        std::fs::write(
            directory.join("manifest.json"),
            format!(
                r#"{{"id": "{id}", "productVersion": "1", "symbols": "symbols.json.gz", "kexts": "kexts.txt",
                    {guest} "donor": "d", "builderLayout": "kernel-last",
                    "kernel": {{"file": "kernelcache.release.vresearch101", "sha256": "{sha256}",
                    "decompressedSHA256": "other", "kdk": "KDK_1_1.kdk"}}}}"#
            ),
        )
        .unwrap();
        std::fs::write(directory.join("kexts.txt"), "com.apple.a\ncom.apple.b\n").unwrap();
        std::fs::write(directory.join("symbols.json.gz"), b"").unwrap();
    }

    #[test]
    fn a_recipe_is_chosen_by_the_digest_and_the_guest() {
        let root = tempfile::tempdir().unwrap();
        let sha256 = sha256_hex(BASE_ZERO);
        write_recipe(root.path(), "iphone", None, &sha256);
        write_recipe(root.path(), "watch", Some("watch"), &sha256);
        let recipes =
            Recipes::search([root.path().join("nowhere"), root.path().to_path_buf()]).unwrap();
        assert_eq!(recipes.base_for(BASE_ZERO, None).unwrap().id, "iphone");
        // An iPad shares the iPhone's recipe, a watch has its own.
        assert_eq!(
            recipes.base_for(BASE_ZERO, Some("iPad")).unwrap().id,
            "iphone"
        );
        assert_eq!(
            recipes.base_for(BASE_ZERO, Some("watch")).unwrap().id,
            "watch"
        );
        let error = recipes.base_for(b"another", None).unwrap_err();
        assert!(matches!(error, MixError::NoBase(..)));
        assert!(error.to_string().contains("iOS iphone"));
    }

    #[test]
    fn the_sources_default_to_the_base_and_its_donor() {
        let root = tempfile::tempdir().unwrap();
        write_recipe(root.path(), "iphone", None, "x");
        let base = Recipes::search([root.path().to_path_buf()])
            .unwrap()
            .bases()
            .unwrap()
            .remove(0);
        assert_eq!(base.kext_sources(), ["base", "d"]);
        assert_eq!(base.donors(), ["d"]);
        assert_eq!(
            base.kext_identifiers().unwrap(),
            ["com.apple.a", "com.apple.b"]
        );
    }

    #[test]
    fn a_donor_names_the_cloudos_it_is_read_from() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("donors/d");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("manifest.json"),
            r#"{"id": "d", "cloudOSSource": "https://example.test/c.ipsw",
                "kernel": {"file": "k", "sha256": "a", "decompressedSHA256": "b", "kdk": "KDK_1_1.kdk"}}"#,
        )
        .unwrap();
        let recipes = Recipes {
            root: root.path().to_path_buf(),
        };
        let donor = recipes.donor("d").unwrap();
        assert_eq!(
            donor.cloud_os_source.as_deref(),
            Some("https://example.test/c.ipsw")
        );
        assert_eq!(donor.kernel.decompressed_sha256, "b");
        assert!(matches!(recipes.donor("e"), Err(MixError::NoDonor(_))));
    }

    #[test]
    fn no_recipes_directory_is_not_searched_into() {
        let root = tempfile::tempdir().unwrap();
        assert!(Recipes::search([root.path().to_path_buf()]).is_none());
    }

    #[test]
    fn the_cache_key_follows_the_recipe_files() {
        let root = tempfile::tempdir().unwrap();
        write_recipe(root.path(), "iphone", None, "x");
        let recipes = Recipes::search([root.path().to_path_buf()]).unwrap();
        let base = recipes.bases().unwrap().remove(0);
        let before = recipes.cache_key(&base, &[]).unwrap();
        assert_eq!(before, recipes.cache_key(&base, &[]).unwrap());
        std::fs::write(base.directory.join("kexts.txt"), "com.apple.a\n").unwrap();
        assert_ne!(before, recipes.cache_key(&base, &[]).unwrap());
    }
}
