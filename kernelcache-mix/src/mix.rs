use crate::error::{MixError, Result};
use crate::recipes::{BASE_SOURCE, Base, BuilderLayout, Donor, sha256_hex};
use crate::unlinked::{Unlinked, options};
use kernel_collection::{Im4pOptions, Kext, Layout, build, read_prelink_info, wrap_im4p};
use kernelcache_unlink::{KnownSymbols, parse_known_symbols, unwrap_im4p};
use std::collections::BTreeSet;

/// Bump when the steps change, so cached mixes are built again.
pub const REVISION: u32 = 1;

/// The bundles of KPI pseudo-kexts: they always come from the base, and a donor's are never taken.
const KPI_PREFIX: &str = "/System/Library/Extensions/System.kext";

/// A donor kernelcache, as shipped (IM4P or decompressed), for the donor's recipe.
pub struct DonorKernelcache {
    pub donor: Donor,
    pub kernelcache: Vec<u8>,
}

/// What a mix is made of, for a progress report.
pub struct Mix {
    /// The mixed kernelcache, an IM4P.
    pub im4p: Vec<u8>,
    /// How many kexts each source contributed.
    pub contributions: Vec<(String, usize)>,
}

/// Mix the research board's `kernelcache` (as shipped) with the donors' kexts as `base` says, and
/// wrap it as the `krnl` IM4P the restore takes. `progress` is told each step as it starts.
pub fn mix(
    base: &Base,
    kernelcache: &[u8],
    donors: &[DonorKernelcache],
    progress: &mut dyn FnMut(&str),
) -> Result<Mix> {
    let payload = decompressed(
        &base.kernel.file,
        kernelcache,
        &base.kernel.decompressed_sha256,
    )?;
    progress("Unlinking the research board kernelcache");
    let base_known = known(&base.id, Some(base.symbol_map()?))?;
    let base_kernel = Unlinked::new(&base.kernel.file, &payload, &base_known)?;

    let sources = base.kext_sources();
    let mut unlinked: Vec<Unlinked> = Vec::new();
    for source in &sources {
        if source == BASE_SOURCE {
            unlinked.push(Unlinked {
                kernel: Vec::new(),
                kexts: base_kernel.kexts.clone(),
            });
        } else {
            let donor = donors
                .iter()
                .find(|donor| &donor.donor.id == source)
                .ok_or_else(|| MixError::DonorMissing(source.clone()))?;
            let payload = decompressed(
                &donor.donor.kernel.file,
                &donor.kernelcache,
                &donor.donor.kernel.decompressed_sha256,
            )?;
            progress(&format!("Unlinking the donor kernelcache {source}"));
            let known = known(source, donor.donor.symbol_map()?)?;
            unlinked.push(Unlinked::new(&donor.donor.kernel.file, &payload, &known)?);
        }
    }

    let Selection {
        kexts,
        contributions,
    } = select(base, &sources, &unlinked)?;
    progress("Linking the kernelcache");
    let build_options = options(&payload)?;
    let layout = match base.builder_layout {
        BuilderLayout::KernelFirst => Layout::KernelFirst,
        BuilderLayout::KernelLast => Layout::KernelLast,
    };
    if build_options.layout != layout {
        // The base is what Apple linked, so its own layout is the one that boots.
        log::warn!(
            "The recipe {} says {layout:?}, but its kernelcache is linked {:?}: keeping the latter",
            base.id,
            build_options.layout
        );
    }
    let mut linked = build(&base_kernel.kernel, &kexts, &build_options)?;
    finalize(&mut linked, &payload, &base.kext_identifiers()?)?;
    let im4p = wrap_im4p(&linked, &Im4pOptions::default())?;
    Ok(Mix {
        im4p,
        contributions,
    })
}

struct Selection {
    kexts: Vec<Kext>,
    contributions: Vec<(String, usize)>,
}

/// The kexts of the mix, each from the source the recipe gives it.
fn select(base: &Base, sources: &[String], unlinked: &[Unlinked]) -> Result<Selection> {
    let wanted = base.kext_identifiers()?;
    let pinned = base.kext_overrides.clone().unwrap_or_default();
    for (id, source) in &pinned {
        if !wanted.contains(id) {
            return Err(MixError::Pinned(id.clone()));
        }
        if !sources.contains(source) {
            return Err(MixError::NoSource(base.id.clone(), source.clone()));
        }
    }
    let base_index = sources.iter().position(|source| source == BASE_SOURCE);
    let mut counts = vec![0; sources.len()];
    let mut kexts = Vec::new();
    let mut missing = Vec::new();
    for id in &wanted {
        let is_kpi = |index: usize| {
            unlinked[index]
                .kexts
                .get(id)
                .is_some_and(|kext| kext.bundle_path.starts_with(KPI_PREFIX))
        };
        let owner = if base_index.is_some_and(is_kpi) {
            base_index
        } else if let Some(source) = pinned.get(id) {
            let index = sources.iter().position(|candidate| candidate == source);
            if index.is_some_and(|index| unlinked[index].kexts.contains_key(id)) {
                index
            } else {
                return Err(MixError::Pinned(id.clone()));
            }
        } else {
            (0..sources.len()).find(|index| {
                unlinked[*index].kexts.contains_key(id)
                    && (Some(*index) == base_index || !is_kpi(*index))
            })
        };
        match owner {
            Some(index) => {
                counts[index] += 1;
                kexts.push(unlinked[index].kexts[id].clone());
            }
            None => missing.push(id.clone()),
        }
    }
    if missing.is_empty() {
        Ok(Selection {
            kexts,
            contributions: sources.iter().cloned().zip(counts).collect(),
        })
    } else {
        Err(MixError::MissingKexts(missing))
    }
}

/// vphone's checks of what the link made: every bundle is in it, and the CPU subtype is the base's.
fn finalize(linked: &mut [u8], original: &[u8], identifiers: &[String]) -> Result<()> {
    let info = read_prelink_info(linked)?;
    let present: BTreeSet<&str> = info
        .get("_PrelinkInfoDictionary")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|bundle| {
            bundle
                .as_dictionary()?
                .get("CFBundleIdentifier")?
                .as_string()
        })
        .collect();
    let missing: Vec<String> = identifiers
        .iter()
        .filter(|id| !present.contains(id.as_str()))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(MixError::Linked(missing));
    }
    // The builder is given the base's subtype, and the auth stubs of its kexts are removed by
    // default, which is what vphone's `KernelCollectionStubCalls` does after kmutil.
    if let (Some(from), Some(to)) = (original.get(8..12), linked.get_mut(8..12)) {
        to.copy_from_slice(from);
    }
    Ok(())
}

fn known(name: &str, map: Option<Vec<u8>>) -> Result<KnownSymbols> {
    map.map(|json| parse_known_symbols(&json))
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|error| MixError::Symbols(name.to_string(), error))
}

/// The kernel collection of a kernelcache, checked against the digest the recipe gives.
fn decompressed(name: &str, kernelcache: &[u8], sha256: &str) -> Result<Vec<u8>> {
    let payload =
        unwrap_im4p(kernelcache).map_err(|error| MixError::Unwrap(name.to_string(), error))?;
    let actual = sha256_hex(&payload);
    if actual == sha256 {
        Ok(payload)
    } else {
        Err(MixError::Digest(
            format!("the decompressed {name}"),
            actual,
            sha256.to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipes::KernelcacheFile;
    use plist::Dictionary;

    fn kext(id: &str, path: &str) -> Kext {
        Kext {
            bundle_id: id.to_string(),
            macho: None,
            info_plist: Dictionary::new(),
            bundle_path: path.to_string(),
            executable_path: String::new(),
        }
    }

    fn collection(kexts: &[(&str, &str)]) -> Unlinked {
        Unlinked {
            kernel: Vec::new(),
            kexts: kexts
                .iter()
                .map(|(id, path)| (id.to_string(), kext(id, path)))
                .collect(),
        }
    }

    fn recipe(sources: Option<Vec<&str>>, overrides: &[(&str, &str)], list: &str) -> Base {
        let root = tempfile::tempdir().unwrap().keep();
        std::fs::write(root.join("kexts.txt"), list).unwrap();
        Base {
            id: "test".to_string(),
            product_version: "1".to_string(),
            kernel: KernelcacheFile {
                file: "kernelcache".to_string(),
                sha256: String::new(),
                decompressed_sha256: String::new(),
                kdk: String::new(),
            },
            symbols: String::new(),
            kexts: "kexts.txt".to_string(),
            guest: None,
            sources: sources.map(|sources| sources.into_iter().map(String::from).collect()),
            kext_overrides: Some(
                overrides
                    .iter()
                    .map(|(id, source)| (id.to_string(), source.to_string()))
                    .collect(),
            ),
            donor: Some("d".to_string()),
            builder_layout: BuilderLayout::KernelLast,
            directory: root,
        }
    }

    const EXTENSIONS: &str = "/System/Library/Extensions";

    #[test]
    fn each_kext_comes_from_the_first_source_that_has_it() {
        let base = collection(&[
            ("a", &format!("{EXTENSIONS}/A.kext")),
            ("kpi", &format!("{EXTENSIONS}/System.kext/PlugIns/Kpi.kext")),
            ("research-only", &format!("{EXTENSIONS}/R.kext")),
        ]);
        let donor = collection(&[
            ("a", &format!("{EXTENSIONS}/A2.kext")),
            ("gpu", &format!("{EXTENSIONS}/Gpu.kext")),
            ("kpi", &format!("{EXTENSIONS}/System.kext/PlugIns/Kpi.kext")),
        ]);
        let recipe = recipe(None, &[], "a\nkpi\ngpu\n");
        let sources = recipe.kext_sources();
        let Selection {
            kexts,
            contributions,
        } = select(&recipe, &sources, &[base, donor]).unwrap();
        let paths: Vec<&str> = kexts.iter().map(|kext| kext.bundle_path.as_str()).collect();
        assert!(paths[0].ends_with("/A.kext"), "the base is first");
        assert!(paths[1].contains("System.kext"));
        assert!(paths[2].ends_with("/Gpu.kext"));
        assert_eq!(
            contributions,
            [("base".to_string(), 2), ("d".to_string(), 1)]
        );
    }

    #[test]
    fn an_override_takes_a_kext_from_the_source_it_names() {
        let base = collection(&[("a", &format!("{EXTENSIONS}/A.kext"))]);
        let donor = collection(&[("a", &format!("{EXTENSIONS}/A2.kext"))]);
        let recipe = recipe(None, &[("a", "d")], "a\n");
        let kexts = select(&recipe, &recipe.kext_sources(), &[base, donor])
            .unwrap()
            .kexts;
        assert!(kexts[0].bundle_path.ends_with("/A2.kext"));
    }

    #[test]
    fn a_kext_in_no_source_is_reported_with_the_rest() {
        let base = collection(&[("a", &format!("{EXTENSIONS}/A.kext"))]);
        let donor = collection(&[]);
        let recipe = recipe(None, &[], "a\nx\ny\n");
        match select(&recipe, &recipe.kext_sources(), &[base, donor]) {
            Err(MixError::MissingKexts(missing)) => assert_eq!(missing, ["x", "y"]),
            _ => panic!("the kexts are in none of the sources"),
        }
    }

    #[test]
    fn a_pin_to_a_source_without_the_kext_fails() {
        let base = collection(&[("a", &format!("{EXTENSIONS}/A.kext"))]);
        let donor = collection(&[]);
        let recipe = recipe(None, &[("a", "d")], "a\n");
        assert!(matches!(
            select(&recipe, &recipe.kext_sources(), &[base, donor]),
            Err(MixError::Pinned(_))
        ));
    }

    #[test]
    fn a_kernelcache_that_is_not_the_recipes_is_refused() {
        let error =
            decompressed("kernelcache", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0], "feed").unwrap_err();
        assert!(matches!(error, MixError::Digest(..) | MixError::Unwrap(..)));
    }
}
