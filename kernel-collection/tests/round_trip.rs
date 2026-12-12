// Needs real kernelcaches: `KC_FIXTURES=<directory> cargo test -p kernel-collection -- --ignored`.
// The mix test also needs `KC_RECIPES`, vphone-cli's `kernelcache_recipes` directory.

use kernel_collection::{BuildOptions, Im4pOptions, Kext, build, wrap_im4p};
use kernelcache_unlink::{KernelCollection, KnownSymbols, parse_known_symbols, unwrap_im4p};
use plist::Dictionary;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

struct Unlinked {
    kernel: Vec<u8>,
    kexts: BTreeMap<String, Kext>,
    options: BuildOptions,
}

fn unlink(original: &[u8], known: &KnownSymbols) -> Unlinked {
    let collection = KernelCollection::parse(original).expect("a kernel collection");
    let images = collection
        .analyse(known)
        .expect("an analysis")
        .extract_all()
        .expect("extracted images");
    let info = kernel_collection::read_prelink_info(original).expect("prelink info");
    let mut plists: BTreeMap<String, Dictionary> = info["_PrelinkInfoDictionary"]
        .as_array()
        .expect("bundles")
        .iter()
        .map(|bundle| {
            let dictionary = bundle.as_dictionary().expect("a bundle").clone();
            (
                dictionary["CFBundleIdentifier"]
                    .as_string()
                    .expect("an id")
                    .to_string(),
                dictionary,
            )
        })
        .collect();
    let mut kernel = Vec::new();
    let mut kexts = BTreeMap::new();
    for image in &images {
        if image.entry_id == "com.apple.kernel" {
            kernel = image.macho.clone();
        } else {
            let plist = plists
                .remove(&image.entry_id)
                .expect("a plist for the kext");
            let bundle_path = plist["_PrelinkBundlePath"].as_string().unwrap().to_string();
            let relative = plist["_PrelinkExecutableRelativePath"]
                .as_string()
                .unwrap()
                .to_string();
            kexts.insert(
                image.entry_id.clone(),
                Kext {
                    bundle_id: image.entry_id.clone(),
                    macho: Some(image.macho.clone()),
                    executable_path: format!("{bundle_path}/{relative}"),
                    bundle_path,
                    info_plist: plist,
                },
            );
        }
    }
    for (id, plist) in plists {
        kexts.insert(
            id.clone(),
            Kext {
                bundle_id: id,
                macho: None,
                executable_path: String::new(),
                bundle_path: plist["_PrelinkBundlePath"].as_string().unwrap().to_string(),
                info_plist: plist,
            },
        );
    }
    Unlinked {
        kernel,
        kexts,
        options: BuildOptions::from_base(original).expect("options"),
    }
}

fn fixtures() -> Vec<PathBuf> {
    let directory =
        std::env::var("KC_FIXTURES").expect("KC_FIXTURES names the kernelcache directory");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(".kernelcache.release."))
        })
        .collect();
    paths.sort();
    paths
}

#[test]
#[ignore = "needs the kernelcaches in KC_FIXTURES"]
fn unlinked_kernelcaches_link_to_themselves() {
    for path in fixtures() {
        let original = unwrap_im4p(&std::fs::read(&path).unwrap()).unwrap();
        let mut unlinked = unlink(&original, &KnownSymbols::new());
        // Keep the codeless kexts' paths as Apple's build root spelled them.
        unlinked.options.volume_root_len = 0;
        let kexts: Vec<Kext> = unlinked.kexts.values().cloned().collect();
        let built = build(&unlinked.kernel, &kexts, &unlinked.options).unwrap();
        assert!(
            built == original,
            "{} does not link back to itself",
            path.display()
        );
        let wrapped = wrap_im4p(&built, &Im4pOptions::default()).unwrap();
        assert_eq!(unwrap_im4p(&wrapped).unwrap(), built);
    }
}

fn gunzip(path: PathBuf) -> Vec<u8> {
    let output = std::process::Command::new("gunzip")
        .arg("-c")
        .arg(path)
        .output()
        .expect("gunzip");
    let mut bytes = Vec::new();
    output.stdout.as_slice().read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
#[ignore = "needs the kernelcaches in KC_FIXTURES and the recipes in KC_RECIPES"]
fn the_research_board_mixes_with_the_virtualisation_kexts() {
    let fixtures = PathBuf::from(std::env::var("KC_FIXTURES").unwrap());
    let recipes = PathBuf::from(std::env::var("KC_RECIPES").unwrap());
    let base_path = recipes.join("bases/26.4_23E246");
    let donor_path = recipes.join("donors/vphone600_26.4_23E5207q");
    let load = |name: &str, symbols: PathBuf| {
        let original = unwrap_im4p(&std::fs::read(fixtures.join(name)).unwrap()).unwrap();
        let known = parse_known_symbols(&gunzip(symbols)).unwrap();
        unlink(&original, &known)
    };
    let base = load(
        "23E244.kernelcache.release.vresearch101",
        base_path.join("symbols.json.gz"),
    );
    let donor = load(
        "23E5207q.kernelcache.release.vphone600",
        donor_path.join("symbols.json.gz"),
    );
    let list = std::fs::read_to_string(base_path.join("kexts.txt")).unwrap();
    let kexts: Vec<Kext> = list
        .lines()
        .filter(|line| !line.is_empty())
        .map(|id| {
            base.kexts
                .get(id)
                .or_else(|| donor.kexts.get(id))
                .unwrap_or_else(|| panic!("{id} is in neither collection"))
                .clone()
        })
        .collect();
    assert_eq!(kexts.len(), 160);
    let built = build(&base.kernel, &kexts, &base.options).unwrap();
    // Unlinking the mix and linking it again gives the mix back.
    let again = unlink(&built, &KnownSymbols::new());
    let again_kexts: Vec<Kext> = again.kexts.values().cloned().collect();
    assert_eq!(again_kexts.len(), 160);
    assert!(build(&again.kernel, &again_kexts, &again.options).unwrap() == built);
}

#[test]
#[ignore = "needs the kernelcaches in KC_FIXTURES"]
fn kmutils_additions_to_a_plist_are_reproduced() {
    for path in fixtures() {
        let original = unwrap_im4p(&std::fs::read(&path).unwrap()).unwrap();
        let collection = KernelCollection::parse(&original).unwrap();
        let images = collection.extract_all().unwrap();
        let unlinked = unlink(&original, &KnownSymbols::new());
        let mut checked = 0;
        let mut digests = 0;
        for image in images
            .iter()
            .filter(|image| image.entry_id != "com.apple.kernel")
        {
            let full = &unlinked.kexts[&image.entry_id].info_plist;
            let standalone = image.info_plist.clone().expect("the kext has a plist");
            let uuid = macho::Slice::parse(image.macho.clone())
                .unwrap()
                .uuid()
                .unwrap();
            let rebuilt = kernel_collection::kmutil_info_plist(&standalone, uuid);
            for key in ["CFBundleNumericVersion", "OSBundleUUID"] {
                assert_eq!(
                    rebuilt.get(key),
                    full.get(key),
                    "{key} of {}",
                    image.entry_id
                );
            }
            // The digest is of the plist on disk, which kmutil may change afterwards: only the
            // plists it left alone hash the same.
            digests += usize::from(rebuilt.get("_InfoPlistDigest") == full.get("_InfoPlistDigest"));
            checked += 1;
        }
        assert!(checked > 100);
        assert!(
            digests > checked / 5,
            "{digests} of {checked} digests match"
        );
    }
}
