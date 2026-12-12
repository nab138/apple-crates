//! Tests on real kernelcaches. They need the entries `examples/fetch_fixtures.rs` downloads, in
//! the directory `KC_FIXTURES` names, so they are ignored by default:
//! `KC_FIXTURES=... cargo test -p kernelcache-unlink --release -- --ignored`.
use kernelcache_unlink::{ExtractedImage, KernelCollection, parse_known_symbols, unwrap_im4p};
use macho::{
    ChainedFixups, Fixup, LC_DYLD_CHAINED_FIXUPS, LC_FUNCTION_STARTS, LC_SEGMENT_SPLIT_INFO,
    MH_EXECUTE, Slice,
};
use sha2::{Digest, Sha256};

const RESEARCH: &str = "23E244.kernelcache.release.vresearch101";
const BETA_RESEARCH: &str = "23E5207q.kernelcache.release.vresearch101";
const DONOR: &str = "23E5207q.kernelcache.release.vphone600";
const MH_KEXT_BUNDLE: u32 = 0xb;

fn fixture(name: &str) -> Vec<u8> {
    let directory = std::env::var("KC_FIXTURES").expect("KC_FIXTURES names the fixture directory");
    std::fs::read(format!("{directory}/{name}")).expect("the fixture is downloaded")
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unwrapped(name: &str) -> Vec<u8> {
    unwrap_im4p(&fixture(name)).expect("the kernelcache unwraps")
}

#[test]
#[ignore = "needs KC_FIXTURES"]
fn unwrapping_gives_the_recipes_hashes() {
    // From vphone-cli's kernelcache_recipes: the research base 26.4_23E246 shipped the same
    // kernelcache file as 23E244, and the donor is this very file.
    assert_eq!(
        sha256(&fixture(RESEARCH)),
        "79a43249ea047f23c2046c266ee3419d3223038dae9efe367dbb4fb1b1486cd1"
    );
    assert_eq!(
        sha256(&unwrapped(RESEARCH)),
        "e4de60cdf330adefedcc6d6eae1874cff83f955e9ca25191e31e918def8306d0"
    );
    assert_eq!(
        sha256(&fixture(DONOR)),
        "29b0d67ca805679a705e1558e126cedc64d17ab50f7b48cf9a77847dbe59b338"
    );
    assert_eq!(
        sha256(&unwrapped(DONOR)),
        "681801fe328b00ff8ec2e94a3d84bf9f9a7a1b954640d0c40f8dd02434270935"
    );
    // vphone's notes give the decompressed hash of the beta research kernel too.
    assert_eq!(
        sha256(&unwrapped(BETA_RESEARCH)),
        "fe345b332fc50586e21707be69accc63e7bc7a855178481a6436727cc24a4e8b"
    );
}

#[test]
#[ignore = "needs KC_FIXTURES"]
fn entries_match_the_notes() {
    // vphone's native_kdk_export.md: 144 images of the beta vphone600 kernelcache and 120 of the
    // beta vresearch101 one, both kernels included. The 23E244 kernelcache has one fewer.
    for (name, count) in [(DONOR, 144), (BETA_RESEARCH, 120), (RESEARCH, 119)] {
        let bytes = unwrapped(name);
        let collection = KernelCollection::parse(&bytes).unwrap();
        let entries: Vec<_> = collection.entries().collect();
        assert_eq!(entries.len(), count, "{name}");
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.identifier == "com.apple.kernel")
                .count(),
            1
        );
        assert!(
            entries
                .iter()
                .all(|entry| entry.range.start < entry.range.end && entry.range.end <= bytes.len())
        );
    }
}

/// What a Mach-O of the KDK must hold up to: every table re-parses and points inside the file.
fn check_image(image: &ExtractedImage) -> (usize, usize) {
    let name = &image.entry_id;
    let slice = Slice::parse(image.macho.clone()).unwrap_or_else(|error| panic!("{name}: {error}"));
    let file_type = slice.header().file_type();
    assert_eq!(
        file_type,
        if name == "com.apple.kernel" {
            MH_EXECUTE
        } else {
            MH_KEXT_BUNDLE
        },
        "{name}"
    );
    let segments = slice.segments().unwrap();
    assert!(
        segments.iter().any(|segment| segment.name == "__TEXT"),
        "{name}"
    );
    for segment in &segments {
        assert!(
            segment.file_range().end <= image.macho.len() as u64,
            "{name} {}",
            segment.name
        );
        for section in &segment.sections {
            if let Some(range) = section.file_range() {
                assert!(
                    range.end <= segment.file_range().end,
                    "{name} {}",
                    section.name
                );
            }
        }
    }
    let linkedit = segments
        .iter()
        .find(|segment| segment.name == "__LINKEDIT")
        .unwrap();
    assert_eq!(
        linkedit.file_range().end,
        image.macho.len() as u64,
        "{name} LINKEDIT ends the file"
    );
    let symbols = slice.symbols().unwrap();
    let indirect = slice.indirect_symbols().unwrap();
    assert!(
        indirect
            .iter()
            .all(|index| *index >= 0x4000_0000 || (*index as usize) < symbols.len()),
        "{name}"
    );
    assert!(
        slice.linkedit_data(LC_FUNCTION_STARTS).unwrap().is_some(),
        "{name}"
    );
    // The chained fixups: every chain decodes, binds name an import, rebases land in the image.
    let blob = slice
        .linkedit_data_bytes(LC_DYLD_CHAINED_FIXUPS)
        .unwrap()
        .unwrap();
    let fixups = ChainedFixups::parse(blob).unwrap();
    let base = segments
        .iter()
        .find(|segment| segment.name == "__TEXT")
        .unwrap()
        .vm_address;
    let (mut rebases, mut binds) = (0, 0);
    for (segment, starts) in segments.iter().zip(&fixups.segments) {
        if let Some(starts) = starts {
            let start = segment.file_offset as usize;
            let bytes = &image.macho[start..start + segment.file_size as usize];
            for (offset, fixup) in starts.fixups(bytes).unwrap() {
                assert!(offset < bytes.len());
                match fixup {
                    Fixup::Rebase { target, .. } => {
                        rebases += 1;
                        let address = base + (target & 0xffff_ffff_ffff);
                        assert!(
                            segments.iter().any(|segment| address >= segment.vm_address
                                && address <= segment.vm_address + segment.vm_size),
                            "{name}: a rebase to {address:#x} leaves the image"
                        );
                    }
                    Fixup::Bind { ordinal, .. } => {
                        binds += 1;
                        assert!((ordinal as usize) < fixups.imports.len(), "{name}");
                    }
                }
            }
        }
    }
    assert!(
        fixups.imports.iter().all(|import| !import.name.is_empty()),
        "{name}"
    );
    // The split info lists references between sections that exist.
    let references = slice
        .split_info()
        .unwrap()
        .unwrap_or_else(|| panic!("{name} has no split info"));
    let sections = slice.sections().unwrap().len() as u64;
    assert!(references.iter().all(|reference| reference.from_section <= sections && reference.to_section <= sections), "{name}");
    assert!(
        slice
            .linkedit_data(LC_SEGMENT_SPLIT_INFO)
            .unwrap()
            .is_some()
    );
    (rebases, binds)
}

fn extract_and_check(name: &str, symbols: Option<&str>) -> Vec<ExtractedImage> {
    let bytes = unwrapped(name);
    let collection = KernelCollection::parse(&bytes).unwrap();
    let known = symbols
        .map(|path| parse_known_symbols(&std::fs::read(path).unwrap()).unwrap())
        .unwrap_or_default();
    let analysis = collection.analyse(&known).unwrap();
    let images = analysis.extract_all().unwrap();
    assert_eq!(images.len(), collection.entries().count());
    let (mut rebases, mut binds) = (0, 0);
    for image in &images {
        let (r, b) = check_image(image);
        rebases += r;
        binds += b;
    }
    println!(
        "{name}: {} images, {rebases} rebases, {binds} binds",
        images.len()
    );
    assert!(rebases > 0 && binds > 0);
    images
}

#[test]
#[ignore = "needs KC_FIXTURES"]
fn every_research_image_reparses() {
    extract_and_check(RESEARCH, None);
    extract_and_check(BETA_RESEARCH, None);
}

#[test]
#[ignore = "needs KC_FIXTURES"]
fn every_donor_image_reparses() {
    extract_and_check(DONOR, std::env::var("KC_DONOR_SYMBOLS").ok().as_deref());
}

#[test]
#[ignore = "needs KC_FIXTURES"]
fn extraction_is_repeatable() {
    let first = extract_and_check(BETA_RESEARCH, None);
    let second = extract_and_check(BETA_RESEARCH, None);
    assert!(
        first
            .iter()
            .zip(&second)
            .all(|(a, b)| a.macho == b.macho && a.path == b.path)
    );
}

/// The donor's virtualisation kexts that the research kernelcache lacks, which the base recipe
/// 26.4_23E246 of vphone-cli lists in kexts.txt: the ones its mix takes from the donor.
const DONOR_KEXTS: [&str; 34] = [
    "com.apple.AUC",
    "com.apple.IOTextEncryptionFamily",
    "com.apple.driver.AppleActuatorDriver",
    "com.apple.driver.AppleEmbeddedAudioLibs",
    "com.apple.driver.AppleEmbeddedLightSensor",
    "com.apple.driver.AppleFirmwareUpdateKext",
    "com.apple.driver.AppleGameControllerPersonality",
    "com.apple.driver.AppleHIDKeyboard",
    "com.apple.driver.AppleHIDKeyboardEmbedded",
    "com.apple.driver.AppleInputDeviceSupport",
    "com.apple.driver.AppleM2ScalerParavirtDriver",
    "com.apple.driver.AppleMultitouchDriver",
    "com.apple.driver.AppleMultitouchSPI",
    "com.apple.driver.AppleSPU",
    "com.apple.driver.AppleTopCaseDriverV2",
    "com.apple.driver.AppleTopCaseHIDEventDriver",
    "com.apple.driver.AppleUSBCardReader",
    "com.apple.driver.AppleUSBMassStorageInterfaceNub",
    "com.apple.driver.AppleVideoToolboxParavirtualization",
    "com.apple.driver.AvpFairPlayDriver",
    "com.apple.driver.ExclavesAudioKext",
    "com.apple.driver.FairPlayIOKit",
    "com.apple.driver.IISAudioIsolatedStreamECProxy",
    "com.apple.driver.driverkit.serial",
    "com.apple.driver.usb.cdc.acm",
    "com.apple.driver.usb.serial",
    "com.apple.iokit.AppleARMIISAudio",
    "com.apple.iokit.AppleVirtIONeuralEngineDevice",
    "com.apple.iokit.IOGameControllerFamily",
    "com.apple.iokit.IOUSBMassStorageDriver",
    "com.apple.kec.AppleEncryptedArchive",
    "com.apple.nke.l2tp",
    "com.apple.nke.ppp",
    "com.apple.plugin.IOgPTPPlugin",
];

#[test]
#[ignore = "needs KC_FIXTURES"]
fn the_donor_kdk_has_the_virtualisation_kexts() {
    let bytes = unwrapped(DONOR);
    let collection = KernelCollection::parse(&bytes).unwrap();
    let analysis = collection.analyse(&Default::default()).unwrap();
    let kdk = analysis.kdk().unwrap();
    assert_eq!(kdk.name, "KDK_26.4_23E5207i.kdk");
    // 313 files, as vphone's KDK tree comparison counts the donor's.
    assert_eq!(kdk.files.len(), 313);
    let paths = kdk.bundle_paths();
    for identifier in DONOR_KEXTS {
        assert!(paths.contains_key(identifier), "{identifier}");
    }
    // The volume kmutil links: the kexts, System.kext, SystemVersion.plist and the kernel.
    let identifiers: Vec<String> = DONOR_KEXTS
        .iter()
        .map(|identifier| identifier.to_string())
        .collect();
    let volume = kdk.volume(&identifiers).unwrap();
    assert!(
        volume
            .files
            .contains_key("System/Library/Extensions/System.kext/Info.plist")
    );
    assert!(volume.files.contains_key(&volume.kernel));
    assert!(
        volume
            .files
            .keys()
            .any(|path| path.ends_with("AppleM2ScalerParavirtDriver"))
    );
    for image in DONOR_KEXTS
        .iter()
        .filter_map(|identifier| analysis.extract(identifier).ok())
    {
        check_image(&image);
    }
    let directory = std::env::temp_dir().join(format!("kc-unlink-volume-{}", std::process::id()));
    let kernel = volume.write(&directory).unwrap();
    assert!(kernel.is_file());
    std::fs::remove_dir_all(directory).unwrap();
}
