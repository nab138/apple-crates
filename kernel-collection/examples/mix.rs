use kernel_collection::{BuildOptions, Im4pOptions, Kext, build, wrap_im4p};
use kernelcache_unlink::{KernelCollection, parse_known_symbols, unwrap_im4p};
use macho::Slice;
use plist::{Dictionary, Value};
use std::collections::BTreeMap;

fn prelink_info(collection: &[u8]) -> Dictionary {
    let slice = Slice::parse(collection.to_vec()).expect("a collection");
    let segment = slice
        .segments()
        .unwrap()
        .into_iter()
        .find(|segment| segment.name == "__PRELINK_INFO")
        .expect("a prelink info segment");
    let data = &collection
        [segment.file_offset as usize..(segment.file_offset + segment.file_size) as usize];
    let end = data
        .windows(8)
        .rposition(|window| window == b"</plist>")
        .unwrap()
        + 8;
    Value::from_reader(std::io::Cursor::new(&data[..end]))
        .unwrap()
        .into_dictionary()
        .unwrap()
}

struct Source {
    kernel: Option<Vec<u8>>,
    kexts: BTreeMap<String, Kext>,
    options: BuildOptions,
}

fn load(path: &str, symbols: &str) -> Source {
    let original = unwrap_im4p(&std::fs::read(path).unwrap()).unwrap();
    let known = parse_known_symbols(&std::fs::read(symbols).unwrap()).unwrap();
    load_bytes(&original, &known)
}

fn load_bytes(original: &[u8], known: &kernelcache_unlink::KnownSymbols) -> Source {
    let collection = KernelCollection::parse(original).unwrap();
    let images = collection.analyse(known).unwrap().extract_all().unwrap();
    let info = prelink_info(original);
    let mut plists: BTreeMap<String, Dictionary> = BTreeMap::new();
    for bundle in info["_PrelinkInfoDictionary"].as_array().unwrap() {
        let dictionary = bundle.as_dictionary().unwrap().clone();
        plists.insert(
            dictionary["CFBundleIdentifier"]
                .as_string()
                .unwrap()
                .to_string(),
            dictionary,
        );
    }
    let mut kernel = None;
    let mut kexts = BTreeMap::new();
    for image in &images {
        if image.entry_id == "com.apple.kernel" {
            kernel = Some(image.macho.clone());
        } else {
            let plist = plists
                .remove(&image.entry_id)
                .expect("a plist for the kext");
            let bundle_path = plist["_PrelinkBundlePath"].as_string().unwrap().to_string();
            let relative = plist["_PrelinkExecutableRelativePath"].as_string().unwrap();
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
    Source {
        kernel,
        kexts,
        options: BuildOptions::from_base(original).unwrap(),
    }
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let base = load(&arguments.next().unwrap(), &arguments.next().unwrap());
    let donor = load(&arguments.next().unwrap(), &arguments.next().unwrap());
    let list = std::fs::read_to_string(arguments.next().unwrap()).unwrap();
    let output = arguments.next();
    let mut kexts = Vec::new();
    let mut from_base = 0;
    let mut from_donor = 0;
    let mut missing = Vec::new();
    for id in list.lines().filter(|line| !line.is_empty()) {
        if let Some(kext) = base.kexts.get(id) {
            kexts.push(kext.clone());
            from_base += 1;
        } else if let Some(kext) = donor.kexts.get(id) {
            kexts.push(kext.clone());
            from_donor += 1;
        } else {
            missing.push(id.to_string());
        }
    }
    println!(
        "{} kexts: {from_base} from the base, {from_donor} from the donor, {} found nowhere {:?}",
        kexts.len(),
        missing.len(),
        missing
    );
    let options = base.options.clone();
    let _ = donor.kernel;
    match build(base.kernel.as_ref().unwrap(), &kexts, &options) {
        Ok(built) => {
            println!("linked {} bytes", built.len());
            let wrapped = wrap_im4p(&built, &Im4pOptions::default()).unwrap();
            println!(
                "IM4P {} bytes; re-unwraps: {}",
                wrapped.len(),
                unwrap_im4p(&wrapped).unwrap() == built
            );
            // Unlink the mix and link it again: the linker must reproduce its own output.
            let again = load_bytes(&built, &Default::default());
            let options = again.options.clone();
            let relinked_kexts: Vec<Kext> = again.kexts.values().cloned().collect();
            let relinked =
                build(again.kernel.as_ref().unwrap(), &relinked_kexts, &options).unwrap();
            println!(
                "{} kexts unlinked from the mix; relinking reproduces it: {}",
                relinked_kexts.len(),
                relinked == built
            );
            if relinked != built {
                let first = relinked.iter().zip(&built).position(|(l, r)| l != r);
                println!("first difference {first:?}");
            }
            if let Some(output) = output {
                std::fs::write(output, wrapped).unwrap();
            }
        }
        Err(error) => println!("link failed: {error}"),
    }
}
