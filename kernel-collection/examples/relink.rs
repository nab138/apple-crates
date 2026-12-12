use kernel_collection::{BuildOptions, Im4pOptions, Kext, build, detect_layout, wrap_im4p};
use kernelcache_unlink::{KernelCollection, unwrap_im4p};
use macho::Slice;
use plist::{Dictionary, Value};
use std::collections::BTreeMap;

/// The dictionaries of the collection's `__PRELINK_INFO`, with the builder's own keys.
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

struct Map {
    segments: Vec<(u64, u64, String)>,
}

impl Map {
    fn new(collection: &[u8]) -> Map {
        let slice = Slice::parse(collection.to_vec()).unwrap();
        let mut segments = Vec::new();
        for segment in slice.segments().unwrap() {
            segments.push((
                segment.file_offset,
                segment.file_size,
                format!("[{}]", segment.name),
            ));
        }
        for entry in slice.fileset_entries().unwrap() {
            let image = Slice::parse(collection[entry.file_offset as usize..].to_vec()).unwrap();
            for segment in image.segments().unwrap() {
                if segment.file_size != 0 {
                    segments.push((
                        segment.file_offset,
                        segment.file_size,
                        format!("{}:{}", entry.entry_id, segment.name),
                    ));
                }
            }
        }
        // Inner segments first so that they win.
        segments.sort_by_key(|(_, size, _)| *size);
        Map { segments }
    }

    fn name(&self, offset: u64) -> String {
        self.segments
            .iter()
            .find(|(start, size, _)| offset >= *start && offset < start + size)
            .map_or("?".to_string(), |(start, _, name)| {
                format!("{name}+{:#x}", offset - start)
            })
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("a kernelcache");
    let kernelcache = std::fs::read(&path).unwrap();
    let original = unwrap_im4p(&kernelcache).unwrap();
    let layout = detect_layout(&original).unwrap();
    println!("layout: {layout:?}");
    let collection = KernelCollection::parse(&original).unwrap();
    let images = collection.extract_all().unwrap();
    let info = prelink_info(&original);
    let bundles = info["_PrelinkInfoDictionary"].as_array().unwrap();
    let mut plists: BTreeMap<String, Dictionary> = BTreeMap::new();
    for bundle in bundles {
        let dictionary = bundle.as_dictionary().unwrap().clone();
        plists.insert(
            dictionary["CFBundleIdentifier"]
                .as_string()
                .unwrap()
                .to_string(),
            dictionary,
        );
    }
    let mut kernel = Vec::new();
    let mut kexts = Vec::new();
    for image in &images {
        if image.entry_id == "com.apple.kernel" {
            kernel = image.macho.clone();
        } else {
            let plist = plists
                .remove(&image.entry_id)
                .expect("a plist for the kext");
            let bundle_path = plist["_PrelinkBundlePath"].as_string().unwrap().to_string();
            let relative = plist["_PrelinkExecutableRelativePath"].as_string().unwrap();
            kexts.push(Kext {
                bundle_id: image.entry_id.clone(),
                macho: Some(image.macho.clone()),
                executable_path: format!("{bundle_path}/{relative}"),
                bundle_path,
                info_plist: plist,
            });
        }
    }
    for (id, plist) in plists {
        kexts.push(Kext {
            bundle_id: id,
            macho: None,
            executable_path: String::new(),
            bundle_path: plist["_PrelinkBundlePath"].as_string().unwrap().to_string(),
            info_plist: plist,
        });
    }
    let mut options = BuildOptions::from_base(&original).unwrap();
    // Keep the codeless kexts' paths as they were, rather than padded ones of the same length.
    options.volume_root_len = 0;
    println!("{} kexts, kernel {} bytes", kexts.len(), kernel.len());
    let built = match build(&kernel, &kexts, &options) {
        Ok(built) => built,
        Err(error) => {
            println!("build failed: {error}");
            std::process::exit(1);
        }
    };
    println!(
        "built {} bytes, original {} bytes",
        built.len(),
        original.len()
    );
    if let Some(out) = std::env::args().nth(2) {
        std::fs::write(out, &built).unwrap();
    }
    let wrapped = wrap_im4p(&built, &Im4pOptions::default()).unwrap();
    println!(
        "IM4P: {} bytes, original {} bytes, identical: {}",
        wrapped.len(),
        kernelcache.len(),
        wrapped == kernelcache
    );
    let first = wrapped
        .iter()
        .zip(&kernelcache)
        .position(|(left, right)| left != right);
    println!("first IM4P difference: {first:?}");
    let reparsed = unwrap_im4p(&wrapped).unwrap();
    println!(
        "our IM4P unwraps to the same collection: {}",
        reparsed == built
    );
    if let Some(out) = std::env::args().nth(3) {
        std::fs::write(out, &wrapped).unwrap();
    }
    let map = Map::new(&original);
    let common = built.len().min(original.len());
    let mut differing = 0usize;
    let mut by_region: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    for offset in 0..common {
        if built[offset] != original[offset] {
            differing += 1;
            let name = map.name(offset as u64);
            let key = name.split('+').next().unwrap().to_string();
            let entry = by_region.entry(key).or_insert((0, offset as u64));
            entry.0 += 1;
        }
    }
    println!("{differing} differing bytes");
    for (name, (count, first)) in by_region.iter().take(60) {
        println!(
            "  {name}: {count} bytes, first at {first:#x} ({})",
            map.name(*first)
        );
    }
}
