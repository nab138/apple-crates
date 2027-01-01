use super::*;
use sha2::{Digest, Sha256};

const MAIN: &str = "dyld_shared_cache_arm64e";
const START: u64 = 0x1_8000_0000;
const PAGE: usize = 0x4000;
const FILE_LEN: usize = 0x10000;
const SIGNATURE_AT: usize = 0xc000;
const HEADER_LEN: usize = 0x240;
// Where libfoo's export trie is, in the last file's mapping.
const LINKEDIT: u64 = 0x1_8010_0000;
const FOO: u64 = START + 0x4000;

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A cache file with a header, a mapping table and room for what the caller puts in.
fn cache_file(mappings: &[(u64, u64, u64)]) -> Vec<u8> {
    let mut bytes = vec![0; FILE_LEN];
    bytes[..16].copy_from_slice(b"dyld_v1  arm64e\0");
    put_u32(&mut bytes, 0x10, HEADER_LEN as u32);
    put_u32(&mut bytes, 0x14, mappings.len() as u32);
    for (index, (address, size, file_offset)) in mappings.iter().enumerate() {
        let at = HEADER_LEN + index * 32;
        put_u64(&mut bytes, at, *address);
        put_u64(&mut bytes, at + 8, *size);
        put_u64(&mut bytes, at + 16, *file_offset);
        put_u32(&mut bytes, at + 24, 5);
        put_u32(&mut bytes, at + 28, 5);
    }
    put_u64(&mut bytes, 0xe0, START);
    put_u64(&mut bytes, 0xe8, 0x10_0000);
    put_u64(&mut bytes, 0xf0, 0x2000_0000);
    bytes
}

/// A SuperBlob with one SHA-256 code directory over the first `SIGNATURE_AT` bytes, 16 KiB pages.
fn sign(bytes: &mut [u8]) {
    put_u64(bytes, 0x28, SIGNATURE_AT as u64);
    put_u64(bytes, 0x30, PAGE as u64);
    let slots = SIGNATURE_AT / PAGE;
    let signature = &mut bytes[SIGNATURE_AT..];
    signature[..4].copy_from_slice(&0xfade_0cc0u32.to_be_bytes());
    signature[4..8].copy_from_slice(&0x100u32.to_be_bytes());
    signature[8..12].copy_from_slice(&1u32.to_be_bytes());
    signature[16..20].copy_from_slice(&20u32.to_be_bytes());
    let directory = &mut signature[20..];
    directory[..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
    directory[8..12].copy_from_slice(&0x20400u32.to_be_bytes());
    directory[16..20].copy_from_slice(&0x58u32.to_be_bytes());
    directory[28..32].copy_from_slice(&(slots as u32).to_be_bytes());
    directory[32..36].copy_from_slice(&(SIGNATURE_AT as u32).to_be_bytes());
    directory[36] = 32;
    directory[37] = 2;
    directory[39] = 14;
    rehash(bytes);
}

/// Every slot of a signed file, from its pages.
fn rehash(bytes: &mut [u8]) {
    for page in 0..SIGNATURE_AT / PAGE {
        let hash = Sha256::digest(&bytes[page * PAGE..(page + 1) * PAGE]);
        let at = SIGNATURE_AT + 20 + 0x58 + page * 32;
        bytes[at..at + 32].copy_from_slice(&hash);
    }
}

fn macho_header() -> Vec<u8> {
    let mut commands = Vec::new();
    commands.extend_from_slice(&0x19u32.to_le_bytes());
    commands.extend_from_slice(&72u32.to_le_bytes());
    let mut name = [0; 16];
    name[..10].copy_from_slice(b"__LINKEDIT");
    commands.extend_from_slice(&name);
    for value in [LINKEDIT, 0x4000, 0x2000, 0x4000] {
        commands.extend_from_slice(&value.to_le_bytes());
    }
    commands.extend_from_slice(&[0; 16]);
    commands.extend_from_slice(&0x8000_0033u32.to_le_bytes());
    commands.extend_from_slice(&16u32.to_le_bytes());
    commands.extend_from_slice(&0x2100u32.to_le_bytes());
    commands.extend_from_slice(&0x100u32.to_le_bytes());

    let mut header = Vec::new();
    for value in [
        0xfeed_facf,
        0x0100_000c,
        0,
        6,
        2,
        commands.len() as u32,
        0,
        0,
    ] {
        header.extend_from_slice(&u32::to_le_bytes(value));
    }
    header.extend(commands);
    header
}

/// A cache of a main file, a sub-cache that continues it and one that holds __LINKEDIT, and
/// the `.symbols` file. libfoo's header is in the main file.
pub(crate) fn synthetic(with_symbols: bool) -> MemoryFiles {
    let mut main = cache_file(&[(START, 0xc000, 0)]);
    let suffixes = [".01", ".02.dyldlinkedit"];
    put_u32(&mut main, 0x188, 0x400);
    put_u32(&mut main, 0x18c, 2);
    for (index, suffix) in suffixes.iter().enumerate() {
        let at = 0x400 + index * 56;
        main[at] = index as u8 + 1;
        main[at + 24..at + 24 + suffix.len()].copy_from_slice(suffix.as_bytes());
    }
    if with_symbols {
        main[0x190] = 9;
    }
    put_u32(&mut main, 0x1c0, 0x500);
    put_u32(&mut main, 0x1c4, 1);
    put_u64(&mut main, 0x500, FOO);
    put_u32(&mut main, 0x500 + 24, 0x600);
    main[0x600..0x600 + 17].copy_from_slice(b"/usr/lib/libfoo.A");
    let header = macho_header();
    main[0x4000..0x4000 + header.len()].copy_from_slice(&header);
    sign(&mut main);

    // Two mappings that continue each other, after the main file's address range.
    let mut first = cache_file(&[
        (START + 0xc000, 0x4000, 0x4000),
        (START + 0x10000, 0x4000, 0x8000),
    ]);
    first[0x4000..0x4008].copy_from_slice(b"ABCDEFGH");
    first[0x7ffc..0x8004].copy_from_slice(b"seam0123");
    sign(&mut first);

    let mut linkedit = cache_file(&[(LINKEDIT, 0x8000, 0x4000)]);
    let trie = macho::write_export_trie(&[macho::Export {
        name: "_foo".to_string(),
        flags: 0,
        address: 0x1000,
        resolver: 0,
        reexport: None,
    }]);
    linkedit[0x4100..0x4100 + trie.len()].copy_from_slice(&trie);
    sign(&mut linkedit);

    let mut files = MemoryFiles::default();
    files.files.insert(MAIN.to_string(), main);
    files.files.insert(format!("{MAIN}.01"), first);
    files
        .files
        .insert(format!("{MAIN}.02.dyldlinkedit"), linkedit);
    if with_symbols {
        files
            .files
            .insert(format!("{MAIN}.symbols"), symbols_file());
    }
    files
}

fn symbols_file() -> Vec<u8> {
    let mut bytes = vec![0; 0x2000];
    bytes[..16].copy_from_slice(b"dyld_v1  arm64e\0");
    put_u64(&mut bytes, 0x48, 0x1000);
    let info = 0x1000;
    for (index, value) in [0x100, 3, 0x200, 0x40, 0x40, 1].into_iter().enumerate() {
        put_u32(&mut bytes, info + index * 4, value);
    }
    put_u64(&mut bytes, info + 0x40, FOO - START);
    put_u32(&mut bytes, info + 0x48, 0);
    put_u32(&mut bytes, info + 0x4c, 3);
    for (index, (name, address)) in [(1, FOO + 0x100), (10, FOO + 0x200), (1, 0)]
        .into_iter()
        .enumerate()
    {
        put_u32(&mut bytes, info + 0x100 + index * 16, name);
        put_u64(&mut bytes, info + 0x100 + index * 16 + 8, address);
    }
    bytes[info + 0x200..info + 0x200 + 21].copy_from_slice(b"\0_local_a\0-[Foo bar]\0");
    bytes
}

/// Every slot of every file matches its pages.
async fn assert_attested(cache: &SharedCache, files: &mut MemoryFiles) {
    let all: Vec<FileRange> = (0..cache.files.len())
        .map(|file| FileRange {
            file,
            offset: 0,
            length: SIGNATURE_AT as u64,
        })
        .collect();
    assert_eq!(cache.stale_slots(files, &all).await.unwrap(), []);
}

#[tokio::test]
async fn opens_every_file_and_merges_continuing_mappings() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    assert_eq!(cache.files.len(), 3);
    assert_eq!(cache.files[1].name, "dyld_shared_cache_arm64e.01");
    assert_eq!(cache.sub_caches[1].file_suffix, ".02.dyldlinkedit");
    assert_eq!(cache.main().header.shared_region_size, 0x10_0000);
    assert_eq!(cache.main().header.max_slide, 0x2000_0000);
    assert_eq!(cache.address_range(), START..LINKEDIT + 0x8000);
    // 0x180010000 is the second mapping of `.01`, which continues the first in file and address.
    assert_eq!(
        cache.locate(START + 0x10100),
        Some(Location {
            file: 1,
            offset: 0x8100
        })
    );
    assert_eq!(cache.address_of(1, 0x8100), Some(START + 0x10100));
    assert_eq!(cache.address_of(1, 0x100), None);
    assert_eq!(cache.locate(START + 0x20000), None);
    assert_eq!(
        cache.file_ranges(START + 0xbffc, 8).unwrap(),
        [
            FileRange {
                file: 0,
                offset: 0xbffc,
                length: 4
            },
            FileRange {
                file: 1,
                offset: 0x4000,
                length: 4
            }
        ]
    );
    assert!(matches!(
        cache.file_ranges(START + 0x1_0000_0000, 1),
        Err(Error::Unmapped { .. })
    ));
}

#[tokio::test]
async fn reads_across_the_seams() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    assert_eq!(
        cache.read(&mut files, START + 0xc000, 8).await.unwrap(),
        b"ABCDEFGH"
    );
    // The end of the first mapping of `.01` and the start of the second.
    assert_eq!(
        cache.read(&mut files, START + 0xfffc, 8).await.unwrap(),
        b"seam0123"
    );
    assert!(cache.read(&mut files, START + 0x13ffc, 8).await.is_err());
}

#[tokio::test]
async fn a_write_over_a_gap_writes_nothing() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let before = files.clone().files;
    // The end of `.01`'s second mapping, then nothing until __LINKEDIT.
    assert!(matches!(
        cache.write(&mut files, START + 0x13ffc, &[1; 16]).await,
        Err(Error::SpanUnmapped { .. })
    ));
    assert_eq!(files.files, before);
}

#[tokio::test]
async fn max_slide_is_written_and_its_page_reattested() {
    let mut files = synthetic(false);
    let mut cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let dirty = cache.set_max_slide(&mut files, 0).await.unwrap();
    assert_eq!((dirty.file, dirty.offset, dirty.length), (0, 0xf0, 8));
    assert_eq!(cache.main().header.max_slide, 0);
    assert_eq!(&files.files[MAIN][0xf0..0xf8], &[0; 8]);

    let updates = cache.reattest(&mut files, &[dirty]).await.unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!((updates[0].file, updates[0].page), (0, 0));
    assert_eq!(updates[0].slot_offset, SIGNATURE_AT as u64 + 20 + 0x58);
    assert_eq!(
        updates[0].new[..],
        Sha256::digest(&files.files[MAIN][..PAGE])[..]
    );
    assert_attested(&cache, &mut files).await;
    assert!(
        cache
            .reattest(&mut files, &[dirty])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_write_across_a_page_dirties_both_pages() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    // The seam between the first and second pages of the main file, and the one between the main
    // file and `.01`, which is a seam between files, not pages.
    let mut dirty = cache
        .write(&mut files, START + 0x3ffc, &[7; 8])
        .await
        .unwrap();
    dirty.extend(
        cache
            .write(&mut files, START + 0xbffc, &[9; 8])
            .await
            .unwrap(),
    );
    let stale = cache.stale_slots(&mut files, &dirty).await.unwrap();
    let pages: Vec<(usize, u64)> = stale.iter().map(|slot| (slot.file, slot.page)).collect();
    assert_eq!(pages, [(0, 0), (0, 1), (0, 2), (1, 1)]);

    let before = files.clone().files;
    cache.reattest(&mut files, &dirty).await.unwrap();
    // The hashes are the only bytes that changed, and 3 slots in a row are one run.
    assert_ne!(files.files[MAIN], before[MAIN]);
    assert_attested(&cache, &mut files).await;
}

#[tokio::test]
async fn a_dirty_range_the_signature_cannot_vouch_for_is_an_error() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let in_signature = FileRange {
        file: 0,
        offset: SIGNATURE_AT as u64 + 8,
        length: 4,
    };
    assert!(matches!(
        cache.reattest(&mut files, &[in_signature]).await,
        Err(Error::BeyondCodeSlots { .. } | Error::BeyondCodeLimit { .. })
    ));

    // An unsigned file: its header says there is no signature.
    let name = format!("{MAIN}.01");
    put_u64(files.files.get_mut(&name).unwrap(), 0x30, 0);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let dirty = FileRange {
        file: 1,
        offset: 0x4000,
        length: 1,
    };
    assert!(matches!(
        cache.reattest(&mut files, &[dirty]).await,
        Err(Error::NoCodeDirectory { .. })
    ));
}

#[tokio::test]
async fn overlapping_mappings_are_refused() {
    let mut files = synthetic(false);
    let name = format!("{MAIN}.01");
    put_u64(
        files.files.get_mut(&name).unwrap(),
        HEADER_LEN,
        START + 0xb000,
    );
    assert!(matches!(
        SharedCache::open(&mut files, MAIN).await,
        Err(Error::OverlappingMappings { .. })
    ));
}

#[tokio::test]
async fn a_file_that_is_not_a_cache_is_refused() {
    let mut files = synthetic(false);
    files.files.get_mut(MAIN).unwrap()[0] = b'x';
    assert!(matches!(
        SharedCache::open(&mut files, MAIN).await,
        Err(Error::NotACache { .. })
    ));
    assert!(matches!(
        SharedCache::open(&mut files, "absent").await,
        Err(Error::Files(FileError::NotFound { .. }))
    ));
}

#[tokio::test]
async fn header_edits_stay_inside_the_header() {
    let mut files = synthetic(false);
    let mut cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    assert!(matches!(
        cache
            .write_header(&mut files, 0, HEADER_LEN as u64 - 4, &[0; 8])
            .await,
        Err(Error::NoHeaderField { .. })
    ));
}

#[tokio::test]
async fn lists_images_and_resolves_exports_and_local_symbols() {
    let mut files = synthetic(true);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    assert_eq!(
        cache.symbols_file_name().unwrap(),
        "dyld_shared_cache_arm64e.symbols"
    );
    let resolver = SymbolResolver::open(&cache, &mut files).await.unwrap();
    assert_eq!(
        resolver.images,
        [Image {
            address: FOO,
            path: "/usr/lib/libfoo.A".to_string()
        }]
    );
    let path = "/usr/lib/libfoo.A";
    assert_eq!(
        resolver
            .address_of(&cache, &mut files, path, "_foo")
            .await
            .unwrap(),
        FOO + 0x1000
    );
    assert_eq!(
        resolver
            .address_of(&cache, &mut files, path, "_local_a")
            .await
            .unwrap(),
        FOO + 0x100
    );
    assert_eq!(
        resolver
            .address_of(&cache, &mut files, path, "-[Foo bar]")
            .await
            .unwrap(),
        FOO + 0x200
    );
    let symbols = resolver.symbols(&cache, &mut files, path).await.unwrap();
    assert_eq!(symbols.len(), 3);
    assert_eq!(symbols[0].source, Source::ExportTrie);
    assert!(matches!(
        resolver.address_of(&cache, &mut files, path, "_nope").await,
        Err(Error::SymbolNotFound { .. })
    ));
    assert!(matches!(
        resolver.image("/usr/lib/libbar.dylib"),
        Err(Error::ImageNotFound { .. })
    ));
}

#[tokio::test]
async fn a_cache_without_symbols_says_so() {
    let mut files = synthetic(false);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    assert_eq!(cache.symbols_file_name(), None);
    let resolver = SymbolResolver::open(&cache, &mut files).await.unwrap();
    assert!(resolver.local_symbols.is_none());
    assert!(
        resolver
            .address_of(&cache, &mut files, "/usr/lib/libfoo.A", "_foo")
            .await
            .is_ok()
    );
    assert!(matches!(
        resolver
            .address_of(&cache, &mut files, "/usr/lib/libfoo.A", "_local_a")
            .await,
        Err(Error::LocalSymbolsMissing { .. })
    ));
}

#[tokio::test]
async fn memory_files_refuse_to_grow() {
    let mut files = synthetic(false);
    assert!(matches!(
        files.write_range(MAIN, FILE_LEN as u64 - 2, &[0; 4]).await,
        Err(FileError::PastEnd { .. })
    ));
    assert!(
        files
            .read_range(MAIN, FILE_LEN as u64 - 2, 4)
            .await
            .unwrap()
            .len()
            == 2
    );
}
