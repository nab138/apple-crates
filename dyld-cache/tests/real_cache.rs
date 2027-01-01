//! Against the iOS cache in `/srv/samba/Shared/dyld` (read-only: nothing here writes to it), which
//! has no `.symbols` file. Run with `cargo test -p dyld-cache -- --ignored`.
use dyld_cache::{DirectoryFiles, FileRange, MemoryFiles, SharedCache, SymbolResolver};

const DIRECTORY: &str = "/srv/samba/Shared/dyld";
const MAIN: &str = "dyld_shared_cache_arm64e";

#[tokio::test]
#[ignore]
async fn the_real_cache_opens_and_its_signatures_hold() {
    let mut files = DirectoryFiles::new(DIRECTORY);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let header = &cache.main().header;
    assert_eq!(header.shared_region_start, 0x1_8000_0000);
    assert_eq!(header.shared_region_size, 0x1_b9b1_4000);
    assert_eq!(header.max_slide, 0x2000_0000);
    assert_eq!(cache.files.len(), 80);
    assert_eq!(cache.sub_caches.len(), 79);
    assert!(cache.symbols_file_name().is_none());

    // Every mapping of a file is in the address space the cache says, both ways.
    for (index, file) in cache.files.iter().enumerate() {
        for mapping in file.mappings.iter().filter(|mapping| mapping.size != 0) {
            let location = cache.locate(mapping.address + mapping.size - 1).unwrap();
            assert_eq!(location.file, index, "{}", file.name);
            assert_eq!(location.offset, mapping.file_offset + mapping.size - 1);
            assert_eq!(
                cache.address_of(index, location.offset),
                Some(mapping.address + mapping.size - 1)
            );
        }
    }

    // The signature of the main file and of a few sub-caches covers their pages as they are.
    for file in [0, 1, 2, 25, 26, 79] {
        let directory = cache.code_directory(&mut files, file).await.unwrap();
        assert_eq!(directory.page_size, 0x4000);
        let dirty = FileRange {
            file,
            offset: 0,
            length: directory.code_limit,
        };
        let stale = cache.stale_slots(&mut files, &[dirty]).await.unwrap();
        assert!(
            stale.is_empty(),
            "{}: {} stale slots",
            cache.files[file].name,
            stale.len()
        );
    }
}

#[tokio::test]
#[ignore]
async fn the_real_cache_resolves_exports() {
    let mut files = DirectoryFiles::new(DIRECTORY);
    let cache = SharedCache::open(&mut files, MAIN).await.unwrap();
    let resolver = SymbolResolver::open(&cache, &mut files).await.unwrap();
    assert_eq!(resolver.images.len(), 4088);
    assert!(resolver.local_symbols.is_none());

    let malloc = resolver
        .address_of(
            &cache,
            &mut files,
            "/usr/lib/system/libsystem_malloc.dylib",
            "_malloc",
        )
        .await
        .unwrap();
    // A function of the image: in its mapping, and 4 bytes of it read through the flat space.
    let image = resolver
        .image("/usr/lib/system/libsystem_malloc.dylib")
        .unwrap();
    assert!(malloc > image.address);
    assert_eq!(cache.read(&mut files, malloc, 4).await.unwrap().len(), 4);
    assert_eq!(
        cache.read(&mut files, image.address, 4).await.unwrap(),
        [0xcf, 0xfa, 0xed, 0xfe]
    );
}

#[tokio::test]
#[ignore]
async fn maxslide_zero_on_a_copy_of_the_main_file() {
    let mut disk = DirectoryFiles::new(DIRECTORY);
    let mut cache = SharedCache::open(&mut disk, MAIN).await.unwrap();
    // Only the main file is copied (in memory): the edit and the new slot never touch the sample.
    let mut copy = MemoryFiles::default();
    let size = cache.main().header.code_signature_offset + cache.main().header.code_signature_size;
    let bytes = dyld_cache::CacheFiles::read_range(&mut disk, MAIN, 0, size as usize)
        .await
        .unwrap();
    copy.files.insert(MAIN.to_string(), bytes);

    let dirty = cache.set_max_slide(&mut copy, 0).await.unwrap();
    assert_eq!(cache.main().header.max_slide, 0);
    let updates = cache.reattest(&mut copy, &[dirty]).await.unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].page, 0);
    assert_ne!(updates[0].old, updates[0].new);
    assert!(
        cache
            .stale_slots(
                &mut copy,
                &[FileRange {
                    file: 0,
                    offset: 0,
                    length: 0xb4000
                }]
            )
            .await
            .unwrap()
            .is_empty()
    );
}
