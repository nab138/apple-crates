//! A tiny kernel collection built with `macho::HeaderBuilder`: a kernel and two kexts, where the
//! first kext calls and points to the second.
use crate::{KernelCollection, KnownSymbols, unwrap_im4p};
use macho::{
    DysymtabCommand, FilesetEntry, HeaderBuilder, LC_DYLD_CHAINED_FIXUPS, LC_FUNCTION_STARTS,
    LC_SEGMENT_SPLIT_INFO, LinkeditData, MH_EXECUTE, MachO, SectionInfo, SegmentInfo,
    SymtabCommand, VM_PROT_READ, VM_PROT_WRITE,
};

const BASE: u64 = 0xffff_fe00_0700_0000;
const PAGE: u64 = 0x4000;
const ARM64E: i32 = 0x0100_000c;
const IN_CACHE: u32 = 0x8000_0000;
const KEXT_TEXT: u64 = 0x8000;
const OTHER_TEXT: u64 = 0x10000;
const LINKEDIT: u64 = 0x24000;

fn segment(name: &str, offset: u64, size: u64, sections: Vec<SectionInfo>) -> SegmentInfo {
    SegmentInfo {
        name: name.to_string(),
        vm_address: BASE + offset,
        vm_size: size,
        file_offset: offset,
        file_size: size,
        max_protection: VM_PROT_READ | VM_PROT_WRITE,
        init_protection: VM_PROT_READ,
        flags: 0,
        sections,
    }
}

fn section(segment_name: &str, name: &str, offset: u64, size: u64, flags: u32) -> SectionInfo {
    SectionInfo {
        name: name.to_string(),
        segment_name: segment_name.to_string(),
        address: BASE + offset,
        size,
        offset: offset as u32,
        alignment: 2,
        relocations_offset: 0,
        relocation_count: 0,
        flags,
        reserved1: 0,
        reserved2: 0,
        reserved3: 0,
    }
}

fn thread(pc: u64, x16: u64) -> Vec<u8> {
    let mut command = Vec::new();
    command.extend_from_slice(&5u32.to_le_bytes());
    command.extend_from_slice(&288u32.to_le_bytes());
    command.extend_from_slice(&6u32.to_le_bytes());
    command.extend_from_slice(&68u32.to_le_bytes());
    let mut registers = vec![0u8; 272];
    registers[16 * 8..16 * 8 + 8].copy_from_slice(&x16.to_le_bytes());
    registers[256..264].copy_from_slice(&pc.to_le_bytes());
    command.extend_from_slice(&registers);
    command
}

fn put(file: &mut [u8], offset: u64, bytes: &[u8]) {
    file[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
}

/// One fileset entry's header with its linkedit at `linkedit` (a collection file offset).
fn image(
    file_type: u32,
    segments: Vec<SegmentInfo>,
    linkedit: u64,
    extra: Vec<Vec<u8>>,
) -> Vec<u8> {
    let mut builder = HeaderBuilder::new(ARM64E, 2, file_type);
    builder.flags = IN_CACHE;
    for segment in segments {
        builder.add_command(segment.to_bytes().unwrap());
    }
    builder.add_command(
        segment("__LINKEDIT", linkedit, 0x1000, Vec::new())
            .to_bytes()
            .unwrap(),
    );
    builder.add_command(
        SymtabCommand {
            symbol_offset: linkedit as u32 + 0x100,
            symbol_count: 0,
            string_offset: linkedit as u32 + 0x100,
            string_size: 4,
        }
        .to_bytes(),
    );
    builder.add_command(DysymtabCommand::default().to_bytes());
    builder.add_command(
        LinkeditData {
            command: LC_FUNCTION_STARTS,
            offset: linkedit as u32,
            size: 4,
        }
        .to_bytes(),
    );
    extra
        .into_iter()
        .for_each(|command| builder.add_command(command));
    builder.build().unwrap()
}

/// The unwrapped collection. The first kext's `__text` calls the second kext's function, and
/// its `__data` points to that function and to its own code.
pub(crate) fn collection() -> Vec<u8> {
    collection_with_kernel_thread(None, BASE + 0x4400, 0)
}

fn collection_with_kernel_thread(text_exec: Option<u64>, pc: u64, x16: u64) -> Vec<u8> {
    let mut file = vec![0u8; (LINKEDIT + 0x10000) as usize];
    let mut kernel_segments = vec![segment("__TEXT", 0x4000, PAGE, Vec::new())];
    if let Some(offset) = text_exec {
        kernel_segments.push(segment("__TEXT_EXEC", offset, PAGE, Vec::new()));
    }
    let kernel = image(MH_EXECUTE, kernel_segments, LINKEDIT, vec![thread(pc, x16)]);
    put(&mut file, 0x4000, &kernel);
    let text = section("__TEXT", "__text", KEXT_TEXT + 0x400, 8, 0x8000_0400);
    let data = section("__DATA", "__data", KEXT_TEXT + 0x4100, 16, 0);
    let first = image(
        0xb,
        vec![
            segment("__TEXT", KEXT_TEXT, PAGE, vec![text]),
            segment("__DATA", KEXT_TEXT + PAGE, PAGE, vec![data]),
        ],
        LINKEDIT + 0x1000,
        Vec::new(),
    );
    put(&mut file, KEXT_TEXT, &first);
    let other_text = section("__TEXT", "__text", OTHER_TEXT + 0x400, 4, 0x8000_0400);
    let second = image(
        0xb,
        vec![segment("__TEXT", OTHER_TEXT, PAGE, vec![other_text])],
        LINKEDIT + 0x2000,
        Vec::new(),
    );
    put(&mut file, OTHER_TEXT, &second);
    // bl +(0x10100 - 0x8100); ret. The second kext's function is a ret.
    let call = 0x9400_0000u32 | ((OTHER_TEXT - KEXT_TEXT) / 4) as u32;
    put(
        &mut file,
        KEXT_TEXT + 0x400,
        &[call.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat(),
    );
    put(&mut file, OTHER_TEXT + 0x400, &0xd65f_03c0u32.to_le_bytes());
    // Function starts: one function at +0x400, then the end marker.
    for linkedit in [LINKEDIT, LINKEDIT + 0x1000, LINKEDIT + 0x2000] {
        put(&mut file, linkedit, &[0x80, 0x08, 0x00]);
        put(&mut file, linkedit + 0x100, &[0; 4]);
    }
    // The collection's chained fixups: one chain in the first kext's __data.
    let data_offset = KEXT_TEXT + PAGE + 0x100;
    let pointer = |target: u64, next: u64| (target - BASE) | next << 51;
    put(
        &mut file,
        data_offset,
        &pointer(BASE + OTHER_TEXT + 0x400, 2).to_le_bytes(),
    );
    put(
        &mut file,
        data_offset + 8,
        &pointer(BASE + KEXT_TEXT + 0x400 + 4, 0).to_le_bytes(),
    );
    let mut blob = vec![0u8; 32];
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&8u32.to_le_bytes());
    blob.extend_from_slice(&24u32.to_le_bytes());
    blob.extend_from_slice(&(PAGE as u16).to_le_bytes());
    blob.extend_from_slice(&8u16.to_le_bytes());
    blob.extend_from_slice(&(KEXT_TEXT + PAGE).to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&0x100u16.to_le_bytes());
    put(&mut file, LINKEDIT + 0x3000, &blob);
    let info = |identifier: &str, executable: &str, extra: &str| {
        format!(
            "<dict><key>CFBundleIdentifier</key><string>{identifier}</string>\
             <key>CFBundleExecutable</key><string>{executable}</string>\
             <key>DTPlatformName</key><string>iphoneos</string>\
             <key>DTPlatformVersion</key><string>1.0</string>\
             <key>DTPlatformBuild</key><string>1A1</string>{extra}</dict>"
        )
    };
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
         <key>_PrelinkInfoDictionary</key><array>{}{}{}</array></dict></plist>",
        info(
            "com.test.first",
            "First",
            "<key>_PrelinkBundlePath</key><string>/System/Library/Extensions/First.kext</string>\
             <key>_PrelinkExecutableRelativePath</key><string>First</string>\
             <key>OSBundleUUID</key><data>AAAAAAAAAAAAAAAAAAAAAA==</data>"
        ),
        info(
            "com.test.second",
            "Second",
            "<key>_PrelinkExecutableRelativePath</key><string>Second</string>"
        ),
        "<dict><key>CFBundleIdentifier</key><string>com.apple.kpi.test</string>\
         <key>CFBundleExecutable</key><string>Test</string><key>CFBundleVersion</key><string>1.2</string>\
         <key>OSKernelResource</key><true/>\
         <key>_PrelinkBundlePath</key><string>/System/Library/Extensions/System.kext/PlugIns/Test.kext</string></dict>"
    );
    put(&mut file, 0x20000, plist.as_bytes());
    let mut builder = HeaderBuilder::new(ARM64E, 2, macho::MH_FILESET);
    builder.add_command(
        segment("__TEXT", 0, 0x20000, Vec::new())
            .to_bytes()
            .unwrap(),
    );
    builder.add_command(
        segment("__PRELINK_INFO", 0x20000, PAGE, Vec::new())
            .to_bytes()
            .unwrap(),
    );
    builder.add_command(
        segment("__LINKEDIT", LINKEDIT, 0x10000, Vec::new())
            .to_bytes()
            .unwrap(),
    );
    builder.add_command(thread(pc, x16));
    builder.add_command(
        LinkeditData {
            command: LC_DYLD_CHAINED_FIXUPS,
            offset: (LINKEDIT + 0x3000) as u32,
            size: blob.len() as u32,
        }
        .to_bytes(),
    );
    for (identifier, offset) in [
        ("com.apple.kernel", 0x4000),
        ("com.test.first", KEXT_TEXT),
        ("com.test.second", OTHER_TEXT),
    ] {
        builder.add_command(
            FilesetEntry {
                entry_id: identifier.to_string(),
                vm_address: BASE + offset,
                file_offset: offset,
            }
            .to_bytes(),
        );
    }
    put(&mut file, 0, &builder.build().unwrap());
    file
}

#[test]
fn entries_have_ranges() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let entries: Vec<_> = collection.entries().collect();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.identifier.as_str())
            .collect::<Vec<_>>(),
        ["com.apple.kernel", "com.test.first", "com.test.second"]
    );
    assert_eq!(entries[1].range, 0x8000..0x10000);
    assert_eq!(entries[1].address, BASE + KEXT_TEXT);
}

#[test]
fn a_collection_that_is_not_a_fileset_is_refused() {
    let mut bytes = collection();
    bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    assert!(matches!(
        KernelCollection::parse(&bytes),
        Err(crate::Error::Unsupported(_))
    ));
    assert!(KernelCollection::parse(&bytes[..20]).is_err());
}

#[test]
fn unwrapping_leaves_a_collection_alone() {
    let bytes = collection();
    assert_eq!(unwrap_im4p(&bytes).unwrap(), bytes);
    assert!(unwrap_im4p(b"not an im4p").is_err());
}

#[test]
fn references_between_kexts_are_found() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let analysis = collection.analyse(&KnownSymbols::new()).unwrap();
    let references = analysis.references("com.test.first");
    let call = references
        .iter()
        .find(|reference| reference.kind == 7)
        .unwrap();
    assert_eq!(call.source, BASE + KEXT_TEXT + 0x400);
    assert_eq!(call.target, BASE + OTHER_TEXT + 0x400);
    let pointers: Vec<_> = references
        .iter()
        .filter(|reference| reference.kind == 2)
        .collect();
    assert_eq!(pointers.len(), 2);
    assert_eq!(pointers[0].target, BASE + OTHER_TEXT + 0x400);
    assert!(analysis.references("com.test.second").is_empty());
}

#[test]
fn the_first_kext_binds_the_second_and_rebases_itself() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let image = collection
        .analyse(&KnownSymbols::new())
        .unwrap()
        .extract("com.test.first")
        .unwrap();
    assert_eq!(image.path, "System/Library/Extensions/First.kext/First");
    let slice = MachO::parse(&image.macho).unwrap();
    let slice = &slice.slices()[0];
    assert_eq!(slice.header().file_type(), 0xb);
    let segments = slice.segments().unwrap();
    // Packed contiguously from address 0, as ld64 writes a kext.
    assert_eq!((segments[0].vm_address, segments[0].file_offset), (0, 0));
    assert_eq!(
        (segments[1].vm_address, segments[1].file_offset),
        (PAGE, PAGE)
    );
    let fixups = macho::ChainedFixups::parse(
        slice
            .linkedit_data_bytes(LC_DYLD_CHAINED_FIXUPS)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fixups.imports.len(), 1);
    assert_eq!(fixups.imports[0].name, "_kc.com.test.second.TEXT.text.f0");
    let data = &segments[1];
    let start = data.file_offset as usize;
    let chain = fixups.segments[1]
        .as_ref()
        .unwrap()
        .fixups(&image.macho[start..start + PAGE as usize])
        .unwrap();
    assert_eq!(chain.len(), 2);
    assert!(matches!(
        chain[0],
        (0x100, macho::Fixup::Bind { ordinal: 0, .. })
    ));
    assert!(matches!(
        chain[1],
        (0x108, macho::Fixup::Rebase { target: 0x404, .. })
    ));
    assert!(
        slice
            .linkedit_data(LC_SEGMENT_SPLIT_INFO)
            .unwrap()
            .is_some()
    );
    // The call was relocated out of the image: the import's name carries it now.
    let undefined: Vec<_> = slice
        .symbols()
        .unwrap()
        .into_iter()
        .filter(|symbol| symbol.is_undefined())
        .collect();
    assert_eq!(undefined.len(), 1);
    assert_eq!(undefined[0].name, "_kc.com.test.second.TEXT.text.f0");
}

#[test]
fn the_second_kext_exports_what_the_first_imports() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let image = collection
        .analyse(&KnownSymbols::new())
        .unwrap()
        .extract("com.test.second")
        .unwrap();
    let slice = MachO::parse(&image.macho).unwrap();
    let symbols = slice.slices()[0].symbols().unwrap();
    assert_eq!(symbols.len(), 1);
    assert_eq!(symbols[0].name, "_kc.com.test.second.TEXT.text.f0");
    assert!(symbols[0].is_external() && !symbols[0].is_undefined());
    // Without references the second kext keeps the cache's addresses.
    assert_eq!(symbols[0].value, BASE + OTHER_TEXT + 0x400);
}

#[test]
fn the_kernel_keeps_the_collections_thread() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let image = collection
        .analyse(&KnownSymbols::new())
        .unwrap()
        .extract("com.apple.kernel")
        .unwrap();
    assert_eq!(image.path, "System/Library/Kernels/kernel");
    assert!(image.info_plist.is_none());
    let slice = MachO::parse(&image.macho).unwrap();
    assert_eq!(slice.slices()[0].header().file_type(), MH_EXECUTE);
}

#[test]
fn an_ios_27_collection_clears_x16_when_it_names_text_exec() {
    let text_exec_offset = 0x18000;
    let text_exec = BASE + text_exec_offset;
    let pc = text_exec + 0x400;

    let extract_thread = |x16: u64| {
        let bytes = collection_with_kernel_thread(Some(text_exec_offset), pc, x16);
        let parsed = KernelCollection::parse(&bytes).unwrap();
        let image = parsed
            .analyse(&KnownSymbols::new())
            .unwrap()
            .extract("com.apple.kernel")
            .unwrap();
        let macho = MachO::parse(&image.macho).unwrap();
        let thread = macho.slices()[0]
            .load_commands()
            .into_iter()
            .find(|cmd| cmd.command == macho::LC_UNIXTHREAD)
            .unwrap();
        let x16_out = crate::bytes::get_u64(thread.data, 16 + 16 * 8);
        let pc_out = crate::bytes::get_u64(thread.data, 16 + 32 * 8);
        (x16_out, pc_out)
    };

    assert_eq!(extract_thread(text_exec), (0, pc));
    assert_eq!(extract_thread(0x1234), (0x1234, pc));
}

#[test]
fn an_unknown_entry_is_refused() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let analysis = collection.analyse(&KnownSymbols::new()).unwrap();
    assert!(matches!(
        analysis.extract("com.test.none"),
        Err(crate::Error::NoEntry(_))
    ));
}

#[test]
fn the_kdk_holds_bundles_pseudo_bundles_and_the_system_version() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let kdk = collection
        .analyse(&KnownSymbols::new())
        .unwrap()
        .kdk()
        .unwrap();
    assert_eq!(kdk.name, "KDK_1.0_1A1.kdk");
    let paths: Vec<&str> = kdk.files.keys().map(String::as_str).collect();
    for path in [
        "System/Library/Kernels/kernel",
        "System/Library/CoreServices/SystemVersion.plist",
        "System/Library/Extensions/First.kext/First",
        "System/Library/Extensions/First.kext/Info.plist",
        "System/Library/Extensions/com.test.second.kext/Info.plist",
        "System/Library/Extensions/System.kext/PlugIns/Test.kext/Test",
        "System/Library/Extensions/System.kext/Info.plist",
    ] {
        assert!(paths.contains(&path), "{path} is missing from {paths:?}");
    }
    let plist = plist::Value::from_reader(std::io::Cursor::new(
        &kdk.files["System/Library/Extensions/First.kext/Info.plist"],
    ))
    .unwrap()
    .into_dictionary()
    .unwrap();
    assert!(
        plist
            .keys()
            .all(|key| !key.starts_with("_Prelink") && key != "OSBundleUUID")
    );
    let bundles = kdk.bundle_paths();
    assert_eq!(bundles["com.test.first"], "First.kext");
    // The volume carries the listed kexts, the KPI bundles, and the kernel in a KDK of its own.
    let volume = kdk.volume(&["com.test.first".to_string()]).unwrap();
    assert!(
        volume
            .files
            .contains_key("System/Library/Extensions/First.kext/First")
    );
    assert!(
        !volume
            .files
            .contains_key("System/Library/Extensions/com.test.second.kext/Info.plist")
    );
    assert!(
        volume
            .files
            .contains_key("System/Library/Extensions/System.kext/Info.plist")
    );
    assert_eq!(
        volume.kernel,
        "Library/Developer/KDKs/KDK_1.0_1A1.kdk/System/Library/Kernels/kernel"
    );
    assert_eq!(volume.symlinks.len(), 1);
    assert!(kdk.volume(&["com.test.none".to_string()]).is_err());
}

#[test]
fn a_kdk_writes_a_tree_once() {
    let bytes = collection();
    let collection = KernelCollection::parse(&bytes).unwrap();
    let kdk = collection
        .analyse(&KnownSymbols::new())
        .unwrap()
        .kdk()
        .unwrap();
    let directory = std::env::temp_dir().join(format!("kernelcache-unlink-{}", std::process::id()));
    let path = kdk.write(&directory).unwrap();
    assert!(path.join("System/Library/Kernels/kernel").is_file());
    assert!(kdk.write(&directory).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}
