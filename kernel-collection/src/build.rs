// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: buildAppCache (5268),
// and kernel_collection_builder.cpp: runKernelCollectionBuilder. Licensed under the Apple Public
// Source License 2.0, see ../LICENSE.

use crate::adjust::adjust_image;
use crate::buffer::Buffer;
use crate::error::{BuildError, Result};
use crate::fixups::process_fixups;
use crate::header::{Thread, plan_header, unix_thread, update_linkedit_segment, write_header};
use crate::image::{Image, KERNEL_ID, dependency_closure};
use crate::layout::{RegionKind, assign_addresses, assign_segment_addresses, assign_segments};
use crate::linkedit::optimize_linkedit;
use crate::options::{BuildOptions, Kext};
use crate::prelink::{fill_prelink_info, initial_prelink_info, write_prelink_info};
use crate::stubs::{fips_sign, parse_stubs, rewrite_removed_stubs};
use crate::tracker::Tracker;
use crate::write_fixups::{collection_uuid, write_fixups};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;

fn find_chained_fixups_command(buffer: &Buffer) -> Option<usize> {
    let mut offset = 32;
    (0..buffer.u32(16)).find_map(|_| {
        let command = offset;
        offset += buffer.u32(command + 4) as usize;
        (buffer.u32(command) == macho::LC_DYLD_CHAINED_FIXUPS).then_some(command)
    })
}

/// Link `kernel` and `kexts` into a `MH_FILESET` kernel collection.
pub fn build(kernel: &[u8], kexts: &[Kext], options: &BuildOptions) -> Result<Vec<u8>> {
    let plists: BTreeMap<String, Dictionary> = kexts
        .iter()
        .map(|kext| (kext.bundle_id.clone(), kext.info_plist.clone()))
        .collect();
    let mut images = vec![Image::parse(
        KERNEL_ID.to_string(),
        kernel.to_vec(),
        None,
        Vec::new(),
        String::new(),
        String::new(),
    )?];
    for kext in kexts {
        if let Some(image) = Image::from_kext(kext, dependency_closure(&kext.bundle_id, &plists))? {
            images.push(image);
        }
    }
    // Apple's builder patches the vtables of a macOS kernel's kexts. This one does not.
    if images[0]
        .slice
        .build_version()?
        .is_some_and(|version| version.platform == macho::PLATFORM_MACOS)
    {
        return Err(BuildError::Unsupported(
            "vtable patching, which a macOS kernel needs".to_string(),
        ));
    }
    if !images[0].is_kernel {
        return Err(BuildError::Input {
            image: KERNEL_ID.to_string(),
            reason: "it is not a static executable".to_string(),
        });
    }
    // The kernel first, then the kexts by the path of their executable.
    images.sort_by(|left, right| {
        right
            .is_kernel
            .cmp(&left.is_kernel)
            .then_with(|| left.path.cmp(&right.path))
    });
    let mut codeless: Vec<&Kext> = kexts.iter().filter(|kext| kext.macho.is_none()).collect();
    codeless.sort_by(|left, right| left.bundle_id.cmp(&right.bundle_id));
    let codeless_ids: Vec<String> = codeless.iter().map(|kext| kext.bundle_id.clone()).collect();

    if options.remove_auth_stubs {
        parse_stubs(&mut images);
    }

    // Layout
    let mut prelink = initial_prelink_info(
        &images,
        &codeless,
        &options.extra_prelink_info,
        options.volume_root_len,
    );
    let prelink_xml_len = crate::plist_xml::dictionary_to_xml(&prelink).len() as u64;
    let mut regions = assign_segments(&mut images, options.layout, prelink_xml_len)?;
    let has_prelink_info = true;
    let thread = unix_thread(&images[0]);
    let header_layout = plan_header(&images, &regions, has_prelink_info, thread.as_deref());
    assign_addresses(&mut regions, header_layout.end, has_prelink_info)?;
    assign_segment_addresses(&mut images, &regions);

    let mut buffer = Buffer {
        bytes: vec![0; (regions.header_size + regions.buffer_size) as usize],
    };
    let cpu_subtype = match options.cpu_subtype {
        Some(subtype) => subtype,
        // arm64e with the kernel's pointer authentication ABI, which dyld's builder writes.
        None => 0xc000_0002u32 as i32,
    };
    write_header(
        &mut buffer,
        &images,
        &mut regions,
        &header_layout,
        thread.as_deref().map(|data| Thread {
            data,
            set_x16: options.set_thread_x16,
        }),
        cpu_subtype,
        options.platform,
    )?;

    // Copy the segments in, and adjust them for where they landed.
    for image in &images {
        for location in &image.locations {
            let source = image
                .data()
                .get(location.source_offset..location.source_offset + location.copy_size as usize)
                .ok_or_else(|| BuildError::Input {
                    image: image.id.clone(),
                    reason: "a segment is outside the file".to_string(),
                })?;
            buffer.bytes[location.buffer_offset..location.buffer_offset + source.len()]
                .copy_from_slice(source);
        }
    }
    let mut tracker = Tracker::default();
    let base_address = regions.base_address;
    for image in images.iter_mut() {
        adjust_image(image, &mut buffer, &mut tracker, base_address)?;
    }

    // The prelink info, now that the addresses are known.
    fill_prelink_info(&mut prelink, &images, &mut buffer, base_address)?;
    let prelink_region = regions.get(RegionKind::PrelinkInfo).clone();
    let prelink_offset = (prelink_region.address - base_address) as usize;
    let xml = write_prelink_info(&prelink, prelink_region.buffer_size)?;
    buffer.bytes[prelink_offset..prelink_offset + xml.len()].copy_from_slice(&xml);

    process_fixups(&images, &codeless_ids, &mut buffer, &mut tracker)?;

    if options.remove_auth_stubs {
        rewrite_removed_stubs(&images, &mut buffer)?;
    }
    // Sealing comes after the code last changed.
    fips_sign(&images, &mut buffer)?;

    optimize_linkedit(&images, &mut buffer, &mut regions, options.strip)?;
    update_linkedit_segment(&mut buffer, &header_layout, &regions);

    if let Some((offset, size)) =
        write_fixups(&mut buffer, &mut regions, &tracker, has_prelink_info)?
    {
        let command = find_chained_fixups_command(&buffer).ok_or_else(|| {
            BuildError::Layout("the collection header has no LC_DYLD_CHAINED_FIXUPS".to_string())
        })?;
        buffer.set_u32(command + 8, offset);
        buffer.set_u32(command + 12, size);
    }
    update_linkedit_segment(&mut buffer, &header_layout, &regions);

    // The id of the collection is a hash of it.
    let uuid = collection_uuid(&buffer, &regions, has_prelink_info);
    buffer.bytes[header_layout.uuid + 8..header_layout.uuid + 24].copy_from_slice(&uuid);
    prelink.insert("_PrelinkKCID".to_string(), Value::Data(uuid.to_vec()));
    let xml = write_prelink_info(&prelink, prelink_region.buffer_size)?;
    buffer.bytes[prelink_offset..prelink_offset + xml.len()].copy_from_slice(&xml);

    // The file: every region at its file offset.
    let mut file = vec![0u8; regions.file_size() as usize];
    for kind in regions.in_use(has_prelink_info) {
        let region = regions.get(kind);
        let start = (region.address - base_address) as usize;
        let size = region.size_in_use as usize;
        file[region.file_offset as usize..region.file_offset as usize + size]
            .copy_from_slice(&buffer.bytes[start..start + size]);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Layout;
    use crate::testing::{KERNEL_BASE, kernel, kext};
    use macho::{
        ChainedFixups, DYLD_CHAINED_PTR_64_KERNEL_CACHE, Fixup, LC_DYLD_CHAINED_FIXUPS, Slice,
        decode_pointer,
    };
    use plist::Value;

    fn kext_input(id: &str, executable: &str, base: u64, libraries: &[&str]) -> Kext {
        let mut libs = Dictionary::new();
        libraries.iter().for_each(|name| {
            libs.insert(name.to_string(), Value::String("1.0".to_string()));
        });
        let mut plist = Dictionary::new();
        plist.insert(
            "CFBundleIdentifier".to_string(),
            Value::String(id.to_string()),
        );
        plist.insert("OSBundleLibraries".to_string(), Value::Dictionary(libs));
        Kext {
            bundle_id: id.to_string(),
            macho: Some(kext(base)),
            info_plist: plist,
            bundle_path: format!("/System/Library/Extensions/{executable}.kext"),
            executable_path: format!("/System/Library/Extensions/{executable}.kext/{executable}"),
        }
    }

    fn link(layout: Layout) -> (Vec<u8>, Slice) {
        let kexts = [
            kext_input("com.example.b", "B", 0x1_0000, &["com.apple.kernel"]),
            kext_input("com.example.a", "A", 0x1_0000, &["com.apple.kernel"]),
        ];
        let built =
            build(&kernel(), &kexts, &BuildOptions::new(layout)).expect("a linked collection");
        let slice = Slice::parse(built.clone()).expect("a Mach-O");
        (built, slice)
    }

    fn text_exec(built: &[u8], file_offset: u64) -> u64 {
        Slice::parse(built[file_offset as usize..].to_vec())
            .unwrap()
            .segments()
            .unwrap()
            .into_iter()
            .find(|segment| segment.name == "__TEXT_EXEC")
            .unwrap()
            .vm_address
    }

    #[test]
    fn the_collection_is_a_fileset_with_sorted_entries() {
        let (_, slice) = link(Layout::KernelLast);
        assert!(slice.header().is_fileset());
        let ids: Vec<String> = slice
            .fileset_entries()
            .unwrap()
            .into_iter()
            .map(|entry| entry.entry_id)
            .collect();
        // The kernel first, then the kexts by executable path.
        assert_eq!(
            ids,
            vec!["com.apple.kernel", "com.example.a", "com.example.b"]
        );
        let names: Vec<String> = slice
            .segments()
            .unwrap()
            .into_iter()
            .map(|segment| segment.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "__TEXT",
                "__PRELINK_TEXT",
                "__TEXT_EXEC",
                "__PRELINK_INFO",
                "__DATA",
                "__LINKEDIT"
            ]
        );
    }

    #[test]
    fn the_kernel_code_moves_after_the_kexts_only_in_a_kernel_last_layout() {
        for (layout, kernel_after) in [(Layout::KernelFirst, false), (Layout::KernelLast, true)] {
            let (built, slice) = link(layout);
            let entries = slice.fileset_entries().unwrap();
            let kernel = text_exec(&built, entries[0].file_offset);
            let kext = text_exec(&built, entries[1].file_offset);
            assert_eq!(kernel > kext, kernel_after, "{layout:?}");
            // The collection is linked at the kernel's address either way.
            assert_eq!(slice.segments().unwrap()[0].vm_address, KERNEL_BASE);
        }
    }

    #[test]
    fn chained_fixups_point_where_the_code_and_symbols_landed() {
        let (built, slice) = link(Layout::KernelLast);
        let entries = slice.fileset_entries().unwrap();
        let segments = slice.segments().unwrap();
        let kernel_text = text_exec(&built, entries[0].file_offset);
        let kext_header = Slice::parse(built[entries[1].file_offset as usize..].to_vec()).unwrap();
        let kext_segments = kext_header.segments().unwrap();
        let find = |name: &str| {
            kext_segments
                .iter()
                .find(|segment| segment.name == name)
                .unwrap()
        };
        let data = find("__DATA");
        let kext_text = find("__TEXT_EXEC");

        let command = slice
            .linkedit_data(LC_DYLD_CHAINED_FIXUPS)
            .unwrap()
            .unwrap();
        let fixups = ChainedFixups::parse(
            &built[command.offset as usize..(command.offset + command.size) as usize],
        )
        .unwrap();
        let index = segments
            .iter()
            .position(|segment| segment.name == "__DATA")
            .unwrap();
        let starts = fixups.segments[index].as_ref().unwrap();
        assert_eq!(starts.pointer_format, DYLD_CHAINED_PTR_64_KERNEL_CACHE);
        let region = &built[segments[index].file_offset as usize
            ..(segments[index].file_offset + segments[index].file_size) as usize];
        let found = starts.fixups(region).unwrap();
        // The kernel's __DATA comes first and is empty of pointers; the kexts' follow.
        let at = (data.vm_address - segments[index].vm_address) as usize;
        let own: Vec<_> = found
            .iter()
            .filter(|(offset, _)| *offset >= at && *offset < at + 16)
            .collect();
        assert_eq!(own.len(), 2);
        let base = segments[0].vm_address;
        assert_eq!(
            own[0].1,
            Fixup::Rebase {
                target: kext_text.vm_address - base,
                high8: 0,
                cache_level: 0,
                auth: None
            }
        );
        let kfunc = kernel_text + 0x10;
        match own[1].1 {
            Fixup::Rebase {
                target,
                auth: Some(auth),
                ..
            } => {
                assert_eq!(target, kfunc - base);
                assert_eq!(
                    (auth.diversity, auth.address_diversified, auth.key),
                    (0x1234, true, 0)
                );
            }
            other => panic!("unexpected fixup {other:?}"),
        }
        // The first pointer chains to the second, 8 bytes on (2 strides of 4).
        let (_, next) = decode_pointer(
            DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            u64::from_le_bytes(region[at..at + 8].try_into().unwrap()),
        )
        .unwrap();
        assert_eq!(next, 2);
    }

    #[test]
    fn code_references_are_rewritten_for_the_new_addresses() {
        let (built, slice) = link(Layout::KernelLast);
        let entries = slice.fileset_entries().unwrap();
        let header = Slice::parse(built[entries[1].file_offset as usize..].to_vec()).unwrap();
        let segments = header.segments().unwrap();
        let text = segments
            .iter()
            .find(|segment| segment.name == "__TEXT_EXEC")
            .unwrap();
        let data = segments
            .iter()
            .find(|segment| segment.name == "__DATA")
            .unwrap();
        let at = text.file_offset as usize;
        let adrp = u32::from_le_bytes(built[at..at + 4].try_into().unwrap());
        let add = u32::from_le_bytes(built[at + 4..at + 8].try_into().unwrap());
        let immediate = ((adrp >> 29 & 3) | (adrp >> 5 & 0x7ffff) << 2) as i64;
        let pages = (data.vm_address >> 12) as i64 - (text.vm_address >> 12) as i64;
        assert_eq!(immediate, pages);
        assert_eq!(add >> 10 & 0xfff, (data.vm_address & 0xfff) as u32);
    }

    #[test]
    fn the_linkedit_is_shared_and_the_uuid_is_in_the_prelink_info() {
        let (built, slice) = link(Layout::KernelLast);
        let entries = slice.fileset_entries().unwrap();
        let top: Vec<_> = slice.segments().unwrap();
        let linkedit = top
            .iter()
            .find(|segment| segment.name == "__LINKEDIT")
            .unwrap();
        for entry in &entries {
            let image = Slice::parse(built[entry.file_offset as usize..].to_vec()).unwrap();
            let own = image
                .segments()
                .unwrap()
                .into_iter()
                .find(|segment| segment.name == "__LINKEDIT")
                .unwrap();
            assert_eq!(own.vm_address, linkedit.vm_address);
            assert_eq!(image.symtab().unwrap().unwrap().symbol_count, 0);
            assert!(
                image
                    .linkedit_data(LC_DYLD_CHAINED_FIXUPS)
                    .unwrap()
                    .is_none()
            );
        }
        let uuid = slice.uuid().unwrap().unwrap();
        let info = crate::prelink::read_prelink_info(&built).unwrap();
        assert_eq!(info["_PrelinkKCID"].as_data().unwrap(), &uuid);
        assert_eq!(info["_PrelinkInfoDictionary"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_missing_dependency_is_an_error() {
        let kexts = [kext_input(
            "com.example.a",
            "A",
            0x1_0000,
            &["com.example.missing"],
        )];
        let error = build(&kernel(), &kexts, &BuildOptions::new(Layout::KernelLast)).unwrap_err();
        assert!(
            matches!(error, BuildError::MissingDependency { .. }),
            "{error}"
        );
    }

    #[test]
    fn an_undefined_symbol_is_an_error() {
        let mut kexts = [kext_input(
            "com.example.a",
            "A",
            0x1_0000,
            &["com.apple.kernel"],
        )];
        // Nothing exports the kext's only import once the kernel is empty of it.
        kexts[0].info_plist.insert(
            "OSBundleLibraries".to_string(),
            Value::Dictionary(Dictionary::new()),
        );
        let error = build(&kernel(), &kexts, &BuildOptions::new(Layout::KernelLast)).unwrap_err();
        assert!(
            matches!(error, BuildError::UnresolvedSymbol { .. }),
            "{error}"
        );
    }

    #[test]
    fn the_same_inputs_link_to_the_same_bytes() {
        assert_eq!(link(Layout::KernelLast).0, link(Layout::KernelLast).0);
    }

    #[test]
    fn thread_x16_is_written_and_detected() {
        let kexts = [
            kext_input("com.example.b", "B", 0x1_0000, &["com.apple.kernel"]),
            kext_input("com.example.a", "A", 0x1_0000, &["com.apple.kernel"]),
        ];
        let thread_x16 = |built: &[u8]| {
            let slice = Slice::parse(built.to_vec()).unwrap();
            let thread = slice
                .load_commands()
                .into_iter()
                .find(|command| command.command == macho::LC_UNIXTHREAD)
                .unwrap();
            u64::from_le_bytes(
                thread.data[16 + 8 * 16..16 + 8 * 17]
                    .try_into()
                    .expect("eight bytes"),
            )
        };

        let (plain, _) = link(Layout::KernelLast);
        assert_eq!(thread_x16(&plain), 0);
        assert!(!BuildOptions::from_base(&plain).unwrap().set_thread_x16);

        let mut options = BuildOptions::new(Layout::KernelLast);
        options.set_thread_x16 = true;
        let with_x16 = build(&kernel(), &kexts, &options).unwrap();
        let slice = Slice::parse(with_x16.clone()).unwrap();
        let entries = slice.fileset_entries().unwrap();
        let kernel_text_exec = text_exec(&with_x16, entries[0].file_offset);
        assert_eq!(thread_x16(&with_x16), kernel_text_exec);
        assert!(BuildOptions::from_base(&with_x16).unwrap().set_thread_x16);
    }
}
