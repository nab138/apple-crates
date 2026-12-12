use plist::Dictionary;
use std::path::Path;

/// Read the entitlements of the executable's existing code signature, preferring its arm64 slice.
pub fn entitlements(executable: &[u8]) -> Option<Dictionary> {
    // XML only on purpose: entitlements are never binary, so the binary parser is never reached,
    // and I check the XML's depth before plist gets to recurse through it.
    apple_codesign_quick::find_macho_entitlements_xml(Path::new("executable"), executable)
        .ok()
        .flatten()
        .filter(|xml| crate::info::is_shallow(xml))
        .and_then(|xml| plist::from_reader_xml(xml).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Value;

    const FAT_MAGIC: u32 = 0xcafebabe;
    const FAT_MAGIC_64: u32 = 0xcafebabf;
    const MH_MAGIC: u32 = 0xfeedface;
    const MH_MAGIC_64: u32 = 0xfeedfacf;
    const CPU_TYPE_ARM64: u32 = 0x0100000c;
    const LC_CODE_SIGNATURE: u32 = 0x1d;
    const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade0cc0;
    const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade7171;
    const CSSLOT_ENTITLEMENTS: u32 = 5;
    const MAX_FAT_ARCH_COUNT: usize = macho::MAX_FAT_ARCH_COUNT;

    const CPU_TYPE_X86_64: u32 = 0x01000007;
    const CPU_TYPE_ARM: u32 = 0xc;
    const CPU_TYPE_POWERPC: u32 = 0x12;
    const ARM64_IDENTIFIER: &str = "ABCDE12345.com.example.app";
    const X86_64_IDENTIFIER: &str = "ABCDE12345.com.example.simulator";

    fn build_entitlements_xml(application_identifier: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>application-identifier</key>
	<string>{application_identifier}</string>
	<key>get-task-allow</key>
	<true/>
	<key>keychain-access-groups</key>
	<array>
		<string>ABCDE12345.*</string>
	</array>
</dict>
</plist>
"#
        )
    }

    fn build_expected_entitlements(application_identifier: &str) -> Dictionary {
        Dictionary::from_iter([
            (
                "application-identifier",
                Value::from(application_identifier),
            ),
            ("get-task-allow", Value::from(true)),
            (
                "keychain-access-groups",
                Value::from(vec![Value::from("ABCDE12345.*")]),
            ),
        ])
    }

    fn build_super_blob(entitlements_xml: &str) -> Vec<u8> {
        let blobs = [
            // CodeDirectory, requirements, entitlements, DER entitlements and the CMS signature, as codesign lays them out.
            (0, 0xfade0c02, vec![0; 40]),
            (2, 0xfade0c01, vec![0; 4]),
            (
                CSSLOT_ENTITLEMENTS,
                CSMAGIC_EMBEDDED_ENTITLEMENTS,
                entitlements_xml.as_bytes().to_vec(),
            ),
            (7, 0xfade7172, vec![0x70, 0x00]),
            (0x10000, 0xfade0b01, vec![]),
        ];
        let header_size = 12 + 8 * blobs.len();

        let mut index = Vec::new();
        let mut data = Vec::new();
        for (slot, magic, payload) in &blobs {
            index.extend(slot.to_be_bytes());
            index.extend(((header_size + data.len()) as u32).to_be_bytes());
            data.extend(magic.to_be_bytes());
            data.extend(((payload.len() + 8) as u32).to_be_bytes());
            data.extend(payload);
        }

        let header = [
            CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes(),
            ((header_size + data.len()) as u32).to_be_bytes(),
            (blobs.len() as u32).to_be_bytes(),
        ]
        .concat();
        [header, index, data].concat()
    }

    fn build_macho(
        cpu_type: u32,
        is_64_bit: bool,
        is_big_endian: bool,
        application_identifier: Option<&str>,
    ) -> Vec<u8> {
        let entitlements_xml = application_identifier.map(build_entitlements_xml);
        build_macho_with_entitlements_xml(
            cpu_type,
            is_64_bit,
            is_big_endian,
            entitlements_xml.as_deref(),
        )
    }

    fn build_macho_with_entitlements_xml(
        cpu_type: u32,
        is_64_bit: bool,
        is_big_endian: bool,
        entitlements_xml: Option<&str>,
    ) -> Vec<u8> {
        let word = |value: u32| {
            if is_big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let (magic, header_size, segment_command, segment_size) = if is_64_bit {
            (MH_MAGIC_64, 32, 0x19, 72)
        } else {
            (MH_MAGIC, 28, 0x1, 56)
        };
        let signature = entitlements_xml.map(build_super_blob);
        let text = vec![0xcc; 64];

        let commands_size = segment_size + if signature.is_some() { 16 } else { 0 };
        let signature_offset = (header_size + commands_size + text.len()).next_multiple_of(16);

        let mut commands = [word(segment_command), word(segment_size as u32)].concat();
        commands.resize(segment_size, 0);
        if let Some(signature) = &signature {
            commands.extend(
                [
                    word(LC_CODE_SIGNATURE),
                    word(16),
                    word(signature_offset as u32),
                    word(signature.len() as u32),
                ]
                .concat(),
            );
        }

        let mut macho = [
            word(magic),
            word(cpu_type),
            word(0),
            // MH_EXECUTE
            word(2),
            word(1 + signature.is_some() as u32),
            word(commands.len() as u32),
            word(0),
        ]
        .concat();
        if is_64_bit {
            macho.extend(word(0));
        }
        macho.extend(commands);
        macho.extend(text);
        if let Some(signature) = signature {
            macho.resize(signature_offset, 0);
            macho.extend(signature);
        }
        macho
    }

    fn build_fat(slices: &[(u32, Vec<u8>)], is_64_bit: bool) -> Vec<u8> {
        let (magic, arch_size) = if is_64_bit {
            (FAT_MAGIC_64, 32)
        } else {
            (FAT_MAGIC, 20)
        };
        let offsets: Vec<usize> = slices
            .iter()
            .scan(8 + arch_size * slices.len(), |end, (_, slice)| {
                let offset = end.next_multiple_of(64);
                *end = offset + slice.len();
                Some(offset)
            })
            .collect();

        let mut fat = [magic.to_be_bytes(), (slices.len() as u32).to_be_bytes()].concat();
        for ((cpu_type, slice), offset) in slices.iter().zip(&offsets) {
            fat.extend(cpu_type.to_be_bytes());
            fat.extend(0u32.to_be_bytes());
            if is_64_bit {
                fat.extend((*offset as u64).to_be_bytes());
                fat.extend((slice.len() as u64).to_be_bytes());
                fat.extend([6u32.to_be_bytes(), 0u32.to_be_bytes()].concat());
            } else {
                fat.extend((*offset as u32).to_be_bytes());
                fat.extend((slice.len() as u32).to_be_bytes());
                fat.extend(6u32.to_be_bytes());
            }
        }
        for ((_, slice), offset) in slices.iter().zip(&offsets) {
            fat.resize(*offset, 0);
            fat.extend(slice);
        }
        fat
    }

    fn build_arm64(application_identifier: Option<&str>) -> (u32, Vec<u8>) {
        (
            CPU_TYPE_ARM64,
            build_macho(CPU_TYPE_ARM64, true, false, application_identifier),
        )
    }

    fn build_x86_64(application_identifier: Option<&str>) -> (u32, Vec<u8>) {
        (
            CPU_TYPE_X86_64,
            build_macho(CPU_TYPE_X86_64, true, false, application_identifier),
        )
    }

    fn build_samples() -> Vec<Vec<u8>> {
        vec![
            build_arm64(Some(ARM64_IDENTIFIER)).1,
            build_macho(CPU_TYPE_ARM, false, false, Some(ARM64_IDENTIFIER)),
            build_fat(
                &[build_x86_64(None), build_arm64(Some(ARM64_IDENTIFIER))],
                false,
            ),
            build_fat(
                &[build_x86_64(None), build_arm64(Some(ARM64_IDENTIFIER))],
                true,
            ),
            build_fat(
                &[
                    build_x86_64(Some(X86_64_IDENTIFIER)),
                    build_arm64(Some(ARM64_IDENTIFIER)),
                ],
                false,
            ),
            build_fat(
                &[
                    build_x86_64(Some(X86_64_IDENTIFIER)),
                    build_arm64(Some(ARM64_IDENTIFIER)),
                ],
                true,
            ),
        ]
    }

    fn find_bytes(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
    }

    fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_be(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn reads_thin_arm64() {
        let macho = build_arm64(Some(ARM64_IDENTIFIER)).1;
        assert_eq!(
            entitlements(&macho),
            Some(build_expected_entitlements(ARM64_IDENTIFIER))
        );
    }

    #[test]
    fn reads_32_bit() {
        let macho = build_macho(CPU_TYPE_ARM, false, false, Some(ARM64_IDENTIFIER));
        assert_eq!(&macho[..4], &MH_MAGIC.to_le_bytes());
        assert_eq!(
            entitlements(&macho),
            Some(build_expected_entitlements(ARM64_IDENTIFIER))
        );
    }

    #[test]
    fn ignores_big_endian_files() {
        // Only PowerPC Macs ran big-endian Mach-Os; the macho crate doesn't read them.
        let macho = build_macho(CPU_TYPE_POWERPC, false, true, Some(ARM64_IDENTIFIER));
        assert_eq!(&macho[..4], &MH_MAGIC.to_be_bytes());
        assert_eq!(entitlements(&macho), None);
    }

    #[test]
    fn ignores_unsigned_and_foreign_files() {
        assert_eq!(entitlements(&build_arm64(None).1), None);
        assert_eq!(entitlements(&build_fat(&[build_x86_64(None)], false)), None);
        assert_eq!(entitlements(b"PK\x03\x04 not an executable"), None);
        assert_eq!(entitlements(&[]), None);

        // A fat slice is never fat itself, so I don't look inside one.
        let nested_fat = build_fat(&[build_arm64(Some(ARM64_IDENTIFIER))], false);
        assert_eq!(
            entitlements(&build_fat(&[(CPU_TYPE_ARM64, nested_fat)], false)),
            None
        );
    }

    #[test]
    fn skips_unsigned_x86_64_slice() {
        for is_64_bit in [false, true] {
            let fat = build_fat(
                &[build_x86_64(None), build_arm64(Some(ARM64_IDENTIFIER))],
                is_64_bit,
            );
            assert_eq!(
                entitlements(&fat),
                Some(build_expected_entitlements(ARM64_IDENTIFIER))
            );
        }
    }

    #[test]
    fn prefers_arm64_slice() {
        for is_64_bit in [false, true] {
            let x86_64_first = build_fat(
                &[
                    build_x86_64(Some(X86_64_IDENTIFIER)),
                    build_arm64(Some(ARM64_IDENTIFIER)),
                ],
                is_64_bit,
            );
            let arm64_first = build_fat(
                &[
                    build_arm64(Some(ARM64_IDENTIFIER)),
                    build_x86_64(Some(X86_64_IDENTIFIER)),
                ],
                is_64_bit,
            );
            assert_eq!(
                entitlements(&x86_64_first),
                Some(build_expected_entitlements(ARM64_IDENTIFIER))
            );
            assert_eq!(
                entitlements(&arm64_first),
                Some(build_expected_entitlements(ARM64_IDENTIFIER))
            );
        }
    }

    #[test]
    fn falls_back_to_other_slices() {
        let fat = build_fat(
            &[build_arm64(None), build_x86_64(Some(X86_64_IDENTIFIER))],
            false,
        );
        assert_eq!(
            entitlements(&fat),
            Some(build_expected_entitlements(X86_64_IDENTIFIER))
        );
    }

    #[test]
    fn does_not_fall_back_past_broken_arm64_entitlements() {
        let broken_arm64 = build_macho_with_entitlements_xml(
            CPU_TYPE_ARM64,
            true,
            false,
            Some("<plist><dict><key>"),
        );
        let fat = build_fat(
            &[
                build_x86_64(Some(X86_64_IDENTIFIER)),
                (CPU_TYPE_ARM64, broken_arm64),
            ],
            false,
        );
        assert_eq!(entitlements(&fat), None);
    }

    #[test]
    fn stops_at_fat_arch_limit() {
        let mut slices = vec![build_x86_64(None); MAX_FAT_ARCH_COUNT - 1];
        slices.push(build_arm64(Some(ARM64_IDENTIFIER)));
        assert_eq!(
            entitlements(&build_fat(&slices, false)),
            Some(build_expected_entitlements(ARM64_IDENTIFIER))
        );

        slices.insert(0, build_x86_64(None));
        assert_eq!(entitlements(&build_fat(&slices, false)), None);
    }

    #[test]
    fn refuses_deeply_nested_entitlements() {
        let build_nested = |depth: usize, opening: &str, closing: &str| {
            let entitlements_xml = format!(
                "<plist version=\"1.0\"><dict><key>nested</key>{}{}</dict></plist>",
                opening.repeat(depth),
                closing.repeat(depth)
            );
            let entitlements_xml = Some(entitlements_xml.as_str());
            build_macho_with_entitlements_xml(CPU_TYPE_ARM64, true, false, entitlements_xml)
        };

        // The outer dict takes one level.
        let shallow = build_nested(crate::MAX_PLIST_DEPTH - 1, "<array>", "</array>");
        assert!(entitlements(&shallow).is_some());
        let deep = build_nested(crate::MAX_PLIST_DEPTH, "<array>", "</array>");
        assert_eq!(entitlements(&deep), None);

        // plist would recurse through each of these until the stack overflows and the process aborts.
        for (opening, closing) in [
            ("<array>", "</array>"),
            ("<dict><key>nested</key>", "</dict>"),
            ("<array><!-- </array> -->", "</array>"),
            ("<array><![CDATA[</array>]]>", "</array>"),
        ] {
            assert_eq!(entitlements(&build_nested(100_000, opening, closing)), None);
        }
    }

    #[test]
    fn survives_hostile_load_commands() {
        let macho = build_arm64(Some(ARM64_IDENTIFIER)).1;
        let super_blob_offset = find_bytes(&macho, &CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        // The 64-bit header takes 32 bytes and the segment command before mine 72.
        let code_signature_command = 32 + 72;

        let mut ignored_by_command_count = macho.clone();
        write_u32_le(&mut ignored_by_command_count, 16, 1);
        assert_eq!(entitlements(&ignored_by_command_count), None);

        let mut outside_commands = macho.clone();
        write_u32_le(&mut outside_commands, 20, 72);
        assert_eq!(entitlements(&outside_commands), None);

        let mut cut_by_commands_size = macho.clone();
        write_u32_le(&mut cut_by_commands_size, 20, 72 + 12);
        assert_eq!(entitlements(&cut_by_commands_size), None);

        let mut headless_command = macho.clone();
        write_u32_le(&mut headless_command, code_signature_command + 4, 8);
        assert_eq!(entitlements(&headless_command), None);

        let mut overflowing_signature = macho.clone();
        write_u32_le(
            &mut overflowing_signature,
            code_signature_command + 8,
            u32::MAX,
        );
        write_u32_le(
            &mut overflowing_signature,
            code_signature_command + 12,
            u32::MAX,
        );
        assert_eq!(entitlements(&overflowing_signature), None);

        let mut signature_on_header = macho.clone();
        write_u32_le(&mut signature_on_header, code_signature_command + 8, 0);
        assert_eq!(entitlements(&signature_on_header), None);

        let mut duplicate_code_signature = macho.clone();
        write_u32_le(&mut duplicate_code_signature, 32, LC_CODE_SIGNATURE);
        assert_eq!(entitlements(&duplicate_code_signature), None);

        // The entitlements are the third blob in the index, which starts 12 bytes into the SuperBlob.
        let entitlements_index_offset = super_blob_offset + 12 + 2 * 8 + 4;
        for offset in [0, 12, u32::MAX] {
            let mut misplaced_entitlements = macho.clone();
            write_u32_be(
                &mut misplaced_entitlements,
                entitlements_index_offset,
                offset,
            );
            assert_eq!(entitlements(&misplaced_entitlements), None);
        }
    }

    #[test]
    fn survives_hostile_counts() {
        let macho = build_arm64(Some(ARM64_IDENTIFIER)).1;
        let super_blob_offset = find_bytes(&macho, &CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        let entitlements_offset = find_bytes(&macho, &CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());

        // Counts the data can't hold make the file malformed, rather than being read as far as
        // the data goes: the macho crate edits load commands too, and needs them to agree.
        let mut huge_command_count = macho.clone();
        write_u32_le(&mut huge_command_count, 16, u32::MAX);
        assert_eq!(entitlements(&huge_command_count), None);

        let mut empty_command = huge_command_count.clone();
        write_u32_le(&mut empty_command, 32 + 4, 0);
        assert_eq!(entitlements(&empty_command), None);

        let mut huge_commands_size = macho.clone();
        write_u32_le(&mut huge_commands_size, 20, u32::MAX);
        assert_eq!(entitlements(&huge_commands_size), None);

        let mut huge_blob_count = macho.clone();
        write_u32_be(&mut huge_blob_count, super_blob_offset + 8, u32::MAX);
        assert_eq!(entitlements(&huge_blob_count), None);

        let mut huge_super_blob = macho.clone();
        write_u32_be(&mut huge_super_blob, super_blob_offset + 4, u32::MAX);
        assert_eq!(entitlements(&huge_super_blob), None);

        let mut huge_entitlements = macho.clone();
        write_u32_be(&mut huge_entitlements, entitlements_offset + 4, u32::MAX);
        assert_eq!(entitlements(&huge_entitlements), None);

        let mut short_entitlements = macho.clone();
        write_u32_be(&mut short_entitlements, entitlements_offset + 4, 4);
        assert_eq!(entitlements(&short_entitlements), None);

        let fat = build_fat(
            &[build_x86_64(None), build_arm64(Some(ARM64_IDENTIFIER))],
            true,
        );
        let mut huge_arch_count = fat.clone();
        write_u32_be(&mut huge_arch_count, 4, u32::MAX);
        assert_eq!(entitlements(&huge_arch_count), None);

        // The arm64 slice is the second arch, which starts at 8 + 32, with its offset and size at 8 and 16 in there.
        let mut overflowing_slice = fat.clone();
        overflowing_slice[8 + 32 + 8..8 + 32 + 24].copy_from_slice(&[0xff; 16]);
        assert_eq!(entitlements(&overflowing_slice), None);
    }

    #[test]
    fn survives_truncation() {
        let allowed = [
            None,
            Some(build_expected_entitlements(ARM64_IDENTIFIER)),
            Some(build_expected_entitlements(X86_64_IDENTIFIER)),
        ];
        for sample in build_samples() {
            assert!(entitlements(&sample).is_some());
            for length in 0..sample.len() {
                assert!(allowed.contains(&entitlements(&sample[..length])));
            }
        }
    }

    #[test]
    fn survives_corruption() {
        // xorshift64, so the corruptions stay reproducible without another dependency.
        let mut state = 0x9e3779b97f4a7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for sample in build_samples() {
            for _ in 0..4000 {
                let mut corrupted = sample.clone();
                for _ in 0..1 + next() % 4 {
                    let offset = next() as usize % (corrupted.len() - 4);
                    let value = match next() % 6 {
                        0 => 0,
                        1 => u32::MAX,
                        2 => 0x7fffffff,
                        3 => corrupted.len() as u32,
                        4 => next() as u32 % 64,
                        _ => next() as u32,
                    };
                    if next() % 2 == 0 {
                        write_u32_be(&mut corrupted, offset, value);
                    } else {
                        write_u32_le(&mut corrupted, offset, value);
                    }
                }
                let _ = entitlements(&corrupted);
            }
        }
    }
}
