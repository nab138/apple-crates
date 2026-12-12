// Synthetic kernels and kexts for the tests. Licensed under the Apple Public Source License 2.0.

use macho::{
    ChainedFixups, ChainedImport, ChainedStarts, DYLD_CACHE_ADJ_V2_ARM64_ADRP,
    DYLD_CACHE_ADJ_V2_ARM64_OFF12, DYLD_CACHE_ADJ_V2_POINTER_64, DYLD_CHAINED_PTR_ARM64E_KERNEL,
    DYLD_CHAINED_PTR_START_NONE, DysymtabCommand, Fixup, HeaderBuilder, ImportsFormat,
    LC_DYLD_CHAINED_FIXUPS, LC_FUNCTION_STARTS, LC_SEGMENT_SPLIT_INFO, LinkeditData, MH_EXECUTE,
    MH_KEXT_BUNDLE, PointerAuth, SectionInfo, SegmentInfo, Symbol, SymtabCommand, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE, encode_pointer, encode_symbols, write_uleb128,
};

pub const KERNEL_BASE: u64 = 0xffff_fe00_0700_4000;
const LINKEDIT_AT: u64 = 0xc000;

fn section(
    segment: &str,
    name: &str,
    address: u64,
    size: u64,
    offset: u32,
    alignment: u32,
    flags: u32,
) -> SectionInfo {
    SectionInfo {
        name: name.to_string(),
        segment_name: segment.to_string(),
        address,
        size,
        offset,
        alignment,
        relocations_offset: 0,
        relocation_count: 0,
        flags,
        reserved1: 0,
        reserved2: 0,
        reserved3: 0,
    }
}

fn segment(
    name: &str,
    base: u64,
    at: u64,
    protection: i32,
    sections: Vec<SectionInfo>,
) -> SegmentInfo {
    SegmentInfo {
        name: name.to_string(),
        vm_address: base + at,
        vm_size: 0x4000,
        file_offset: at,
        file_size: if name == "__LINKEDIT" { 0x1000 } else { 0x4000 },
        max_protection: protection,
        init_protection: protection,
        flags: 0,
        sections,
    }
}

/// The split info stream for `(from, to, to offset, kind, from offset)` references.
pub fn split_info(references: &[(u64, u64, u64, u8, u64)]) -> Vec<u8> {
    let mut out = vec![0x7f];
    let mut pairs: Vec<(u64, u64)> = references.iter().map(|r| (r.0, r.1)).collect();
    pairs.sort();
    pairs.dedup();
    write_uleb128(&mut out, pairs.len() as u64);
    for (from, to) in pairs {
        write_uleb128(&mut out, from);
        write_uleb128(&mut out, to);
        let mut offsets: Vec<u64> = references
            .iter()
            .filter(|r| (r.0, r.1) == (from, to))
            .map(|r| r.2)
            .collect();
        offsets.sort();
        offsets.dedup();
        write_uleb128(&mut out, offsets.len() as u64);
        let mut last = 0;
        for offset in offsets {
            write_uleb128(&mut out, offset - last);
            last = offset;
            let mut kinds: Vec<u8> = references
                .iter()
                .filter(|r| (r.0, r.1, r.2) == (from, to, offset))
                .map(|r| r.3)
                .collect();
            kinds.sort();
            kinds.dedup();
            write_uleb128(&mut out, kinds.len() as u64);
            for kind in kinds {
                write_uleb128(&mut out, u64::from(kind));
                let mut froms: Vec<u64> = references
                    .iter()
                    .filter(|r| (r.0, r.1, r.2, r.3) == (from, to, offset, kind))
                    .map(|r| r.4)
                    .collect();
                froms.sort();
                write_uleb128(&mut out, froms.len() as u64);
                let mut previous = 0;
                for from_offset in froms {
                    write_uleb128(&mut out, from_offset - previous);
                    previous = from_offset;
                }
            }
        }
    }
    out
}

struct Parts {
    file_type: u32,
    base: u64,
    sections: [Vec<SectionInfo>; 3],
    split: Vec<u8>,
    symbols: Vec<Symbol>,
    function_starts: Vec<u8>,
    chained_fixups: Option<Vec<u8>>,
    thread: Option<Vec<u8>>,
    patches: Vec<(usize, Vec<u8>)>,
}

fn assemble(parts: Parts) -> Vec<u8> {
    let segments = [
        segment(
            "__TEXT",
            parts.base,
            0,
            VM_PROT_READ,
            parts.sections[0].clone(),
        ),
        segment(
            "__TEXT_EXEC",
            parts.base,
            0x4000,
            VM_PROT_READ | VM_PROT_EXECUTE,
            parts.sections[1].clone(),
        ),
        segment(
            "__DATA",
            parts.base,
            0x8000,
            VM_PROT_READ | VM_PROT_WRITE,
            parts.sections[2].clone(),
        ),
        segment(
            "__LINKEDIT",
            parts.base,
            LINKEDIT_AT,
            VM_PROT_READ,
            Vec::new(),
        ),
    ];
    let encoded = encode_symbols(&parts.symbols).expect("encodable symbols");
    let mut linkedit = Vec::new();
    let mut place = |bytes: &[u8]| {
        let at = LINKEDIT_AT as u32 + linkedit.len() as u32;
        linkedit.extend_from_slice(bytes);
        linkedit.resize(linkedit.len().next_multiple_of(8), 0);
        (at, bytes.len() as u32)
    };
    let split = place(&parts.split);
    let starts = place(&parts.function_starts);
    let chained = parts.chained_fixups.as_ref().map(|bytes| place(bytes));
    let nlist = place(&encoded.nlist);
    let strings = place(&encoded.strings);
    let mut header = HeaderBuilder::new(0x0100_000c, -0x3fff_fffe, parts.file_type);
    segments
        .iter()
        .for_each(|segment| header.add_command(segment.to_bytes().expect("encodable segment")));
    header.add_command(
        SymtabCommand {
            symbol_offset: nlist.0,
            symbol_count: parts.symbols.len() as u32,
            string_offset: strings.0,
            string_size: strings.1,
        }
        .to_bytes(),
    );
    header.add_command(
        DysymtabCommand {
            local_index: 0,
            local_count: 0,
            external_index: 0,
            external_count: parts.symbols.len() as u32,
            undefined_index: parts.symbols.len() as u32,
            undefined_count: 0,
            toc_offset: 0,
            toc_count: 0,
            module_table_offset: 0,
            module_table_count: 0,
            external_reference_offset: 0,
            external_reference_count: 0,
            indirect_symbol_offset: 0,
            indirect_symbol_count: 0,
            external_relocation_offset: 0,
            external_relocation_count: 0,
            local_relocation_offset: 0,
            local_relocation_count: 0,
        }
        .to_bytes(),
    );
    header.add_command(
        LinkeditData {
            command: LC_SEGMENT_SPLIT_INFO,
            offset: split.0,
            size: split.1,
        }
        .to_bytes(),
    );
    header.add_command(
        LinkeditData {
            command: LC_FUNCTION_STARTS,
            offset: starts.0,
            size: starts.1,
        }
        .to_bytes(),
    );
    if let Some(chained) = chained {
        header.add_command(
            LinkeditData {
                command: LC_DYLD_CHAINED_FIXUPS,
                offset: chained.0,
                size: chained.1,
            }
            .to_bytes(),
        );
    }
    if let Some(thread) = &parts.thread {
        header.add_command(thread.clone());
    }
    let mut file = vec![0u8; (LINKEDIT_AT + 0x1000) as usize];
    let header = header.build().expect("a header");
    file[..header.len()].copy_from_slice(&header);
    file[LINKEDIT_AT as usize..LINKEDIT_AT as usize + linkedit.len()].copy_from_slice(&linkedit);
    for (at, bytes) in parts.patches {
        file[at..at + bytes.len()].copy_from_slice(&bytes);
    }
    file
}

fn symbol(name: &str, section: u8, value: u64) -> Symbol {
    Symbol {
        name: name.to_string(),
        kind: macho::N_SECT | macho::N_EXT,
        section,
        description: 0,
        value,
    }
}

/// A kernel with `_kfunc` at the start of the second half of its `__TEXT_EXEC,__text`.
pub fn kernel() -> Vec<u8> {
    let mut thread = vec![0u8; 288];
    thread[0..4].copy_from_slice(&5u32.to_le_bytes());
    thread[4..8].copy_from_slice(&288u32.to_le_bytes());
    thread[8..12].copy_from_slice(&6u32.to_le_bytes());
    thread[12..16].copy_from_slice(&68u32.to_le_bytes());
    thread[16 + 8 * 32..16 + 8 * 33].copy_from_slice(&(KERNEL_BASE + 0x4000).to_le_bytes());
    assemble(Parts {
        file_type: MH_EXECUTE,
        base: KERNEL_BASE,
        sections: [
            vec![section(
                "__TEXT",
                "__cstring",
                KERNEL_BASE + 0x1000,
                0x10,
                0x1000,
                0,
                0x2,
            )],
            vec![section(
                "__TEXT_EXEC",
                "__text",
                KERNEL_BASE + 0x4000,
                0x20,
                0x4000,
                2,
                0x8000_0400,
            )],
            vec![section(
                "__DATA",
                "__data",
                KERNEL_BASE + 0x8000,
                0x10,
                0x8000,
                3,
                0,
            )],
        ],
        split: split_info(&[]),
        // Sections are numbered across segments: __cstring 1, __text 2, __data 3.
        symbols: vec![symbol("_kfunc", 2, KERNEL_BASE + 0x4010)],
        function_starts: {
            let mut starts = Vec::new();
            write_uleb128(&mut starts, 0x4000);
            starts.push(0);
            starts
        },
        chained_fixups: None,
        thread: Some(thread),
        patches: Vec::new(),
    })
}

/// A kext whose code reaches its data with an ADRP and an ADD, and whose data holds a
/// pointer to its code and a pointer signed with key IA to the kernel's `_kfunc`.
pub fn kext(base: u64) -> Vec<u8> {
    let mut data = Vec::new();
    let rebase = Fixup::Rebase {
        target: 0x4000,
        high8: 0,
        cache_level: 0,
        auth: None,
    };
    let bind = Fixup::Bind {
        ordinal: 0,
        addend: 0,
        auth: Some(PointerAuth {
            diversity: 0x1234,
            address_diversified: true,
            key: 0,
        }),
    };
    data.extend(
        encode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, &rebase, 2)
            .expect("a rebase")
            .to_le_bytes(),
    );
    data.extend(
        encode_pointer(DYLD_CHAINED_PTR_ARM64E_KERNEL, &bind, 0)
            .expect("a bind")
            .to_le_bytes(),
    );
    // adrp x0, <__data page>; add x0, x0, #<__data offset>; ret
    let mut code = Vec::new();
    let pages = ((base + 0x8000) >> 12) - ((base + 0x4000) >> 12);
    let adrp: u32 = 0x9000_0000 | (((pages & 3) as u32) << 29) | (((pages >> 2) as u32) << 5);
    code.extend(adrp.to_le_bytes());
    code.extend(0x9100_0000u32.to_le_bytes());
    code.extend(0xd65f_03c0u32.to_le_bytes());
    let starts = ChainedStarts {
        page_size: 0x1000,
        pointer_format: DYLD_CHAINED_PTR_ARM64E_KERNEL,
        segment_offset: 0x8000,
        max_valid_pointer: 0,
        page_starts: vec![
            0,
            DYLD_CHAINED_PTR_START_NONE,
            DYLD_CHAINED_PTR_START_NONE,
            DYLD_CHAINED_PTR_START_NONE,
        ],
        overflow_starts: Vec::new(),
    };
    let fixups = ChainedFixups {
        segments: vec![None, None, Some(starts), None],
        imports_format: ImportsFormat::Plain,
        imports: vec![ChainedImport {
            library_ordinal: -2,
            weak: false,
            name: "_kfunc".to_string(),
            addend: 0,
        }],
    };
    assemble(Parts {
        file_type: MH_KEXT_BUNDLE,
        base,
        sections: [
            vec![section(
                "__TEXT",
                "__cstring",
                base + 0x1000,
                0x8,
                0x1000,
                0,
                0x2,
            )],
            vec![section(
                "__TEXT_EXEC",
                "__text",
                base + 0x4000,
                0xc,
                0x4000,
                2,
                0x8000_0400,
            )],
            vec![section(
                "__DATA",
                "__data",
                base + 0x8000,
                0x10,
                0x8000,
                3,
                0,
            )],
        ],
        split: split_info(&[
            (2, 3, 0, DYLD_CACHE_ADJ_V2_ARM64_ADRP, 0),
            (2, 3, 0, DYLD_CACHE_ADJ_V2_ARM64_OFF12, 4),
            (3, 2, 0, DYLD_CACHE_ADJ_V2_POINTER_64, 0),
        ]),
        symbols: Vec::new(),
        function_starts: {
            let mut starts = Vec::new();
            write_uleb128(&mut starts, 0x4000);
            starts.push(0);
            starts
        },
        chained_fixups: Some(fixups.to_bytes().expect("encodable fixups")),
        thread: None,
        patches: vec![(0x8000, data), (0x4000, code)],
    })
}
