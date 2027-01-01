// Ports FirmwarePatcher/TXM/TXMExecutableRemap.swift.
//
// The native-classification remap (`txm-cfw-executable_remap`): rather than fabricate a trust-cache
// hit, it keeps Apple's real cache/CMS classification and widens only the research-tolerance exits
// — the ad-hoc and CMS certificate-policy fallbacks, the installer's CMS-less ldid signatures, the
// library Team-ID match, and (with the AMFI trust-cache bypass on) the type-4 null-profile exit.
// It recovers the classifier from the policy pre-check and anchors every site on semantic constants
// (error codes, validation types), never on virtual addresses. Addresses here are file offsets.

use crate::arm64::constants::NOP;
use crate::arm64::{
    Disassembler, Instruction, OperandType, Register, ShiftType, encode_u32, encoder,
};
use crate::binary::Buffer;
use crate::component::{PatchError, Records};
use crate::context::Context;

use super::base::{
    COMPONENT, SP, disassemble_words, is_immediate, is_register, operands, patch_trustcache_bypass,
    site_not_found, w, x,
};
use super::missing_profile::remap_missing_profile_compatibility;

const EXECUTABLE_REMAP_ID: &str = "txm-cfw-executable_remap";

/// The classifier's category byte: `[state, #offset]`, or `[pointer]` when a pointer to it is kept.
pub(crate) struct Category {
    pub(crate) state: Register,
    pub(crate) offset: i64,
    pub(crate) pointer: Option<Register>,
}

/// A code patch to apply once every compatibility site is located.
struct Emission {
    offset: usize,
    bytes: Vec<u8>,
    id: &'static str,
    description: &'static str,
}

/// The native-classification executable remap. Emits nothing unless the patch is enabled, and
/// fails (rather than falling back to a fabricated hit) if any required shape is missing.
pub(crate) fn patch_executable_remap(
    records: &mut Records,
    buffer: &mut Buffer,
    disasm: &Disassembler,
    context: &Context,
) -> Result<(), PatchError> {
    if !context.is_enabled(EXECUTABLE_REMAP_ID) {
        return Ok(());
    }
    let image = buffer.original.clone();
    let (code, by_address) = text_exec_code(disasm, &image)?;

    let precheck = find_precheck(&code)?;
    let classifier = find_classifier(&code, &by_address, precheck)?;
    let cms_function = {
        let index = *by_address
            .get(&(classifier.cms as u64))
            .filter(|&&index| code[index].mnemonic == "pacibsp")
            .ok_or_else(|| {
                site_not_found("TXM classification: expected one native CMS/ad-hoc split")
            })?;
        remap_function(&code, index).ok_or_else(|| {
            site_not_found("TXM classification: expected one native CMS/ad-hoc split")
        })?
    };

    let adhoc = find_adhoc_site(&code, &by_address, &classifier)?;
    let cms = find_cms_site(&code, &by_address, &cms_function, &classifier)?;
    let missing_cms = find_missing_cms(&code, &by_address, &cms_function)?;

    // Branch the absent-CMS-wrapper exit to the certificate-policy research fallback.
    let fallback = *by_address
        .get(&(cms as u64))
        .filter(|&&index| index > 0)
        .ok_or_else(|| {
            site_not_found("TXM classification: expected the absent CMS wrapper exit")
        })?;
    let missing_cms_branch = encoder::compare_branch(
        false,
        0,
        missing_cms as i64,
        code[fallback - 1].address as i64,
        true,
    )
    .ok_or_else(|| site_not_found("TXM classification: expected the absent CMS wrapper exit"))?;

    let library = remap_library_compatibility(&code, &by_address)?;
    // AMFI's fabricated cache hit skips profile association; with native CMS restored, type 4 needs
    // the null-profile compatibility exit only when that AMFI bypass is on.
    let missing_profile = if context.is_enabled("kernel-boot-amfi_trustcache") {
        Some(remap_missing_profile_compatibility(
            &code,
            classifier.category.offset,
        )?)
    } else {
        None
    };

    let mut emissions = vec![
        Emission {
            offset: cms,
            bytes: encode_u32(NOP).to_vec(),
            id: "txm-cfw-executable_remap.cms",
            description: "use native CMS research fallback after certificate-policy miss",
        },
        Emission {
            offset: adhoc,
            bytes: encode_u32(NOP).to_vec(),
            id: "txm-cfw-executable_remap.adhoc",
            description: "use native type-10 fallback after ad-hoc classification miss",
        },
        Emission {
            offset: missing_cms,
            bytes: missing_cms_branch.to_vec(),
            id: "txm-cfw-executable_remap.ldid",
            description: "use native path-dependent research fallback for CMS-less installer signatures",
        },
        Emission {
            offset: library.0,
            bytes: library.1,
            id: "txm-cfw-executable_remap.library",
            description: "research compatibility: allow absent or mismatched library Team IDs",
        },
    ];
    if let Some((offset, bytes)) = missing_profile {
        emissions.push(Emission { offset, bytes, id: "txm-cfw-executable_remap.missing_profile", description: "research compatibility: waive type-4 profile authorization only when no profile is associated" });
    }

    // Resolve every site before the base bypass, then emit in upstream order.
    patch_trustcache_bypass(records, buffer, disasm, true)?;
    for emission in emissions {
        records.emit(
            buffer,
            emission.offset,
            &emission.bytes,
            None,
            emission.id,
            emission.description,
        )?;
    }
    Ok(())
}

/// Disassemble every __TEXT_EXEC segment word by word, with an address → index map.
pub(crate) fn text_exec_code(
    disasm: &Disassembler,
    image: &[u8],
) -> Result<(Vec<Instruction>, std::collections::HashMap<u64, usize>), PatchError> {
    let macho = macho::MachO::parse(image).map_err(|error| PatchError::Message {
        component: COMPONENT,
        message: error.to_string(),
    })?;
    let slice = macho
        .slices()
        .first()
        .ok_or_else(|| site_not_found("TXM: no Mach-O slice"))?;
    let segments = slice.segments().map_err(|error| PatchError::Message {
        component: COMPONENT,
        message: error.to_string(),
    })?;
    let mut code = Vec::new();
    for segment in segments
        .iter()
        .filter(|segment| segment.name == "__TEXT_EXEC")
    {
        let start = segment.file_offset as usize;
        let end = start + segment.file_size as usize;
        if let Some(bytes) = image.get(start..end) {
            code.extend(disassemble_words(disasm, bytes, start as u64));
        }
    }
    let by_address = code
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.address, index))
        .collect();
    Ok((code, by_address))
}

/// The one policy pre-check: it invokes callbacks with PAC selector 0x7e51 and yields result codes
/// 0x2990 and 0x90.
fn find_precheck(code: &[Instruction]) -> Result<usize, PatchError> {
    let mut prechecks = std::collections::HashSet::new();
    for i in 0..code.len().saturating_sub(3) {
        if remap_immediate(&code[i], "mov", x(17), 0x7e51)
            && code[i + 1].mnemonic == "blraa"
            && last_reg(&code[i + 1]) == Some(x(17))
            && remap_immediate(&code[i + 2], "tst", w(0), 0xff00)
            && remap_branch(&code[i + 3], "b.ne").is_some()
            && let Some(function) = remap_function(code, i)
            && function
                .iter()
                .any(|insn| remap_immediate(insn, "mov", w(0), 0x2990))
            && function
                .iter()
                .any(|insn| remap_immediate(insn, "mov", w(0), 0x90))
        {
            prechecks.insert(function[0].address as usize);
        }
    }
    (prechecks.len() == 1)
        .then(|| prechecks.into_iter().next().unwrap())
        .ok_or_else(|| site_not_found("TXM classification: expected one policy pre-check"))
}

struct Classifier {
    code: Vec<Instruction>,
    cms: usize,
    context: i64,
    category: Category,
}

/// The one native CMS/ad-hoc classifier: it calls the pre-check, recovers the category byte, and
/// splits on the research-tolerance flag into the native CMS path.
fn find_classifier(
    code: &[Instruction],
    by_address: &std::collections::HashMap<u64, usize>,
    precheck: usize,
) -> Result<Classifier, PatchError> {
    let mut classifiers = Vec::new();
    for i in 0..code.len().saturating_sub(6) {
        let Some(function) = (remap_branch(&code[i], "bl") == Some(precheck))
            .then(|| remap_function(code, i))
            .flatten()
        else {
            continue;
        };
        let Some(category) = remap_category(&function, &code[i]) else {
            continue;
        };
        if !remap_immediate(&code[i + 1], "tst", w(0), 0xff00) {
            continue;
        }
        let Some(success) = remap_branch(&code[i + 2], "b.eq") else {
            continue;
        };
        let Some(context) =
            remap_load(&code[i + 3], "ldr", category.state).filter(|load| load.1 == 0)
        else {
            continue;
        };
        let Some(tolerance) = remap_load(&code[i + 4], "ldrb", context.0) else {
            continue;
        };
        let Some(native) = remap_bit_branch(&code[i + 5], "tbz", tolerance.0, 0) else {
            continue;
        };
        let Some(&n) = by_address
            .get(&(native as u64))
            .filter(|&&n| n + 6 < code.len())
        else {
            continue;
        };
        let Some(flags) = remap_load(&code[n], "ldrb", SP) else {
            continue;
        };
        if remap_bit_branch(&code[n + 1], "tbnz", flags.0, 1).is_none() {
            continue;
        }
        let Some(cms) = remap_branch(&code[n + 4], "bl") else {
            continue;
        };
        if !remap_immediate(&code[n + 5], "tst", w(0), 0xff00) {
            continue;
        }
        if remap_success(code, n + 6) != Some(success) {
            continue;
        }
        classifiers.push(Classifier {
            code: function,
            cms,
            context: tolerance.1,
            category,
        });
    }
    (classifiers.len() == 1)
        .then(|| classifiers.into_iter().next().unwrap())
        .ok_or_else(|| site_not_found("TXM classification: expected one native CMS/ad-hoc split"))
}

/// The ad-hoc tolerance gate inside the classifier: the `tbz` that rejects a research signature
/// before writing fallback type 10.
fn find_adhoc_site(
    code: &[Instruction],
    by_address: &std::collections::HashMap<u64, usize>,
    classifier: &Classifier,
) -> Result<usize, PatchError> {
    let classification = &classifier.code;
    let mut sites = Vec::new();
    for i in 0..classification.len().saturating_sub(7) {
        let Some(context) = remap_load(&classification[i], "ldr", classifier.category.state)
            .filter(|load| load.1 == 0)
        else {
            continue;
        };
        let Some(tolerance) = remap_load(&classification[i + 1], "ldrb", context.0)
            .filter(|load| load.1 == classifier.context + 1)
        else {
            continue;
        };
        let Some(reject) = remap_bit_branch(&classification[i + 2], "tbz", tolerance.0, 0) else {
            continue;
        };
        if !remap_immediate(&classification[i + 3], "mov", w(8), 10) {
            continue;
        }
        let Some(store) = remap_branch(&classification[i + 4], "b") else {
            continue;
        };
        if reject != classification[i + 5].address as usize
            || !remap_immediate(&classification[i + 5], "mov", w(0), 0x2202)
            || !remap_immediate(&classification[i + 6], "movk", w(0), 3)
        {
            continue;
        }
        let Some(&s) = by_address.get(&(store as u64)) else {
            continue;
        };
        if remap_category_store(&code[s], &classifier.category) == Some(w(8)) {
            sites.push(classification[i + 2].address as usize);
        }
    }
    single(
        sites,
        "TXM classification: expected native ad-hoc and CMS tolerance gates",
    )
}

/// The CMS tolerance gate in the native CMS function: the `tbz` that rejects a restricted
/// signature before the type-5/10 path-marker select.
fn find_cms_site(
    code: &[Instruction],
    by_address: &std::collections::HashMap<u64, usize>,
    cms: &[Instruction],
    classifier: &Classifier,
) -> Result<usize, PatchError> {
    let mut sites = Vec::new();
    for i in 0..cms.len().saturating_sub(12) {
        let Some(tolerance) =
            remap_load(&cms[i], "ldrb", x(23)).filter(|load| load.1 == classifier.context + 1)
        else {
            continue;
        };
        let Some(reject) = remap_bit_branch(&cms[i + 1], "tbz", tolerance.0, 0) else {
            continue;
        };
        let Some(restriction) =
            remap_load(&cms[i + 2], "ldrb", x(23)).filter(|load| load.1 == tolerance.1 + 3)
        else {
            continue;
        };
        if remap_bit_branch(&cms[i + 3], "tbnz", restriction.0, 0) != Some(reject)
            || !remap_immediate(&cms[i + 4], "mov", w(8), 0)
            || !remap_immediate(&cms[i + 5], "mov", w(22), 0)
        {
            continue;
        }
        let Some(container) = remap_load(&cms[i + 6], "ldrb", x(20)).filter(|load| load.1 == 0x2a)
        else {
            continue;
        };
        if !remap_immediate(&cms[i + 7], "tst", container.0, 1)
            || !remap_immediate(&cms[i + 8], "mov", w(9), 10)
            || !remap_immediate(&cms[i + 9], "mov", w(10), 5)
            || cms[i + 10].mnemonic != "csel"
            || cms[i + 10].detail.as_ref().and_then(|d| d.condition_code)
                != Some(crate::arm64::Condition::Ne)
            || regs(&cms[i + 10]) != vec![w(9), w(10), w(9)]
        {
            continue;
        }
        let Some(store) = remap_branch(&cms[i + 11], "b") else {
            continue;
        };
        if reject != cms[i + 12].address as usize {
            continue;
        }
        let Some(&s) = by_address.get(&(store as u64)) else {
            continue;
        };
        if let Some(ty) = remap_load(&code[s], "strb", x(19))
            && ty.0 == w(9)
            && ty.1 == 0
        {
            sites.push(cms[i + 1].address as usize);
        }
    }
    single(
        sites,
        "TXM classification: expected native ad-hoc and CMS tolerance gates",
    )
}

/// The absent-CMS-wrapper exit: after building the fade0cc0 SuperBlob query and calling it, the
/// `cbz x0` that branches to the `mov w8, #0x124` / `b` not-found block.
fn find_missing_cms(
    code: &[Instruction],
    by_address: &std::collections::HashMap<u64, usize>,
    cms: &[Instruction],
) -> Result<usize, PatchError> {
    let mut sites = Vec::new();
    for i in 0..cms.len().saturating_sub(5) {
        if !remap_immediate(&cms[i], "mov", w(2), 0x10000)
            || !remap_immediate(&cms[i + 1], "mov", w(3), 0xb01)
            || !remap_immediate(&cms[i + 2], "movk", w(3), 0xfade)
            || !shift_lsl16(&cms[i + 2])
            || !remap_immediate(&cms[i + 3], "mov", x(4), 0)
            || remap_branch(&cms[i + 4], "bl").is_none()
        {
            continue;
        }
        let Some(missing) = remap_compare_branch(&cms[i + 5], "cbz", x(0)) else {
            continue;
        };
        let Some(&m) = by_address
            .get(&(missing as u64))
            .filter(|&&m| m + 1 < code.len())
        else {
            continue;
        };
        if remap_immediate(&code[m], "mov", w(8), 0x124)
            && remap_branch(&code[m + 1], "b").is_some()
        {
            sites.push(cms[i + 5].address as usize);
        }
    }
    single(
        sites,
        "TXM classification: expected the absent CMS wrapper exit",
    )
}

/// The library-compatibility site (the ordinary-type comparison) and the bytes that waive Team-ID
/// matching: `movz w21, #7 ; b exit`.
fn remap_library_compatibility(
    code: &[Instruction],
    by_address: &std::collections::HashMap<u64, usize>,
) -> Result<(usize, Vec<u8>), PatchError> {
    let mut sites = Vec::new();
    for i in 0..code.len().saturating_sub(25) {
        let Some(main_type) = remap_load(&code[i], "ldrb", SP).filter(|load| load.0 == w(9)) else {
            continue;
        };
        let _ = main_type;
        if !(code[i + 1].mnemonic == "cmp" && regs(&code[i + 1]) == vec![w(8), w(9)]) {
            continue;
        }
        if remap_branch(&code[i + 2], "b.hs") != Some(code[i + 6].address as usize)
            || !remap_immediate(&code[i + 3], "mov", w(21), 0x3007)
            || !remap_immediate(&code[i + 4], "movk", w(21), 5)
        {
            continue;
        }
        let Some(exit) = remap_branch(&code[i + 5], "b") else {
            continue;
        };
        if !remap_immediate(&code[i + 6], "mov", w(21), 0x2407)
            || !remap_immediate(&code[i + 7], "movk", w(21), 6)
        {
            continue;
        }
        let Some(reader) = remap_branch(&code[i + 11], "bl") else {
            continue;
        };
        if remap_branch(&code[i + 15], "bl") != Some(reader) {
            continue;
        }
        let Some(main_team) = remap_load(&code[i + 16], "ldr", SP).filter(|load| load.0 == x(0))
        else {
            continue;
        };
        if remap_compare_branch(&code[i + 17], "cbz", x(0)) != Some(exit) {
            continue;
        }
        let Some(library_team) = remap_load(&code[i + 18], "ldr", SP).filter(|load| load.0 == x(1))
        else {
            continue;
        };
        if main_team.1 == library_team.1
            || remap_compare_branch(&code[i + 19], "cbz", x(1))
                != Some(code[i + 25].address as usize)
            || code[i + 20].mnemonic != "bl"
            || operands(&code[i + 20]).first().map(|op| op.op_type) != Some(OperandType::Immediate)
            || !remap_immediate(&code[i + 21], "cmp", w(0), 0)
            || !remap_immediate(&code[i + 22], "mov", w(8), 7)
            || code[i + 23].mnemonic != "csel"
            || code[i + 23].detail.as_ref().and_then(|d| d.condition_code)
                != Some(crate::arm64::Condition::Eq)
            || regs(&code[i + 23]) != vec![w(21), w(8), w(26)]
            || remap_branch(&code[i + 24], "b") != Some(exit)
        {
            continue;
        }
        let Some(&e) = by_address.get(&(exit as u64)) else {
            continue;
        };
        if !(code[e].mnemonic == "mov" && regs(&code[e]) == vec![x(0), x(21)]) {
            continue;
        }
        let Some(function) = remap_function(code, i) else {
            continue;
        };

        // Only ordinary types reach the rewritten block; types 1/2 and >=6 stay native.
        let ordinary_only = (0..function.len().saturating_sub(2)).any(|n| {
            if !(remap_immediate(&function[n], "cmp", w(8), 6)) {
                return false;
            }
            let Some(low) = remap_branch(&function[n + 1], "b.lo") else {
                return false;
            };
            let Some(&l) = by_address
                .get(&(low as u64))
                .filter(|&&l| l + 3 < code.len())
            else {
                return false;
            };
            remap_immediate(&code[l], "cmp", w(8), 2)
                && remap_branch(&code[l + 1], "b.eq").is_some()
                && remap_immediate(&code[l + 2], "cmp", w(8), 1)
                && remap_branch(&code[l + 3], "b.ne") == Some(code[i].address as usize)
        });
        if ordinary_only {
            sites.push((code[i + 6].address as usize, exit));
        }
    }
    if sites.len() != 1 {
        return Err(site_not_found(
            "TXM library compatibility: expected one ordinary-library comparison",
        ));
    }
    let (site, exit) = sites[0];
    let success = encoder::movz_w(21, 7, 0)
        .ok_or_else(|| site_not_found("TXM library compatibility: encoding failed"))?;
    let branch = encoder::b((site + 4) as i64, exit as i64)
        .ok_or_else(|| site_not_found("TXM library compatibility: encoding failed"))?;
    let mut bytes = success.to_vec();
    bytes.extend_from_slice(&branch);
    Ok((site, bytes))
}

/// The pre-check's category argument: the signature state and its category byte offset.
fn remap_category(function: &[Instruction], call: &Instruction) -> Option<Category> {
    let c = function
        .iter()
        .position(|insn| insn.address == call.address)?;
    let mut state: Option<Register> = None;
    let mut argument: Option<&Instruction> = None;
    for instruction in function[..c].iter().rev() {
        if instruction.is_call || instruction.is_jump {
            break;
        }
        if state.is_none() && remap_writes(instruction, x(0)) {
            state = Some(remap_move(instruction, x(0))?);
        }
        if argument.is_none() && remap_writes(instruction, x(1)) {
            argument = Some(instruction);
        }
        if state.is_some() && argument.is_some() {
            break;
        }
    }
    let state = state?;
    let argument = argument?;
    if let Some(offset) = remap_add_immediate(argument, x(1), state) {
        return Some(Category {
            state,
            offset,
            pointer: None,
        });
    }
    // The pointer keeps its single definition across the classifier; only the epilogue may reload
    // it from the stack.
    let pointer = remap_move(argument, x(1))?;
    let definition = function[..c]
        .iter()
        .rev()
        .find(|insn| remap_writes(insn, pointer))?;
    let offset = remap_add_immediate(definition, pointer, state)?;
    let kept = function.iter().all(|instruction| {
        instruction.address == definition.address
            || !remap_writes(instruction, pointer)
            || operands(instruction)
                .iter()
                .any(|op| op.op_type == OperandType::Memory && op.mem.base == SP)
    });
    kept.then_some(Category {
        state,
        offset,
        pointer: Some(pointer),
    })
}

/// The register a `strb` writes into the classifier's category byte.
fn remap_category_store(instruction: &Instruction, category: &Category) -> Option<Register> {
    if let Some(store) = remap_load(instruction, "strb", category.state)
        && store.1 == category.offset
    {
        return Some(store.0);
    }
    if let Some(pointer) = category.pointer
        && let Some(store) = remap_load(instruction, "strb", pointer)
        && store.1 == 0
    {
        return Some(store.0);
    }
    None
}

/// Where a `tst w0, #0xff00` continues on success: `b.eq target`, or the inverted `b.ne; b target`.
fn remap_success(code: &[Instruction], index: usize) -> Option<usize> {
    if let Some(target) = remap_branch(&code[index], "b.eq") {
        return Some(target);
    }
    if remap_branch(&code[index], "b.ne").is_some() && index + 1 < code.len() {
        return remap_branch(&code[index + 1], "b");
    }
    None
}

// MARK: - Shared instruction matchers

fn remap_function(code: &[Instruction], index: usize) -> Option<Vec<Instruction>> {
    let start = code[..=index]
        .iter()
        .rposition(|insn| insn.mnemonic == "pacibsp")?;
    let end = code[start + 1..]
        .iter()
        .position(|insn| insn.mnemonic == "pacibsp")
        .map(|offset| start + 1 + offset)
        .unwrap_or(code.len());
    Some(code[start..end].to_vec())
}

fn remap_immediate(
    instruction: &Instruction,
    mnemonic: &str,
    register: Register,
    immediate: i64,
) -> bool {
    let ops = operands(instruction);
    instruction.mnemonic == mnemonic
        && ops.len() == 2
        && is_register(&ops[0], register)
        && is_immediate(&ops[1], immediate)
}

fn remap_branch(instruction: &Instruction, mnemonic: &str) -> Option<usize> {
    let ops = operands(instruction);
    (instruction.mnemonic == mnemonic
        && ops.len() == 1
        && ops[0].op_type == OperandType::Immediate
        && ops[0].imm >= 0)
        .then(|| ops[0].imm as usize)
}

fn remap_bit_branch(
    instruction: &Instruction,
    mnemonic: &str,
    register: Register,
    bit: i64,
) -> Option<usize> {
    let ops = operands(instruction);
    (instruction.mnemonic == mnemonic
        && ops.len() == 3
        && is_register(&ops[0], register)
        && is_immediate(&ops[1], bit)
        && ops[2].op_type == OperandType::Immediate
        && ops[2].imm >= 0)
        .then(|| ops[2].imm as usize)
}

fn remap_compare_branch(
    instruction: &Instruction,
    mnemonic: &str,
    register: Register,
) -> Option<usize> {
    let ops = operands(instruction);
    (instruction.mnemonic == mnemonic
        && ops.len() == 2
        && is_register(&ops[0], register)
        && ops[1].op_type == OperandType::Immediate
        && ops[1].imm >= 0)
        .then(|| ops[1].imm as usize)
}

fn remap_load(
    instruction: &Instruction,
    mnemonic: &str,
    base: Register,
) -> Option<(Register, i64)> {
    let ops = operands(instruction);
    (instruction.mnemonic == mnemonic
        && ops.len() == 2
        && ops[0].op_type == OperandType::Register
        && ops[1].op_type == OperandType::Memory
        && ops[1].mem.base == base
        && ops[1].mem.index == Register::INVALID
        && instruction.detail.as_ref().is_some_and(|d| !d.writeback))
    .then(|| (ops[0].reg, i64::from(ops[1].mem.disp)))
}

fn remap_move(instruction: &Instruction, destination: Register) -> Option<Register> {
    let ops = operands(instruction);
    (instruction.mnemonic == "mov"
        && ops.len() == 2
        && is_register(&ops[0], destination)
        && ops[1].op_type == OperandType::Register)
        .then_some(ops[1].reg)
}

fn remap_add_immediate(
    instruction: &Instruction,
    destination: Register,
    source: Register,
) -> Option<i64> {
    let ops = operands(instruction);
    (instruction.mnemonic == "add"
        && ops.len() == 3
        && is_register(&ops[0], destination)
        && is_register(&ops[1], source)
        && ops[2].op_type == OperandType::Immediate
        && ops[2].imm > 0
        && ops[2].shift.shift_type == ShiftType::None)
        .then_some(ops[2].imm)
}

fn remap_writes(instruction: &Instruction, register: Register) -> bool {
    operands(instruction)
        .iter()
        .any(|op| op.op_type == OperandType::Register && op.reg == register && op.writes_register)
}

/// The registers of an instruction's operands, in order (non-registers skipped is not wanted here;
/// upstream maps `operands.map(\.reg)`, which yields the invalid register for non-registers).
fn regs(instruction: &Instruction) -> Vec<Register> {
    operands(instruction)
        .iter()
        .map(|op| {
            if op.op_type == OperandType::Register {
                op.reg
            } else {
                Register::INVALID
            }
        })
        .collect()
}

fn last_reg(instruction: &Instruction) -> Option<Register> {
    operands(instruction)
        .last()
        .filter(|op| op.op_type == OperandType::Register)
        .map(|op| op.reg)
}

fn shift_lsl16(instruction: &Instruction) -> bool {
    operands(instruction)
        .last()
        .is_some_and(|op| op.shift.shift_type == ShiftType::Lsl && op.shift.amount == 16)
}

fn single(sites: Vec<usize>, message: &'static str) -> Result<usize, PatchError> {
    (sites.len() == 1)
        .then(|| sites[0])
        .ok_or_else(|| site_not_found(message))
}
