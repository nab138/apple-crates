// Derived from dyld-1378, kernel-collection-builder/AppCacheBuilder.cpp: processFixups (3403),
// DylibFixups::processFixups (2720) and the symbol set handling in it. Vtable patching, which
// Apple's builder only does for macOS kernels, is not ported. Licensed under the Apple Public
// Source License 2.0, see ../LICENSE.

use crate::buffer::Buffer;
use crate::error::{BuildError, Result};
use crate::image::{Image, KERNEL_ID};
use crate::tracker::Tracker;
use macho::{
    DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_START_NONE, PointerAuth, pointer_stride,
};
use plist::Value;
use std::collections::BTreeMap;

const BIND_SPECIAL_DYLIB_FLAT_LOOKUP: i32 = -2;
const BIND_SPECIAL_DYLIB_WEAK_LOOKUP: i32 = -3;
/// The magic symbol weak imports that are not found resolve to.
const MISSING_WEAK_IMPORT_SYMBOL: &str = "_gOSKextUnresolved";

#[derive(Debug, Default, Clone)]
pub struct DylibSymbols {
    pub globals: BTreeMap<String, u64>,
    pub locals: BTreeMap<String, u64>,
}

struct BindTarget {
    address: u64,
    is_missing_weak_import: bool,
    is_missing_symbol: bool,
}

fn as_string(value: &Value) -> Option<&str> {
    value.as_string()
}

/// The symbol sets the kernel carries in `__LINKINFO,__symbolsets`: pseudo kexts that export
/// slices of the kernel's symbols under the names kexts link against.
fn symbol_sets(
    kernel: &Image,
    kernel_symbols: &DylibSymbols,
) -> Result<BTreeMap<String, DylibSymbols>> {
    let mut sets = BTreeMap::new();
    let section = kernel
        .sections
        .iter()
        .find(|section| section.segment_name == "__LINKINFO" && section.name == "__symbolsets");
    if let Some(section) = section {
        let content = kernel
            .data()
            .get(section.offset as usize..(section.offset as usize + section.size as usize))
            .ok_or_else(|| BuildError::Input {
                image: kernel.id.clone(),
                reason: "its symbol sets are out of bounds".to_string(),
            })?;
        let value = Value::from_reader(std::io::Cursor::new(content)).map_err(|error| {
            BuildError::Input {
                image: kernel.id.clone(),
                reason: format!("its symbol sets are not a property list: {error}"),
            }
        })?;
        let invalid = |reason: &str| BuildError::Input {
            image: kernel.id.clone(),
            reason: format!("its symbol sets are invalid: {reason}"),
        };
        let entries = value
            .as_dictionary()
            .ok_or_else(|| invalid("they are not a dictionary"))?
            .get("SymbolsSets")
            .and_then(Value::as_array);
        for entry in entries.into_iter().flatten() {
            let entry = entry
                .as_dictionary()
                .ok_or_else(|| invalid("a symbol set is not a dictionary"))?;
            let id = entry
                .get("CFBundleIdentifier")
                .and_then(as_string)
                .ok_or_else(|| invalid("a symbol set has no bundle identifier"))?;
            let symbols = entry
                .get("Symbols")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid("a symbol set has no symbols"))?;
            let mut set = DylibSymbols::default();
            for symbol in symbols {
                let symbol = symbol
                    .as_dictionary()
                    .ok_or_else(|| invalid("a symbol is not a dictionary"))?;
                if let Some(prefix) = symbol.get("SymbolPrefix").and_then(as_string) {
                    kernel_symbols
                        .globals
                        .iter()
                        .filter(|(name, _)| name.starts_with(prefix))
                        .for_each(|(name, address)| {
                            set.globals.insert(name.clone(), *address);
                        });
                    kernel_symbols
                        .locals
                        .iter()
                        .filter(|(name, _)| name.starts_with(prefix))
                        .for_each(|(name, address)| {
                            set.locals.insert(name.clone(), *address);
                        });
                    continue;
                }
                let name = symbol
                    .get("SymbolName")
                    .and_then(as_string)
                    .ok_or_else(|| invalid("a symbol has no name"))?;
                match symbol.get("AliasTarget").and_then(as_string) {
                    None => {
                        if let Some(address) = kernel_symbols.globals.get(name) {
                            set.globals.insert(name.to_string(), *address);
                        }
                        if let Some(address) = kernel_symbols.locals.get(name) {
                            set.locals.insert(name.to_string(), *address);
                        }
                    }
                    Some(target) => {
                        let address = kernel_symbols.globals.get(target).ok_or_else(|| {
                            invalid(&format!("the alias {target} is not in the kernel"))
                        })?;
                        set.globals.insert(name.to_string(), *address);
                        // An alias of a local is only for vtable patching, not for binding.
                        if let Some(address) = kernel_symbols.locals.get(target) {
                            set.locals.insert(name.to_string(), *address);
                        }
                    }
                }
            }
            // kxld aliases a reserved slot of OSMetaClassBase to its Dispatch method.
            if let Some(address) = set
                .globals
                .get("__ZN15OSMetaClassBase8DispatchE5IORPC")
                .copied()
            {
                set.globals.insert(
                    "__ZN15OSMetaClassBase25_RESERVEDOSMetaClassBase3Ev".to_string(),
                    address,
                );
            }
            sets.insert(id.to_string(), set);
        }
    }
    Ok(sets)
}

/// The fixup locations of one image's chains, as buffer offsets, in chain order.
pub fn chain_locations(image: &Image, buffer: &Buffer) -> Result<Vec<usize>> {
    let mut locations = Vec::new();
    let fixups = match &image.chained_fixups {
        Some(fixups) => fixups,
        None => return Ok(locations),
    };
    for (segment_index, starts) in fixups.segments.iter().enumerate() {
        let starts = match starts {
            Some(starts) => starts,
            None => continue,
        };
        let stride = pointer_stride(starts.pointer_format)?;
        let base = image.locations[segment_index].buffer_offset;
        for (page, start) in starts.page_starts.iter().enumerate() {
            if *start == DYLD_CHAINED_PTR_START_NONE {
                continue;
            }
            let mut offset = base + page * usize::from(starts.page_size) + usize::from(*start);
            loop {
                if offset + 8 > buffer.bytes.len() {
                    return Err(BuildError::Fixup {
                        image: image.id.clone(),
                        reason: "a fixup chain leaves the collection".to_string(),
                    });
                }
                locations.push(offset);
                let next = buffer.u64(offset) >> 51 & 0x7ff;
                if next == 0 {
                    break;
                }
                offset += next as usize * stride;
            }
        }
    }
    Ok(locations)
}

fn bind_targets(
    image: &Image,
    symbols: &BTreeMap<String, DylibSymbols>,
    kernel_symbols: &DylibSymbols,
) -> Result<Vec<BindTarget>> {
    let fixups = image
        .chained_fixups
        .as_ref()
        .ok_or_else(|| BuildError::Unsupported(format!("{} without chained fixups", image.id)))?;
    let fail = |reason: String| BuildError::Fixup {
        image: image.id.clone(),
        reason,
    };
    let mut targets = Vec::new();
    for import in &fixups.imports {
        if import.library_ordinal != BIND_SPECIAL_DYLIB_FLAT_LOOKUP
            && import.library_ordinal != BIND_SPECIAL_DYLIB_WEAK_LOOKUP
        {
            return Err(fail(
                "all chained binds should be flat namespace or weak lookups".to_string(),
            ));
        }
        if import.addend != 0 {
            return Err(fail("chained bind addends are not supported".to_string()));
        }
        let mut found = None;
        for dependency in &image.dependencies {
            let exports = symbols
                .get(dependency)
                .ok_or_else(|| BuildError::MissingDependency {
                    image: image.id.clone(),
                    dependency: dependency.clone(),
                })?;
            if let Some(address) = exports.globals.get(&import.name) {
                found = Some(*address);
                break;
            }
        }
        // A weak symbol that no dependency exports may be the image's own.
        if found.is_none() && import.library_ordinal == BIND_SPECIAL_DYLIB_WEAK_LOOKUP {
            let own = symbols.get(&image.id).ok_or_else(|| {
                fail(format!(
                    "the weak {} has no definition in the image itself",
                    import.name
                ))
            })?;
            found = own.globals.get(&import.name).copied();
        }
        targets.push(match found {
            Some(address) => BindTarget {
                address,
                is_missing_weak_import: false,
                is_missing_symbol: false,
            },
            None if import.weak => {
                // Weak imports compare against the address of a magic symbol of the kernel.
                let address = kernel_symbols
                    .globals
                    .get(MISSING_WEAK_IMPORT_SYMBOL)
                    .ok_or_else(|| {
                        fail(format!(
                            "the weak bind symbol {MISSING_WEAK_IMPORT_SYMBOL} is not in the kernel"
                        ))
                    })?;
                BindTarget {
                    address: *address,
                    is_missing_weak_import: true,
                    is_missing_symbol: false,
                }
            }
            None => BindTarget {
                address: 0,
                is_missing_weak_import: false,
                is_missing_symbol: true,
            },
        });
    }
    if targets.iter().any(|target| target.is_missing_weak_import)
        && !targets
            .iter()
            .any(|target| !target.is_missing_weak_import && !target.is_missing_symbol)
    {
        return Err(fail(
            "it has weak references but does not test for them with OSKextSymbolIsResolved()"
                .to_string(),
        ));
    }
    Ok(targets)
}

/// Turn every chain pointer of `image` into a raw pointer to its target, with what the chain
/// held on the side in the tracker. Returns the binds that have no definition.
fn process_image(
    image: &Image,
    buffer: &mut Buffer,
    tracker: &mut Tracker,
    symbols: &BTreeMap<String, DylibSymbols>,
    kernel_symbols: &DylibSymbols,
) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    if image.chained_fixups.is_none() {
        return Ok(missing);
    }
    if image.chained_format != DYLD_CHAINED_PTR_ARM64E_KERNEL {
        return Err(BuildError::Unsupported(format!(
            "the chained pointer format {} in {}",
            image.chained_format, image.id
        )));
    }
    let targets = bind_targets(image, symbols, kernel_symbols)?;
    let imports = &image
        .chained_fixups
        .as_ref()
        .expect("checked above")
        .imports;
    for offset in chain_locations(image, buffer)? {
        let raw = buffer.u64(offset);
        let is_bind = raw >> 62 & 1 != 0;
        let is_auth = raw >> 63 != 0;
        let auth = PointerAuth {
            diversity: (raw >> 32 & 0xffff) as u16,
            address_diversified: raw >> 48 & 1 != 0,
            key: (raw >> 49 & 3) as u8,
        };
        if is_bind {
            let ordinal = (raw & 0xffff) as usize;
            let target = targets.get(ordinal).ok_or_else(|| BuildError::Fixup {
                image: image.id.clone(),
                reason: format!(
                    "the bind ordinal {ordinal} is out of range of {}",
                    targets.len()
                ),
            })?;
            let mut address = target.address;
            if is_auth {
                tracker.set_auth(offset, auth);
            } else {
                // A plain bind can have an addend in the chain.
                let addend = ((raw >> 32 & 0x7ffff) as i64) << 45 >> 45;
                address = address.wrapping_add(addend as u64);
            }
            if target.is_missing_symbol {
                // It is bound to null for now, and an error if nothing defines it in the end.
                buffer.set_u64(offset, 0);
                missing.push(imports[ordinal].name.clone());
            } else {
                buffer.set_u64(offset, address);
                tracker.add(offset);
            }
        } else if is_auth {
            tracker.set_auth(offset, auth);
            buffer.set_u64(offset, raw & 0xffff_ffff);
        } else {
            let mut address = raw & 0x7ff_ffff_ffff;
            if let Some(side) = tracker.rebase_targets.get(&offset) {
                address = *side;
            }
            let high8 = (raw >> 43 & 0xff) as u8;
            if high8 != 0 {
                tracker.set_high8(offset, high8);
            }
            buffer.set_u64(offset, address);
        }
    }
    Ok(missing)
}

/// `processFixups`: resolve the binds of every image against the others and the kernel's
/// symbol sets, leaving each pointer raw and tracked.
pub fn process_fixups(
    images: &[Image],
    codeless_ids: &[String],
    buffer: &mut Buffer,
    tracker: &mut Tracker,
) -> Result<()> {
    let kernel = images
        .iter()
        .find(|image| image.is_kernel)
        .ok_or_else(|| BuildError::Layout("there is no kernel to bind to".to_string()))?;
    let kernel_symbols = DylibSymbols {
        globals: kernel.symbols.globals.clone(),
        locals: kernel.symbols.locals.clone(),
    };
    let mut symbols: BTreeMap<String, DylibSymbols> = BTreeMap::new();
    symbols.insert(KERNEL_ID.to_string(), kernel_symbols.clone());
    // Codeless kexts can be listed as dependencies. Symbol sets may replace them.
    codeless_ids.iter().for_each(|id| {
        symbols.insert(id.clone(), DylibSymbols::default());
    });
    symbols.extend(symbol_sets(kernel, &kernel_symbols)?);
    for image in images.iter().filter(|image| !image.is_kernel) {
        symbols.insert(
            image.id.clone(),
            DylibSymbols {
                globals: image.symbols.globals.clone(),
                locals: image.symbols.locals.clone(),
            },
        );
    }
    for image in images {
        let missing = process_image(image, buffer, tracker, &symbols, &kernel_symbols)?;
        if let Some(symbol) = missing.into_iter().next() {
            return Err(BuildError::UnresolvedSymbol {
                image: image.id.clone(),
                symbol,
            });
        }
    }
    Ok(())
}
