// Derived from vphone-cli's KDKLinkSymbols.swift (MIT, Lakr233), a port of ipsw#1372 symbols.go
// (MIT, blacktop): cross-image names for stripped collections.
use crate::bytes::upper_bound;
use crate::error::{Result, malformed, unsupported};
use crate::image::Symbol;
use crate::prelink::{KnownSymbols, plist_at, prelink_info, string};
use crate::recovery::{Recovery, Reference};
use macho::SectionInfo;
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

const KERNEL: &str = "com.apple.kernel";

#[derive(Default)]
pub(crate) struct LinkSymbols {
    pub imports: HashMap<String, Vec<Symbol>>,
    pub exports: HashMap<String, Vec<Symbol>>,
    pub unresolved: Vec<(String, u64)>,
}

struct SymbolRange<'lt> {
    entry: &'lt str,
    /// The 1-based section ordinal in the image.
    index: u8,
    section: &'lt SectionInfo,
}

/// What the names being handed out remember.
#[derive(Default)]
struct Names {
    defined: HashMap<String, u64>,
    names_at: HashMap<u64, Vec<String>>,
    exports: HashMap<String, Vec<Symbol>>,
}

impl Names {
    fn define(&mut self, owner: &SymbolRange, name: &str, target: u64) {
        if !self.defined.contains_key(name) {
            self.defined.insert(name.to_string(), target);
            self.names_at
                .entry(target)
                .or_default()
                .push(name.to_string());
            self.exports
                .entry(owner.entry.to_string())
                .or_default()
                .push(Symbol::new(name.to_string(), 0xf, owner.index, target));
        }
    }

    fn unique(&self, name: &str, target: u64) -> String {
        let mut candidate = name.to_string();
        let mut suffix = 1;
        while self
            .defined
            .get(&candidate)
            .is_some_and(|address| *address != target)
        {
            candidate = format!("{name}.{suffix}");
            suffix += 1;
        }
        candidate
    }
}

fn is_vtable(name: &str) -> bool {
    name.starts_with("__ZTV")
        || name.contains("10gMetaClassE")
        || name.contains("10superClassE")
        || name.contains("9MetaClassE")
}

fn trim(name: &str) -> &str {
    name.trim_start_matches('_')
}

fn symbols_of(set: &Dictionary) -> impl Iterator<Item = &Dictionary> {
    set.get("Symbols")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_dictionary)
}

impl Recovery<'_> {
    pub(crate) fn synthesize_symbols(
        &self,
        references: &BTreeMap<String, Vec<Reference>>,
        known: &KnownSymbols,
    ) -> Result<LinkSymbols> {
        let kernel = self
            .images
            .get(KERNEL)
            .filter(|kernel| kernel.symbols.is_empty())
            .ok_or_else(|| unsupported("the symbol synthesis requires a stripped kernel"))?;
        let infos = prelink_info(self.collection)?;
        let mut ranges: Vec<SymbolRange> = Vec::new();
        for (identifier, image) in &self.images {
            for (index, section) in image.sections().enumerate() {
                if section.size > 0 {
                    ranges.push(SymbolRange {
                        entry: identifier,
                        index: u8::try_from(index + 1)
                            .map_err(|_| malformed("an image has too many sections"))?,
                        section,
                    });
                }
            }
        }
        ranges.sort_by_key(|range| range.section.address);
        let starts: Vec<u64> = ranges.iter().map(|range| range.section.address).collect();
        let lookup = |address: u64| {
            upper_bound(&starts, address)
                .checked_sub(1)
                .map(|index| &ranges[index])
                .filter(|range| range.section.contains(address))
        };
        let mut needs: Vec<(&str, u64)> = Vec::new();
        for (identifier, list) in references {
            let mut seen = HashSet::new();
            for reference in list
                .iter()
                .filter(|reference| reference.kind == 2 || reference.kind == 7)
            {
                if lookup(reference.target).is_some_and(|owner| owner.entry != identifier)
                    && seen.insert(reference.target)
                {
                    needs.push((identifier, reference.target));
                }
            }
        }
        needs.sort();
        let function_starts: HashMap<&str, Vec<u64>> = self
            .functions
            .iter()
            .map(|(identifier, functions)| {
                let mut starts: Vec<u64> =
                    functions.iter().map(|function| function.start).collect();
                starts.sort_unstable();
                (*identifier, starts)
            })
            .collect();
        let position_name = |owner: &SymbolRange, target: u64| {
            let section = format!(
                "{}.{}",
                trim(&owner.section.segment_name),
                trim(&owner.section.name)
            );
            let functions = function_starts
                .get(owner.entry)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let index = upper_bound(functions, target).checked_sub(1);
            match index {
                Some(index)
                    if owner.section.is_code() && functions[index] >= owner.section.address =>
                {
                    let delta = if functions[index] == target {
                        String::new()
                    } else {
                        format!("_{:x}", target - functions[index])
                    };
                    format!("{section}.f{index}{delta}")
                }
                _ => format!("{section}.d{:x}", target - owner.section.address),
            }
        };

        let mut sets: Vec<Dictionary> = Vec::new();
        let mut fallback = String::new();
        if let Some(section) = kernel
            .sections()
            .find(|section| section.segment_name == "__LINKINFO" && section.name == "__symbolsets")
        {
            let mut root = plist_at(self.collection, section.address, section.size)?;
            if let Some(Value::Array(list)) = root.remove("SymbolsSets") {
                sets = list
                    .into_iter()
                    .filter_map(Value::into_dictionary)
                    .collect();
            }
            fallback = root
                .get("WeakRefFallbackSymbol")
                .and_then(Value::as_dictionary)
                .and_then(|dictionary| string(dictionary, "SymbolName"))
                .unwrap_or_default()
                .to_string();
        }
        let mut set_names: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut private_prefixes: Vec<&str> = Vec::new();
        let mut reserved: HashSet<&str> = HashSet::new();
        for set in &sets {
            let identifier = string(set, "CFBundleIdentifier").unwrap_or_default();
            for symbol in symbols_of(set) {
                let name = string(symbol, "SymbolName").unwrap_or_default();
                let prefix = string(symbol, "SymbolPrefix").unwrap_or_default();
                let alias = string(symbol, "AliasTarget").unwrap_or_default();
                if !prefix.is_empty() {
                    if identifier == "com.apple.kpi.private" {
                        private_prefixes.push(prefix);
                    }
                } else if !alias.is_empty() {
                    reserved.insert(name);
                    reserved.insert(alias);
                } else if !name.is_empty() {
                    set_names.entry(identifier).or_default().push(name);
                }
            }
        }
        if !fallback.is_empty() {
            reserved.insert(&fallback);
        }
        let mut dependencies: HashMap<&str, Vec<&str>> = HashMap::new();
        for info in &infos {
            if let (Some(identifier), Some(libraries)) = (
                string(info, "CFBundleIdentifier"),
                info.get("OSBundleLibraries").and_then(Value::as_dictionary),
            ) {
                let mut keys: Vec<&str> = libraries.keys().map(String::as_str).collect();
                keys.sort_unstable();
                dependencies.insert(identifier, keys);
            }
        }
        let mut deps: HashMap<&str, Vec<&str>> = HashMap::new();
        for (identifier, direct) in &dependencies {
            let mut seen: HashSet<&str> = HashSet::from([*identifier]);
            let mut queue = direct.clone();
            let mut index = 0;
            let mut closure = Vec::new();
            while index < queue.len() {
                let dependency = queue[index];
                index += 1;
                if seen.insert(dependency) {
                    closure.push(dependency);
                    queue.extend(dependencies.get(dependency).into_iter().flatten());
                }
            }
            closure.sort_unstable();
            deps.insert(identifier, closure);
        }
        let dependencies_of =
            |identifier: &str| deps.get(identifier).map(Vec::as_slice).unwrap_or_default();
        let set_has = |dependency: &str, name: &str| {
            set_names
                .get(dependency)
                .is_some_and(|names| names.contains(&name))
        };

        let mut result = LinkSymbols::default();
        let mut names = Names::default();
        let mut known_owners: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut known_addresses: Vec<u64> = known
            .keys()
            .copied()
            .filter(|address| lookup(*address).is_some())
            .collect();
        known_addresses.sort_unstable();
        for address in &known_addresses {
            if let Some(owner) = lookup(*address) {
                for name in &known[address] {
                    known_owners.entry(name).or_default().insert(owner.entry);
                }
            }
        }
        let text_start = kernel
            .sections()
            .find(|section| section.segment_name == "__TEXT_EXEC" && section.name == "__text")
            .map_or(0, |section| section.address);
        for address in &known_addresses {
            if let Some(owner) = lookup(*address) {
                for name in known[address]
                    .iter()
                    .filter(|name| !name.is_empty() && *name != "_kmod_info")
                {
                    if reserved.contains(name.as_str()) && *address == text_start {
                        continue;
                    }
                    if owner.entry != KERNEL
                        && known_owners
                            .get(name.as_str())
                            .is_some_and(|owners| owners.len() > 1)
                    {
                        names
                            .exports
                            .entry(owner.entry.to_string())
                            .or_default()
                            .push(Symbol::new(name.clone(), 0xe, owner.index, *address));
                    } else {
                        names.define(owner, name, *address);
                    }
                }
            }
        }

        let mut next_name: HashMap<&str, usize> = HashMap::new();
        for (importer, target) in needs {
            let owner =
                lookup(target).ok_or_else(|| malformed("an import target left its image"))?;
            let known_import = known.get(&target).into_iter().flatten().find(|name| {
                names.defined.get(name.as_str()) == Some(&target)
                    && (owner.entry != KERNEL
                        || dependencies_of(importer).iter().any(|dependency| {
                            set_has(dependency, name)
                                || (*dependency == "com.apple.kpi.private"
                                    && private_prefixes
                                        .iter()
                                        .any(|prefix| name.starts_with(prefix)))
                        }))
            });
            let mut name: Option<String> = known_import.cloned();
            if name.is_none() && owner.entry != KERNEL {
                name = Some(names.unique(
                    &format!("_kc.{}.{}", owner.entry, position_name(owner, target)),
                    target,
                ));
            } else if name.is_none() {
                match private_prefixes.first() {
                    Some(prefix)
                        if dependencies_of(importer).contains(&"com.apple.kpi.private") =>
                    {
                        name = Some(names.unique(
                            &format!("{prefix}_kc.{}", position_name(owner, target)),
                            target,
                        ));
                    }
                    _ => {
                        for candidate in names.names_at.get(&target).into_iter().flatten() {
                            if dependencies_of(importer)
                                .iter()
                                .any(|dependency| set_has(dependency, candidate))
                            {
                                name = Some(candidate.clone());
                            }
                        }
                        for dependency in dependencies_of(importer) {
                            let candidates = set_names
                                .get(dependency)
                                .map(Vec::as_slice)
                                .unwrap_or_default();
                            while name.is_none()
                                && next_name.get(dependency).copied().unwrap_or(0)
                                    < candidates.len()
                            {
                                let cursor = next_name.entry(dependency).or_insert(0);
                                let candidate = candidates[*cursor];
                                *cursor += 1;
                                if !names.defined.contains_key(candidate)
                                    && !reserved.contains(candidate)
                                    && !is_vtable(candidate)
                                {
                                    name = Some(candidate.to_string());
                                }
                            }
                        }
                    }
                }
            }
            match name {
                None => result.unresolved.push((importer.to_string(), target)),
                Some(name) => {
                    if names
                        .defined
                        .get(&name)
                        .is_some_and(|other| *other != target)
                    {
                        return Err(malformed(format!(
                            "the synthesized import {name} is ambiguous"
                        )));
                    }
                    names.define(owner, &name, target);
                    result
                        .imports
                        .entry(importer.to_string())
                        .or_default()
                        .push(Symbol::new(name, 1, 0, target));
                }
            }
        }

        let text = kernel
            .sections()
            .find(|section| section.segment_name == "__TEXT_EXEC" && section.name == "__text");
        if let Some(text) = text
            && let Some(text_owner) = lookup(text.address)
        {
            let mut reserved_names: Vec<&str> = reserved.iter().copied().collect();
            reserved_names.sort_unstable();
            for name in reserved_names {
                let mut is_alias_target = false;
                let mut alias_address = 0;
                for set in &sets {
                    for symbol in
                        symbols_of(set).filter(|symbol| string(symbol, "AliasTarget") == Some(name))
                    {
                        is_alias_target = true;
                        if let Some(address) =
                            string(symbol, "SymbolName").and_then(|alias| names.defined.get(alias))
                            && alias_address == 0
                            && lookup(*address).is_some_and(|owner| owner.entry == KERNEL)
                        {
                            alias_address = *address;
                        }
                    }
                }
                if names.defined.get(name).is_some_and(|address| {
                    lookup(*address).is_some_and(|owner| owner.entry == KERNEL)
                }) {
                    continue;
                }
                let alias_owner = lookup(alias_address).filter(|_| alias_address != 0);
                if let Some(owner) = alias_owner {
                    if names.defined.contains_key(name) {
                        names
                            .exports
                            .entry(KERNEL.to_string())
                            .or_default()
                            .push(Symbol::new(
                                name.to_string(),
                                0xf,
                                owner.index,
                                alias_address,
                            ));
                    } else {
                        names.define(owner, name, alias_address);
                    }
                } else if is_alias_target || name == fallback {
                    if names.defined.contains_key(name) {
                        names
                            .exports
                            .entry(KERNEL.to_string())
                            .or_default()
                            .push(Symbol::new(
                                name.to_string(),
                                0xf,
                                text_owner.index,
                                text.address,
                            ));
                    } else {
                        names.define(text_owner, name, text.address);
                    }
                }
            }
        }
        for info in &infos {
            if let Some(identifier) = string(info, "CFBundleIdentifier")
                && self.images.contains_key(identifier)
                && let Some(address) = crate::prelink::unsigned(info, "_PrelinkKmodInfo")
                && let Some(owner) = lookup(address)
                && owner.entry == identifier
            {
                names
                    .exports
                    .entry(identifier.to_string())
                    .or_default()
                    .push(Symbol::new(
                        "_kmod_info".to_string(),
                        0xf,
                        owner.index,
                        address,
                    ));
            }
        }
        result.exports = names.exports;
        for exports in result.exports.values_mut() {
            exports.sort_by(|left, right| left.name.cmp(&right.name));
        }
        for imports in result.imports.values_mut() {
            imports.sort_by(|left, right| left.name.cmp(&right.name));
        }
        Ok(result)
    }
}
