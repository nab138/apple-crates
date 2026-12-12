// Derived from vphone-cli's KDKExtraction.swift (MIT, Lakr233): recover the inputs, export the
// executables and reconstruct the bundle metadata of a kernel collection.
use crate::error::{Error, Result, malformed};
use crate::export::ImageExport;
use crate::image::{KernelCollection, LC_UNIXTHREAD, LC_UUID, Symbol};
use crate::kdk::{KERNEL, Kdk};
use crate::prelink::{KnownSymbols, plist_at, prelink_info, string};
use crate::recovery::{Recovery, Reference};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;

/// A standalone Mach-O of the collection and where a KDK keeps it.
#[derive(Debug, Clone)]
pub struct ExtractedImage {
    /// The bundle identifier, or `com.apple.kernel`.
    pub entry_id: String,
    pub macho: Vec<u8>,
    /// The bundle's Info.plist with the cache builder's keys removed, if the collection has one.
    pub info_plist: Option<Dictionary>,
    /// Where the Mach-O goes in a KDK, such as `System/Library/Kernels/kernel`.
    pub path: String,
    /// Where the Info.plist goes in a KDK.
    pub info_plist_path: Option<String>,
}

/// Everything extraction learns from the whole collection before any image is exported: the
/// references of each image and the names of its imports and exports.
pub struct Analysis<'lt> {
    collection: &'lt KernelCollection<'lt>,
    references: BTreeMap<String, Vec<Reference>>,
    imports: std::collections::HashMap<String, Vec<Symbol>>,
    exports: std::collections::HashMap<String, Vec<Symbol>>,
    infos: Vec<Dictionary>,
}

impl<'lt> KernelCollection<'lt> {
    /// Recover the references of every entry and name what the entries import from each other.
    /// `known` names addresses the collection is stripped of, as a recipe's symbol map does; the
    /// others are named after their position. It fails if an import stays unnamed, since the
    /// image would keep pointing into the collection.
    pub fn analyse(&'lt self, known: &KnownSymbols) -> Result<Analysis<'lt>> {
        let recovery = Recovery::new(self)?;
        let references = recovery.recover()?;
        let symbols = recovery.synthesize_symbols(&references, known)?;
        if symbols.unresolved.is_empty() {
            Ok(Analysis {
                collection: self,
                references,
                imports: symbols.imports,
                exports: symbols.exports,
                infos: prelink_info(self)?,
            })
        } else {
            Err(Error::Unresolved {
                count: symbols.unresolved.len(),
                examples: symbols
                    .unresolved
                    .iter()
                    .take(5)
                    .map(|(importer, target)| format!("{importer} -> {target:#x}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            })
        }
    }

    /// Analyse the collection without a symbol map and extract every entry.
    pub fn extract_all(&'lt self) -> Result<Vec<ExtractedImage>> {
        self.analyse(&KnownSymbols::new())?.extract_all()
    }
}

/// The paths of a bundle, relative to the KDK's `System/Library/Extensions`.
struct BundlePaths {
    bundle: String,
    plist: String,
    executable: Option<String>,
}

/// A relative path with no empty, `.` or `..` component, so a hostile bundle path cannot leave
/// the KDK.
pub(crate) fn child_path(root: &str, relative: &str) -> Result<String> {
    if relative.is_empty()
        || relative.starts_with('/')
        || relative.contains('\0')
        || relative
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        Err(malformed(format!("The KDK path {relative} is unsafe")))
    } else {
        Ok(format!("{root}/{relative}"))
    }
}

pub(crate) const EXTENSIONS: &str = "System/Library/Extensions";

fn bundle_layout(identifier: &str, info: &Dictionary) -> Result<BundlePaths> {
    let prefix = "/System/Library/Extensions/";
    let relative = string(info, "_PrelinkBundlePath")
        .and_then(|path| path.strip_prefix(prefix))
        .map_or_else(|| format!("{identifier}.kext"), str::to_string);
    let bundle = child_path(EXTENSIONS, &relative)?;
    let mut executable = string(info, "_PrelinkExecutableRelativePath")
        .unwrap_or_default()
        .to_string();
    let mut contents = executable.starts_with("Contents/");
    if executable.is_empty() {
        contents = match string(info, "DTPlatformName") {
            Some(platform) => platform == "macosx",
            None => info
                .get("CFBundleSupportedPlatforms")
                .and_then(Value::as_array)
                .is_some_and(|platforms| {
                    platforms
                        .iter()
                        .any(|platform| platform.as_string() == Some("MacOSX"))
                }),
        };
        if let Some(name) = string(info, "CFBundleExecutable").filter(|name| !name.is_empty()) {
            executable = format!("{}{name}", if contents { "Contents/MacOS/" } else { "" });
        }
    }
    Ok(BundlePaths {
        plist: format!(
            "{bundle}/{}",
            if contents {
                "Contents/Info.plist"
            } else {
                "Info.plist"
            }
        ),
        executable: if executable.is_empty() {
            None
        } else {
            Some(child_path(&bundle, &executable)?)
        },
        bundle,
    })
}

/// The bundle's Info.plist without what the cache builder added.
fn standalone_info(info: &Dictionary) -> Dictionary {
    info.iter()
        .filter(|(key, _)| {
            !key.starts_with("_Prelink")
                && !["_InfoPlistDigest", "OSBundleUUID", "CFBundleNumericVersion"]
                    .contains(&key.as_str())
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

pub(crate) fn plist_bytes(dictionary: &Dictionary) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &Value::Dictionary(dictionary.clone()))?;
    Ok(out)
}

impl Analysis<'_> {
    pub fn collection(&self) -> &KernelCollection<'_> {
        self.collection
    }

    /// The entry's references that the export relocates.
    pub fn references(&self, entry_id: &str) -> &[Reference] {
        self.references.get(entry_id).map_or(&[], Vec::as_slice)
    }

    /// The prelink info of every bundle of the collection, codeless ones included.
    pub fn infos(&self) -> &[Dictionary] {
        &self.infos
    }

    /// Rebuild one entry as a standalone Mach-O.
    pub fn extract(&self, entry_id: &str) -> Result<ExtractedImage> {
        let collection = self.collection;
        let mut image = collection.image(entry_id)?.clone();
        let (base, paths, info) = if entry_id == KERNEL {
            let thread = collection
                .unix_thread()
                .ok_or_else(|| malformed("The collection has no single LC_UNIXTHREAD"))?;
            let mut threads = image
                .commands
                .iter_mut()
                .filter(|command| command.command == LC_UNIXTHREAD);
            match (threads.next(), threads.next()) {
                (Some(command), None) => *command = thread.clone(),
                _ => return Err(malformed("The kernel has no single LC_UNIXTHREAD")),
            }
            (collection.base_address(), None, None)
        } else {
            let info = self
                .infos
                .iter()
                .find(|info| string(info, "CFBundleIdentifier") == Some(entry_id))
                .ok_or_else(|| malformed(format!("The prelink metadata has no {entry_id}")))?;
            (0, Some(bundle_layout(entry_id, info)?), Some(info))
        };
        let mut symbols = self.exports.get(entry_id).cloned().unwrap_or_default();
        symbols.extend(self.imports.get(entry_id).cloned().unwrap_or_default());
        let mut export =
            ImageExport::new(collection, &image, base, symbols, self.references(entry_id))?;
        let macho = export.export()?;
        match (paths, info) {
            (Some(paths), Some(info)) => Ok(ExtractedImage {
                entry_id: entry_id.to_string(),
                macho,
                info_plist: Some(standalone_info(info)),
                path: paths
                    .executable
                    .ok_or_else(|| malformed(format!("{entry_id} has no executable path")))?,
                info_plist_path: Some(paths.plist),
            }),
            _ => Ok(ExtractedImage {
                entry_id: entry_id.to_string(),
                macho,
                info_plist: None,
                path: "System/Library/Kernels/kernel".to_string(),
                info_plist_path: None,
            }),
        }
    }

    pub fn extract_all(&self) -> Result<Vec<ExtractedImage>> {
        self.collection
            .entries()
            .map(|entry| self.extract(&entry.identifier))
            .collect()
    }

    /// The KDK the collection makes: the kernel and every bundle as `ipsw kernel extract --kdk`
    /// lays them out, with the KPI pseudo-bundles and `SystemVersion.plist`.
    pub fn kdk(&self) -> Result<Kdk> {
        crate::kdk::build(self)
    }

    pub(crate) fn uuid_identity(&self) -> Option<String> {
        self.collection
            .commands
            .iter()
            .find(|command| command.command == LC_UUID)
            .map(|command| crate::kdk::uuid_string(&command.bytes[8..24]).to_uppercase())
    }

    /// The symbol sets the kernel exports, by pseudo-bundle identifier.
    pub(crate) fn symbol_sets(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let kernel = self.collection.image(KERNEL)?;
        if let Some(section) = kernel
            .sections()
            .find(|section| section.segment_name == "__LINKINFO" && section.name == "__symbolsets")
        {
            let mut root = plist_at(self.collection, section.address, section.size)?;
            if let Some(Value::Array(list)) = root.remove("SymbolsSets") {
                for set in list.iter().filter_map(Value::as_dictionary) {
                    let identifier = string(set, "CFBundleIdentifier").unwrap_or_default();
                    for symbol in set
                        .get("Symbols")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_dictionary)
                    {
                        if let Some(name) =
                            string(symbol, "SymbolName").filter(|name| !name.is_empty())
                        {
                            sets.entry(identifier.to_string())
                                .or_default()
                                .push(name.to_string());
                        }
                    }
                }
            }
        }
        Ok(sets)
    }
}

pub(crate) fn bundle_paths(
    identifier: &str,
    info: &Dictionary,
) -> Result<(String, String, Option<String>)> {
    let paths = bundle_layout(identifier, info)?;
    Ok((paths.bundle, paths.plist, paths.executable))
}

pub(crate) fn standalone(info: &Dictionary) -> Dictionary {
    standalone_info(info)
}
