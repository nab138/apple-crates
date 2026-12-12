use super::binary::binary;
use super::read::file_stem;
use super::*;
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

/// A file or link in a package's data, by its path with any rootless `var/jb/` prefix removed.
enum Item {
    File(Vec<u8>),
    Link(String),
}

pub(super) fn read_package(path: &Path) -> Result<Tweak, Error> {
    let package_error = |message: String| Error::Package {
        path: path.to_path_buf(),
        message,
    };
    let file = fs::File::open(path).map_err(io_error("open", path))?;
    let mut archive = ar::Archive::new(BufReader::new(file));
    let (mut control, mut data) = (None, None);
    while let Some(entry) = archive.next_entry() {
        let mut entry = entry.map_err(|error| package_error(error.to_string()))?;
        let name = String::from_utf8_lossy(entry.header().identifier())
            .trim_end_matches('/')
            .to_string();
        if name.starts_with("control.tar") {
            control = Some(decompress(&name, &mut entry).map_err(package_error)?);
        } else if name.starts_with("data.tar") {
            data = Some(decompress(&name, &mut entry).map_err(package_error)?);
        }
    }
    let data = data.ok_or_else(|| package_error(String::from("it has no data.tar")))?;
    let fields = control
        .and_then(|control| read_tar(&control).ok())
        .and_then(|items| match items.get("control") {
            Some(Item::File(bytes)) => Some(control_fields(bytes)),
            _ => None,
        })
        .unwrap_or_default();
    let items = read_tar(&data).map_err(package_error)?;

    let mut files: Vec<TweakFile> = Vec::new();
    let mut left_out = BTreeSet::new();
    let mut other_files: Vec<&str> = Vec::new();
    // Injected ones first: a rootless package often links one copy to the other, and they win.
    let mut placed: Vec<(&str, PathBuf, bool)> = Vec::new();
    for item_path in items.keys() {
        match package_place(item_path) {
            Some(Place::Injected(name)) => placed.push((item_path, PathBuf::from(name), true)),
            Some(Place::Library(name)) => placed.push((item_path, PathBuf::from(name), false)),
            Some(Place::Framework(relative)) => {
                placed.push((item_path, PathBuf::from(relative), false))
            }
            Some(Place::Filter) => {}
            None => match left_out_note(item_path) {
                Some(note) => {
                    left_out.insert(note);
                }
                None => other_files.push(item_path),
            },
        }
    }
    placed.sort_by_key(|(_, _, injected)| !injected);
    for (item_path, destination, injected) in placed {
        let contents = match &items[item_path] {
            Item::File(bytes) => Some(bytes.clone()),
            Item::Link(_) => resolve_link(&items, item_path).cloned(),
        };
        match contents {
            _ if files.iter().any(|file| file.destination == destination) => {}
            Some(contents) => {
                let is_binary = injected
                    || destination
                        .extension()
                        .is_some_and(|extension| extension == "dylib")
                    || is_framework_binary(&destination);
                let filter = injected.then(|| filter_for(&items, item_path)).flatten();
                files.push(TweakFile {
                    binary: is_binary.then(|| binary(&contents).ok()).flatten(),
                    destination,
                    contents,
                    injected,
                    filter,
                });
            }
            None => {
                left_out.insert(format!(
                    "The link {item_path}, which leads outside the package"
                ));
            }
        }
    }
    match other_files.as_slice() {
        [] => {}
        [path] => {
            left_out.insert(path.to_string());
        }
        [path, rest @ ..] => {
            left_out.insert(format!("{path} and {}", count_files(rest.len())));
        }
    }
    // A framework whose binary is a link resolves to a copy; I still need to know it is one.
    for file in &mut files {
        if file.binary.is_none() && is_framework_binary(&file.destination) {
            file.binary = binary(&file.contents).ok();
        }
    }
    Ok(Tweak {
        kind: TweakKind::Package,
        name: fields
            .get("Name")
            .or_else(|| fields.get("Package"))
            .cloned()
            .unwrap_or_else(|| file_stem(path)),
        version: fields.get("Version").cloned(),
        files,
        left_out: left_out.into_iter().collect(),
    })
}

/// `data` of a package member, decompressed as its name says, up to the size limit.
fn decompress(name: &str, reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut compressed = Vec::new();
    reader
        .take(MAX_TWEAK_SIZE)
        .read_to_end(&mut compressed)
        .map_err(|error| error.to_string())?;
    let mut output = LimitedWriter(Vec::new());
    let result = match name.rsplit_once('.').map(|(_, suffix)| suffix) {
        Some("tar") => output
            .write_all(&compressed)
            .map_err(|error| error.to_string()),
        Some("gz") => io::copy(
            &mut flate2::read::GzDecoder::new(compressed.as_slice()),
            &mut output,
        )
        .map(|_| ())
        .map_err(|error| error.to_string()),
        Some("xz") => lzma_rs::xz_decompress(&mut compressed.as_slice(), &mut output)
            .map_err(|error| error.to_string()),
        Some("lzma") => lzma_rs::lzma_decompress(&mut compressed.as_slice(), &mut output)
            .map_err(|error| error.to_string()),
        Some("zst") => ruzstd::decoding::StreamingDecoder::new(compressed.as_slice())
            .map_err(|error| error.to_string())
            .and_then(|mut decoder| {
                io::copy(&mut decoder, &mut output)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            }),
        _ => Err(format!("{name} is compressed in a way that cannot be read")),
    };
    result.map(|()| output.0)
}

/// A Vec that refuses to grow past the size limit, so a compression bomb stops early.
struct LimitedWriter(Vec<u8>);

impl Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() as u64 + buf.len() as u64 > MAX_TWEAK_SIZE {
            Err(io::Error::other(
                "the package holds more than a tweak needs",
            ))
        } else {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn read_tar(data: &[u8]) -> Result<BTreeMap<String, Item>, String> {
    let mut archive = tar::Archive::new(Cursor::new(data));
    let mut items = BTreeMap::new();
    for (index, entry) in archive
        .entries()
        .map_err(|error| error.to_string())?
        .enumerate()
    {
        if index >= MAX_ENTRIES {
            return Err(String::from("it holds more files than a tweak needs"));
        }
        let mut entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path().map_err(|error| error.to_string())?;
        // Paths leading out of the package are not taken.
        let path = match package_path(&path) {
            Some(path) => path,
            None => continue,
        };
        let item = match entry.header().entry_type() {
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let mut bytes = Vec::new();
                entry
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                Some(Item::File(bytes))
            }
            tar::EntryType::Symlink => entry
                .link_name()
                .ok()
                .flatten()
                .map(|target| Item::Link(target.to_string_lossy().into_owned())),
            // A hard link names another file of the archive, as an absolute path would.
            tar::EntryType::Link => entry
                .link_name()
                .ok()
                .flatten()
                .map(|target| Item::Link(format!("/{}", target.to_string_lossy()))),
            _ => None,
        };
        if let Some(item) = item {
            items.insert(path, item);
        }
    }
    Ok(items)
}

/// A package path made relative and rid of `var/jb/`, or None if it leads out of the package.
fn package_path(path: &Path) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    let parts = match parts.as_slice() {
        ["var", "jb", rest @ ..] => rest,
        parts => parts,
    };
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// What `link` finally points at within the package.
fn resolve_link<'i>(items: &'i BTreeMap<String, Item>, link: &str) -> Option<&'i Vec<u8>> {
    let mut current = link.to_string();
    for _ in 0..MAX_LINK_DEPTH {
        match items.get(&current)? {
            Item::File(bytes) => return Some(bytes),
            Item::Link(target) => {
                let joined = match target.starts_with('/') {
                    true => PathBuf::from(target),
                    false => Path::new(&current)
                        .parent()
                        .unwrap_or(Path::new(""))
                        .join(target),
                };
                current = normalize(&joined)?;
            }
        }
    }
    None
}

/// `path` with `..` applied, then as `package_path` makes it.
fn normalize(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str()?.to_string()),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    package_path(Path::new(&parts.join("/")))
}

enum Place<'p> {
    /// Loaded at launch, as Substrate loads it.
    Injected(&'p str),
    /// A library in `usr/lib`, linked by tweaks.
    Library(&'p str),
    /// A file of a framework in `Library/Frameworks`, relative to that folder.
    Framework(&'p str),
    /// A tweak's Substrate filter.
    Filter,
}

fn package_place(path: &str) -> Option<Place<'_>> {
    let injected_folder = [
        "Library/MobileSubstrate/DynamicLibraries/",
        "usr/lib/TweakInject/",
    ]
    .into_iter()
    .find_map(|folder| path.strip_prefix(folder))
    .filter(|name| !name.contains('/'));
    match injected_folder {
        Some(name) if name.ends_with(".dylib") => Some(Place::Injected(name)),
        Some(name) if name.ends_with(".plist") => Some(Place::Filter),
        _ => match (
            path.strip_prefix("usr/lib/"),
            path.strip_prefix("Library/Frameworks/"),
        ) {
            (Some(name), _) if !name.contains('/') && name.ends_with(".dylib") => {
                Some(Place::Library(name))
            }
            (_, Some(relative))
                if relative
                    .split_once('/')
                    .is_some_and(|(framework, _)| framework.ends_with(".framework")) =>
            {
                Some(Place::Framework(relative))
            }
            _ => None,
        },
    }
}

/// A note for left-out files worth naming as a group, or None for an ordinary file.
fn left_out_note(path: &str) -> Option<String> {
    if path.starts_with("Library/PreferenceBundles/")
        || path.starts_with("Library/PreferenceLoader/")
    {
        Some(String::from(
            "Its page in the Settings app, which needs a jailbreak",
        ))
    } else if path.starts_with("Library/Application Support/") {
        Some(String::from(
            "Its resources in Library/Application Support, which it looks for outside the app",
        ))
    } else {
        None
    }
}

fn count_files(count: usize) -> String {
    match count {
        1 => String::from("1 other file"),
        count => format!("{count} other files"),
    }
}

/// Whether `destination` is `X.framework/X`.
fn is_framework_binary(destination: &Path) -> bool {
    let parts: Vec<&str> = destination
        .iter()
        .filter_map(|part| part.to_str())
        .collect();
    matches!(parts.as_slice(), [framework, binary] if framework.strip_suffix(".framework") == Some(binary))
}

fn filter_for(items: &BTreeMap<String, Item>, dylib: &str) -> Option<Filter> {
    let plist = format!("{}.plist", dylib.strip_suffix(".dylib")?);
    let bytes = match items.get(&plist)? {
        Item::File(bytes) => bytes,
        Item::Link(_) => resolve_link(items, &plist)?,
    };
    let root: Dictionary = plist::from_bytes(bytes).ok()?;
    let filter = root.get("Filter")?.as_dictionary()?;
    let strings = |key: &str| -> Vec<String> {
        filter
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_string)
            .map(String::from)
            .collect()
    };
    Some(Filter {
        bundles: strings("Bundles"),
        executables: strings("Executables"),
    })
}

/// The `Field: value` lines of a package's control file.
fn control_fields(bytes: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| !line.starts_with([' ', '\t']))
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}
