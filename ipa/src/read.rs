use crate::executable;
use crate::info::info_metadata;
use crate::info::{app_groups, parse_plist, plist_string, required_plist_string};
use crate::{
    App, BundleKind, Entitlements, EntitlementsSource, Error, MAX_EXECUTABLE_SIZE,
    MAX_METADATA_SIZE, NestedBundle, io_error, tweak, zip_error,
};
use async_zip::{ZipEntry, ZipFile};
use futures_lite::io::AsyncReadExt;
use plist::Dictionary;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod icon;

type SeekReader =
    async_zip::tokio::read::seek::ZipFileReader<tokio::io::BufReader<tokio::fs::File>>;

// async_zip's file reader buffers 8 KB, and each refill is a trip through Tokio's blocking pool:
// reading Twitch's 108 MB executable took 26 s that way, and 0.4 s with a 1 MB buffer.
const READ_BUFFER_SIZE: usize = 1024 * 1024;

/// An IPA being read: its listing, and one buffered reader its entries are read through in turn.
pub(crate) struct Archive {
    listing: ZipFile,
    pub(crate) seek: futures::lock::Mutex<SeekReader>,
}

impl Archive {
    pub(crate) async fn open(path: &Path) -> Result<Archive, Error> {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(io_error("open", path))?;
        let seek =
            SeekReader::with_tokio(tokio::io::BufReader::with_capacity(READ_BUFFER_SIZE, file))
                .await
                .map_err(zip_error("the archive"))?;
        Ok(Archive {
            listing: seek.file().clone(),
            seek: futures::lock::Mutex::new(seek),
        })
    }

    pub(crate) fn file(&self) -> &ZipFile {
        &self.listing
    }
}

pub fn is_ipa(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("ipa"))
}

pub async fn read(path: PathBuf) -> Result<App, Error> {
    let metadata = tokio::fs::metadata(&path)
        .await
        .map_err(io_error("read", &path))?;
    if metadata.is_dir() {
        return Err(Error::Folder);
    }
    let reader = Archive::open(&path).await?;

    let info_index = reader
        .file()
        .entries()
        .iter()
        .position(|entry| entry_name(entry).is_some_and(is_app_info_plist))
        .ok_or(Error::NoApp)?;
    let app_prefix = entry_name(&reader.file().entries()[info_index])
        .and_then(|path| path.strip_suffix("Info.plist"))
        .ok_or(Error::NoApp)?
        .to_string();

    let info = read_plist(&reader, info_index, "Info.plist").await?;
    let app_metadata = info_metadata(&info)?;
    let bundle_id = &app_metadata.bundle_id;
    let executable = &app_metadata.executable;

    Ok(App {
        nested_bundles: read_nested_bundles(&reader, &app_prefix).await?,
        icon: icon::extract_icon(&reader, &app_prefix, &info, bundle_id).await,
        entitlements: read_entitlements(&reader, &app_prefix, executable).await,
        frameworks: frameworks(&reader, &app_prefix),
        included_tweaks: included_tweaks(&reader, &app_prefix, executable).await,
        path,
        size: metadata.len(),
        metadata: app_metadata,
        info,
    })
}

/// The tweaks the executable loads from Frameworks, found by reading only the load commands.
async fn included_tweaks(
    reader: &Archive,
    app_prefix: &str,
    executable: &str,
) -> Vec<tweak::IncludedTweak> {
    let executable = match find_entry(reader, &format!("{app_prefix}{executable}")) {
        Some(index) => read_load_commands(reader, index, executable).await,
        None => None,
    };
    let dependencies = executable
        .and_then(|slice| slice.dependencies().ok())
        .unwrap_or_default();
    let mut tweaks = Vec::new();
    for dependency in dependencies {
        let file = match tweak::frameworks_file(&dependency.path) {
            Some(file) => file.to_string(),
            None => continue,
        };
        let library = match find_entry(reader, &format!("{app_prefix}Frameworks/{file}")) {
            Some(index) => read_load_commands(reader, index, &file).await,
            None => None,
        };
        if let Some(install_name) = library
            .and_then(|slice| slice.install_name().ok().flatten())
            .filter(|install_name| tweak::is_tweak_install_name(install_name))
        {
            tweaks.push(tweak::IncludedTweak {
                file,
                load: dependency,
                install_name,
            });
        }
    }
    tweaks
}

/// The load commands of a Mach-O entry's arm64 slice, read from as little of the entry as they need.
async fn read_load_commands(reader: &Archive, index: usize, label: &str) -> Option<macho::Slice> {
    let mut length: usize = 64 * 1024;
    // The first read finds the slice and sizeofcmds; a second one covers them if they are further in.
    for _ in 0..2 {
        let prefix = read_prefix(reader, index, label, length).await.ok()?;
        let start = match macho::parse_fat_header(&prefix).ok()? {
            Some(fat) => fat
                .arches
                .iter()
                .find(|arch| arch.is_arm64() && arch.cpu_subtype() != macho::CPU_SUBTYPE_ARM64E)
                .or_else(|| fat.arches.first())?
                .offset(),
            None => 0,
        };
        let commands_len = prefix
            .get(start + 20..start + 24)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize);
        let needed = start + 32 + commands_len.unwrap_or(0);
        match commands_len {
            Some(_) if needed <= prefix.len() => {
                return macho::Slice::parse(prefix[start..needed].to_vec()).ok();
            }
            _ if needed as u64 > MAX_EXECUTABLE_SIZE => return None,
            _ => length = needed.max(start + 64 * 1024),
        }
    }
    None
}

/// The first `length` bytes of an entry, or fewer if it is shorter. The CRC can't be checked.
async fn read_prefix(
    reader: &Archive,
    index: usize,
    label: &str,
    length: usize,
) -> Result<Vec<u8>, Error> {
    let mut seek = reader.seek.lock().await;
    let mut entry = seek
        .reader_with_entry(index)
        .await
        .map_err(zip_error(label))?;
    let mut data = Vec::with_capacity(length);
    (&mut entry)
        .take(length as u64)
        .read_to_end(&mut data)
        .await
        .map_err(|source| Error::Zip {
            entry: label.to_string(),
            source: source.into(),
        })?;
    Ok(data)
}

/// What is directly in the app's Frameworks folder.
fn frameworks(reader: &Archive, app_prefix: &str) -> Vec<String> {
    let folder = format!("{app_prefix}Frameworks/");
    let names: BTreeSet<String> = reader
        .file()
        .entries()
        .iter()
        .filter_map(|entry| entry_name(entry)?.strip_prefix(folder.as_str()))
        .filter_map(|relative| relative.split('/').next())
        .filter(|name| !name.is_empty())
        .map(String::from)
        .collect();
    names.into_iter().collect()
}

async fn read_nested_bundles(
    reader: &Archive,
    app_prefix: &str,
) -> Result<Vec<NestedBundle>, Error> {
    let candidates: Vec<(usize, String, BundleKind)> = reader
        .file()
        .entries()
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let path = entry_name(entry)?;
            nested_bundle_kind(path, app_prefix).map(|kind| (index, path.to_string(), kind))
        })
        .collect();

    let mut bundles = Vec::with_capacity(candidates.len());
    for (index, path, kind) in candidates {
        let info = read_plist(reader, index, &path).await?;
        // Bundles without an executable, such as resource bundles, need no signature.
        if let Some(executable) = plist_string(&info, "CFBundleExecutable") {
            let bundle_id = required_plist_string(&info, &path, "CFBundleIdentifier")?.to_string();
            let prefix = path.strip_suffix("Info.plist").unwrap_or(&path);
            let entitlements = read_entitlements(reader, prefix, executable).await;
            bundles.push(NestedBundle {
                path: PathBuf::from(prefix.strip_prefix(app_prefix).unwrap_or(prefix)),
                name: plist_string(&info, "CFBundleDisplayName")
                    .or_else(|| plist_string(&info, "CFBundleName"))
                    .unwrap_or(&bundle_id)
                    .to_string(),
                app_groups: entitlements
                    .map(|entitlements| app_groups(&entitlements.values))
                    .unwrap_or_default(),
                bundle_id,
                kind,
            });
        }
    }

    bundles.sort_by(|left, right| left.bundle_id.cmp(&right.bundle_id));
    bundles.dedup_by(|left, right| left.bundle_id == right.bundle_id);
    Ok(bundles)
}

/// The entitlements of the bundle at `prefix`: those of its embedded profile, or
/// else those its executable was signed with.
async fn read_entitlements(
    reader: &Archive,
    prefix: &str,
    executable: &str,
) -> Option<Entitlements> {
    let profile = match find_entry(reader, &format!("{prefix}embedded.mobileprovision")) {
        Some(index) => read_entry(reader, index, "embedded.mobileprovision", MAX_METADATA_SIZE)
            .await
            .ok()
            .and_then(|bytes| profile_entitlements(&bytes)),
        None => None,
    };
    match profile {
        Some(values) => Some(Entitlements {
            source: EntitlementsSource::Profile,
            values,
        }),
        None => {
            let index = find_entry(reader, &format!("{prefix}{executable}"))?;
            let bytes = read_entry(reader, index, executable, MAX_EXECUTABLE_SIZE)
                .await
                .ok()?;
            Some(Entitlements {
                source: EntitlementsSource::Executable,
                values: executable::entitlements(&bytes)?,
            })
        }
    }
}

pub(crate) fn profile_entitlements(profile: &[u8]) -> Option<Dictionary> {
    // The profile is a CMS envelope around an XML property list.
    let start = find_bytes(profile, b"<?xml")?;
    let end = find_bytes(&profile[start..], b"</plist>")? + start + b"</plist>".len();
    let profile = parse_plist(&profile[start..end], "embedded.mobileprovision").ok()?;
    profile.get("Entitlements")?.as_dictionary().cloned()
}

pub(crate) fn nested_bundle_kind(path: &str, app_prefix: &str) -> Option<BundleKind> {
    let relative = path
        .strip_prefix(app_prefix)
        .and_then(|path| path.strip_suffix("/Info.plist"))
        .filter(|relative| !relative.is_empty())?;
    match Path::new(relative).extension()?.to_str()? {
        extension if extension.eq_ignore_ascii_case("appex") => Some(BundleKind::Extension),
        extension if extension.eq_ignore_ascii_case("app") => Some(BundleKind::App),
        _ => None,
    }
}

pub(crate) fn is_app_info_plist(path: &str) -> bool {
    path.strip_prefix("Payload/")
        .and_then(|path| path.strip_suffix("/Info.plist"))
        .is_some_and(|bundle| bundle.ends_with(".app") && !bundle.contains('/'))
}

pub(crate) fn entry_name(entry: &ZipEntry) -> Option<&str> {
    entry.filename().as_str().ok()
}

pub(crate) fn find_entry(reader: &Archive, name: &str) -> Option<usize> {
    reader
        .file()
        .entries()
        .iter()
        .position(|entry| entry_name(entry) == Some(name))
}

/// Read a whole entry, refusing ones larger than `limit` and checking its CRC.
pub(crate) async fn read_entry(
    reader: &Archive,
    index: usize,
    label: &str,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let declared = reader
        .file()
        .entries()
        .get(index)
        .map_or(0, |entry| entry.uncompressed_size());
    if declared > limit {
        return Err(Error::TooLarge(label.to_string()));
    }
    let mut seek = reader.seek.lock().await;
    let mut entry = seek
        .reader_with_entry(index)
        .await
        .map_err(zip_error(label))?;
    let mut data = Vec::with_capacity(declared as usize);
    (&mut entry)
        .take(limit + 1)
        .read_to_end(&mut data)
        .await
        .map_err(|source| Error::Zip {
            entry: label.to_string(),
            source: source.into(),
        })?;
    match (
        data.len() as u64 > limit,
        entry.compute_hash() == entry.entry().crc32(),
    ) {
        (true, _) => Err(Error::TooLarge(label.to_string())),
        (false, false) => Err(Error::Zip {
            entry: label.to_string(),
            source: async_zip::error::ZipError::CRC32CheckError,
        }),
        (false, true) => Ok(data),
    }
}

async fn read_plist(reader: &Archive, index: usize, label: &str) -> Result<Dictionary, Error> {
    let bytes = read_entry(reader, index, label, MAX_METADATA_SIZE).await?;
    parse_plist(&bytes, label)
}

pub(crate) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
