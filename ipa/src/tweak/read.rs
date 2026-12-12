use super::binary::binary;
use super::deb::read_package;
use super::*;
use plist::{Dictionary, Value};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Read the tweak at `path`, by its extension.
pub fn read(path: &Path) -> Result<Tweak, Error> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("deb") => read_package(path),
        Some(extension) if extension.eq_ignore_ascii_case("dylib") => read_library(path),
        Some(extension) if extension.eq_ignore_ascii_case("framework") => read_framework(path),
        _ => Err(Error::Kind(path.to_path_buf())),
    }
}

pub fn is_tweak(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            ["deb", "dylib", "framework"]
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
}

pub(super) fn file_stem(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_limited(path: &Path) -> Result<Vec<u8>, Error> {
    let length = fs::metadata(path).map_err(io_error("read", path))?.len();
    if length > MAX_TWEAK_SIZE {
        return Err(Error::TooLarge(path.to_path_buf()));
    }
    fs::read(path).map_err(io_error("read", path))
}

pub(super) fn read_library(path: &Path) -> Result<Tweak, Error> {
    let contents = read_limited(path)?;
    let binary = binary(&contents).map_err(|source| Error::NotMachO {
        path: path.to_path_buf(),
        source,
    })?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Tweak {
        kind: TweakKind::Library,
        name: file_stem(path),
        version: None,
        files: vec![TweakFile {
            destination: PathBuf::from(name),
            contents,
            injected: true,
            binary: Some(binary),
            filter: None,
        }],
        left_out: Vec::new(),
    })
}

fn read_framework(path: &Path) -> Result<Tweak, Error> {
    let stem = file_stem(path);
    let framework = format!("{stem}.framework");
    let info: Option<Dictionary> = plist::from_file(path.join("Info.plist")).ok();
    let executable = info
        .as_ref()
        .and_then(|info| info.get("CFBundleExecutable"))
        .and_then(Value::as_string)
        .unwrap_or(&stem)
        .to_string();

    let mut files = Vec::new();
    let mut left_out = Vec::new();
    let mut total = 0;
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = entry.map_err(|error| Error::IO {
            action: "read",
            path: path.to_path_buf(),
            source: error.into(),
        })?;
        let relative = entry.path().strip_prefix(path).unwrap_or(entry.path());
        // Its old signature is replaced when the app is signed.
        if relative.starts_with("_CodeSignature") {
            continue;
        }
        if entry.file_type().is_symlink() {
            left_out.push(format!("The link {}", relative.display()));
        } else if entry.file_type().is_file() {
            let contents = fs::read(entry.path()).map_err(io_error("read", entry.path()))?;
            total += contents.len() as u64;
            if total > MAX_TWEAK_SIZE {
                return Err(Error::TooLarge(path.to_path_buf()));
            }
            let is_executable = relative == Path::new(&executable);
            let binary = match is_executable {
                true => Some(binary(&contents).map_err(|source| Error::NotMachO {
                    path: entry.path().to_path_buf(),
                    source,
                })?),
                false => None,
            };
            files.push(TweakFile {
                destination: Path::new(&framework).join(relative),
                contents,
                injected: is_executable,
                binary,
                filter: None,
            });
        }
    }
    if !files.iter().any(|file| file.injected) {
        return Err(Error::NoExecutable {
            path: path.to_path_buf(),
            executable,
        });
    }
    Ok(Tweak {
        kind: TweakKind::Framework,
        name: stem,
        version: info
            .as_ref()
            .and_then(|info| info.get("CFBundleShortVersionString"))
            .and_then(Value::as_string)
            .map(String::from),
        files,
        left_out,
    })
}
