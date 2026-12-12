use super::read::file_stem;
use super::*;
use crate::mode::set_mode;
use apple_codesign_quick::Bundle;
use macho::{DependencyKind, LoadCommandEdits, MachO};
use plist::{Dictionary, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// A tweak to inject, and how its injected libraries are linked.
pub struct Chosen<'t> {
    pub tweak: &'t Tweak,
    /// Linked with `LC_LOAD_WEAK_DYLIB`, so the app still launches without it.
    pub weak: bool,
}

#[derive(Debug, Error)]
pub enum InjectError {
    #[error("{}", .0.message)]
    Blocked(Problem),
    #[error("The app already has Frameworks/{}", .0.display())]
    Exists(PathBuf),
    #[error("Cannot {action} {}: {source}", path.display())]
    IO {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("Cannot inject into {}: {source}", path.display())]
    MachO { path: PathBuf, source: macho::Error },
    #[error("Cannot inject into the app: {0}")]
    CodeSign(#[from] apple_codesign_quick::CodeSignError),
}

/// Put the tweaks in the app's Frameworks folder and have its executable load the injected ones.
pub fn inject(
    bundle: &mut Bundle,
    chosen: &[Chosen<'_>],
    included: &[IncludedChange],
    injection: &Injection,
) -> Result<(), InjectError> {
    if let Some(problem) = injection.blocking() {
        return Err(InjectError::Blocked(problem.clone()));
    }
    let frameworks = bundle.path().join(FRAMEWORKS);
    // Removed ones go first, so that their replacements can take their place.
    let mut removed_dependencies = BTreeSet::new();
    let mut changed_kinds = BTreeMap::new();
    for change in included {
        if change.removed {
            let top = change.tweak.file.split('/').next().unwrap_or_default();
            let path = frameworks.join(top);
            let removal = match path.is_dir() {
                true => fs::remove_dir_all(&path),
                false => fs::remove_file(&path),
            };
            match removal {
                Err(source) if source.kind() != io::ErrorKind::NotFound => {
                    return Err(InjectError::IO {
                        action: "remove",
                        path,
                        source,
                    });
                }
                _ => {}
            }
            removed_dependencies.insert(change.tweak.load.path.clone());
        } else {
            let kind = match change.weak {
                true => DependencyKind::Weak,
                false => DependencyKind::Load,
            };
            if kind != change.tweak.load.kind {
                changed_kinds.insert(change.tweak.load.path.clone(), kind);
            }
        }
    }
    let changed = LoadCommandEdits {
        changed_dependencies: injection.rewrites.clone(),
        ..LoadCommandEdits::default()
    };
    let mut loads = Vec::new();
    let mut framework_names = BTreeSet::new();
    for (index, Chosen { tweak, weak }) in chosen.iter().enumerate() {
        for file in tweak.files.iter().filter(|file| {
            !injection
                .skipped
                .contains(&(index, file.destination.clone()))
        }) {
            let path = frameworks.join(&file.destination);
            if path.exists() {
                return Err(InjectError::Exists(file.destination.clone()));
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|source| InjectError::IO {
                    action: "create",
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            let contents = match &file.binary {
                Some(_) => {
                    let macho_error = |source| InjectError::MachO {
                        path: file.destination.clone(),
                        source,
                    };
                    let mut macho = MachO::parse(&file.contents).map_err(macho_error)?;
                    macho.edit_load_commands(&changed).map_err(macho_error)?;
                    macho.into_bytes().map_err(macho_error)?
                }
                None => file.contents.clone(),
            };
            let mode = match file.binary {
                Some(_) => 0o755,
                None => 0o644,
            };
            fs::write(&path, contents)
                .and_then(|()| set_mode(&path, mode))
                .map_err(|source| InjectError::IO {
                    action: "write",
                    path: path.clone(),
                    source,
                })?;
            if let Some(framework) = file.destination.iter().next()
                && framework.to_string_lossy().ends_with(".framework")
            {
                framework_names.insert(PathBuf::from(framework));
            }
            if file.injected {
                loads.push(Dependency {
                    kind: match weak {
                        true => DependencyKind::Weak,
                        false => DependencyKind::Load,
                    },
                    path: file.install_name(),
                });
            }
        }
    }
    // The signer signs a framework only if its Info.plist says what it is.
    for framework in framework_names {
        write_framework_info(&frameworks.join(&framework), bundle.identifier())?;
    }

    let executable = bundle.executable_mut()?;
    executable
        .edit_load_commands(&LoadCommandEdits {
            dependencies: loads,
            rpaths: vec![String::from(FRAMEWORKS_RPATH)],
            changed_kinds,
            removed_dependencies,
            ..LoadCommandEdits::default()
        })
        .map_err(|source| InjectError::MachO {
            path: PathBuf::from("the app's executable"),
            source,
        })
}

fn write_framework_info(framework: &Path, app_bundle_id: &str) -> Result<(), InjectError> {
    let info_path = framework.join("Info.plist");
    if info_path.exists() {
        return Ok(());
    }
    let name = file_stem(framework);
    // Only the signature carries this identifier; frameworks need no App ID.
    let sanitized: String = name
        .chars()
        .map(|character| match character.is_ascii_alphanumeric() {
            true => character,
            false => '-',
        })
        .collect();
    let info = Dictionary::from_iter([
        ("CFBundleExecutable", Value::from(name.clone())),
        (
            "CFBundleIdentifier",
            Value::from(format!("{app_bundle_id}.{sanitized}")),
        ),
        ("CFBundleInfoDictionaryVersion", Value::from("6.0")),
        ("CFBundleName", Value::from(name)),
        ("CFBundlePackageType", Value::from("FMWK")),
        ("CFBundleShortVersionString", Value::from("1.0")),
        ("CFBundleVersion", Value::from("1")),
    ]);
    Value::Dictionary(info)
        .to_file_xml(&info_path)
        .map_err(|error| InjectError::IO {
            action: "write",
            path: info_path,
            source: io::Error::other(error),
        })
}

/// Whether the app's executable is still encrypted by the App Store.
pub fn is_encrypted(bundle: &mut Bundle) -> Result<bool, InjectError> {
    let executable = bundle.executable_mut()?;
    for slice in executable.slices() {
        let encryption = slice.encryption().map_err(|source| InjectError::MachO {
            path: PathBuf::from("the app's executable"),
            source,
        })?;
        if encryption.is_some_and(|encryption| encryption.is_encrypted()) {
            return Ok(true);
        }
    }
    Ok(false)
}
