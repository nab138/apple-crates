use super::{Archive, entry_name, read_entry};
use crate::MAX_METADATA_SIZE;
use crate::icon::normalize_png_for_display;
use plist::{Dictionary, Value};

pub(super) async fn extract_icon(
    reader: &Archive,
    app_prefix: &str,
    info: &Dictionary,
    bundle_id: &str,
) -> Option<Vec<u8>> {
    // Later entries are the larger variants.
    for candidate in icon_candidates(info).iter().rev() {
        if let Some((index, name)) = find_icon_entry(reader, app_prefix, candidate)
            && let Ok(bytes) = read_entry(reader, index, name, MAX_METADATA_SIZE).await
            && let Some(icon) = normalized(bundle_id, &bytes)
        {
            return Some(icon);
        }
    }

    let (index, name) = reader
        .file()
        .entries()
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let name = entry_name(entry)?;
            let lower = name.to_ascii_lowercase();
            (name.starts_with(app_prefix) && lower.ends_with(".png") && lower.contains("icon"))
                .then_some((index, name, entry.compressed_size()))
        })
        .max_by_key(|(_, _, size)| *size)
        .map(|(index, name, _)| (index, name))?;
    let bytes = read_entry(reader, index, name, MAX_METADATA_SIZE)
        .await
        .ok()?;
    normalized(bundle_id, &bytes)
}

fn normalized(bundle_id: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    normalize_png_for_display(bytes)
        .inspect_err(|error| log::warn!("Cannot read the app icon of {bundle_id}: {error}"))
        .ok()
}

fn icon_candidates(info: &Dictionary) -> Vec<String> {
    let names = |value: Option<&Value>| -> Vec<String> {
        match value {
            Some(Value::Array(values)) => values
                .iter()
                .filter_map(Value::as_string)
                .map(ToString::to_string)
                .collect(),
            Some(Value::String(value)) => vec![value.clone()],
            _ => Vec::new(),
        }
    };
    let mut candidates = names(info.get("CFBundleIconFiles"));
    for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
        let primary = info
            .get(key)
            .and_then(Value::as_dictionary)
            .and_then(|icons| icons.get("CFBundlePrimaryIcon"))
            .and_then(Value::as_dictionary);
        if let Some(primary) = primary {
            candidates.extend(names(primary.get("CFBundleIconFiles")));
        }
    }
    candidates
}

fn find_icon_entry<'a>(
    reader: &'a Archive,
    app_prefix: &str,
    candidate: &str,
) -> Option<(usize, &'a str)> {
    let candidate = candidate.trim_start_matches('/');
    let forms = if candidate.ends_with(".png") {
        vec![candidate.to_string()]
    } else {
        vec![
            format!("{candidate}@3x.png"),
            format!("{candidate}@2x.png"),
            format!("{candidate}.png"),
            candidate.to_string(),
        ]
    };
    reader
        .file()
        .entries()
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            let name = entry_name(entry)?;
            let relative = name.strip_prefix(app_prefix)?;
            forms
                .iter()
                .any(|form| relative == form || relative.ends_with(&format!("/{form}")))
                .then_some((index, name))
        })
}
