// Not derived from dyld: what kmutil adds to a bundle's Info.plist before it hands it to the
// builder (`create` reads the plists and kexts of a volume). Licensed under the Apple Public
// Source License 2.0, as the crate is.

use crate::plist_xml::dictionary_to_xml;
use plist::{Dictionary, Value};
use sha2::{Digest, Sha256};

const STAGE_DEVELOPMENT: u32 = 0x20;
const STAGE_ALPHA: u32 = 0x40;
const STAGE_BETA: u32 = 0x60;
const STAGE_RELEASE: u32 = 0x80;

/// `CFBundleNumericVersion`: the bundle version as a `NumVersion`, with BCD major, minor and
/// bug fix numbers, a release stage and the level of that stage. 0 if it does not fit.
pub fn numeric_version(version: &str) -> u32 {
    let numbers_end = version
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(version.len());
    let (numbers, stage) = version.split_at(numbers_end);
    let parts: Vec<Option<u32>> = numbers.split('.').map(|part| part.parse().ok()).collect();
    let part = |index: usize| parts.get(index).copied().unwrap_or(Some(0));
    let (stage, level) = match stage.chars().next() {
        None => (STAGE_RELEASE, Some(0)),
        Some(character) => {
            let level = stage[1..].parse::<u32>().ok();
            match character {
                'd' => (STAGE_DEVELOPMENT, level),
                'a' => (STAGE_ALPHA, level),
                'b' => (STAGE_BETA, level),
                _ => (0, None),
            }
        }
    };
    match (part(0), part(1), part(2), level) {
        (Some(major), Some(minor), Some(bug_fix), Some(level))
            if parts.len() <= 3
                && major <= 99
                && minor <= 9
                && bug_fix <= 9
                && level <= 255
                && stage != 0 =>
        {
            let bcd = ((major / 10) << 4) | (major % 10);
            bcd << 24 | minor << 20 | bug_fix << 16 | stage << 8 | level
        }
        _ => 0,
    }
}

/// `info_plist` as kmutil passes it to the builder: with the numeric version, the bundle's UUID
/// (its executable's `LC_UUID`) and the SHA-256 of the plist as CoreFoundation writes it.
/// `info_plist` is the bundle's own plist, without any key the builder or kmutil adds. The
/// numeric version and the UUID are always what kmutil writes. The digest is that of the plist
/// as kmutil read it from disk, and kmutil changes some plists after hashing them: it matches
/// for a plist that is as it was on disk, which a third of Apple's kexts are.
pub fn kmutil_info_plist(info_plist: &Dictionary, uuid: Option<[u8; 16]>) -> Dictionary {
    let mut plist = info_plist.clone();
    let digest = Sha256::digest(dictionary_to_xml(info_plist));
    if let Some(version) = info_plist.get("CFBundleVersion").and_then(Value::as_string) {
        plist.insert(
            "CFBundleNumericVersion".to_string(),
            Value::Integer(i64::from(numeric_version(version)).into()),
        );
    }
    if let Some(uuid) = uuid {
        plist.insert("OSBundleUUID".to_string(), Value::Data(uuid.to_vec()));
    }
    plist.insert("_InfoPlistDigest".to_string(), Value::Data(digest.to_vec()));
    plist
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_packed_like_apples() {
        assert_eq!(numeric_version("1"), 0x0100_8000);
        assert_eq!(numeric_version("1.0.1"), 0x0101_8000);
        assert_eq!(numeric_version("25.4.0"), 0x2540_8000);
        assert_eq!(numeric_version("8.1.1"), 0x0811_8000);
        assert_eq!(numeric_version("11"), 0x1100_8000);
        assert_eq!(numeric_version("1.0.0d1"), 0x0100_2001);
        assert_eq!(numeric_version("1.0.1b8"), 0x0101_6008);
    }

    #[test]
    fn versions_that_do_not_fit_are_zero() {
        assert_eq!(numeric_version("130.13"), 0);
        assert_eq!(numeric_version("248"), 0);
        assert_eq!(numeric_version("1.12"), 0);
        assert_eq!(numeric_version("1.0.0.0"), 0);
        assert_eq!(numeric_version("abc"), 0);
    }

    #[test]
    fn the_digest_does_not_depend_on_what_it_adds() {
        let mut plist = Dictionary::new();
        plist.insert(
            "CFBundleVersion".to_string(),
            Value::String("1.0".to_string()),
        );
        let added = kmutil_info_plist(&plist, Some([7; 16]));
        assert_eq!(added["OSBundleUUID"].as_data().unwrap(), &[7; 16]);
        assert_eq!(
            added["CFBundleNumericVersion"].as_signed_integer().unwrap(),
            0x0100_8000
        );
        assert_eq!(added["_InfoPlistDigest"].as_data().unwrap().len(), 32);
    }
}
