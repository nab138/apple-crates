// Ports VPhonePatchKit/Patch/PatchRecord.swift.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io;

/// One patch site, as vphone-cli's `PatchRecord` writes it with `--records-out`.
///
/// The fields are in the order Swift's `.sortedKeys` writes them, so `to_json` reproduces
/// upstream's files byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchRecord {
    pub after_disasm: String,
    pub before_disasm: String,
    pub component: String,
    pub file_offset: usize,
    #[serde(with = "base64_bytes")]
    pub original_bytes: Vec<u8>,
    pub patch_description: String,
    #[serde(rename = "patchID")]
    pub patch_id: String,
    #[serde(with = "base64_bytes")]
    pub patched_bytes: Vec<u8>,
    /// Swift's `encodeIfPresent`: absent from the JSON for raw images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_address: Option<u64>,
}

mod base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text: String = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// Reads a records file written by `patch-firmware --records-out` or `patch-component --records-out`.
pub fn records_from_json(json: &[u8]) -> Result<Vec<PatchRecord>, serde_json::Error> {
    serde_json::from_slice(json)
}

/// Writes records the way Foundation's `JSONEncoder` with `.prettyPrinted, .sortedKeys` does:
/// two-space indent, `" : "` between key and value, `/` escaped, no trailing newline.
pub fn records_to_json(records: &[PatchRecord]) -> Result<Vec<u8>, serde_json::Error> {
    if records.is_empty() {
        // Foundation prints an empty top-level array over three lines.
        return Ok(b"[\n\n]".to_vec());
    }
    let mut out = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut out, FoundationFormatter::new());
    records.serialize(&mut serializer)?;
    Ok(out)
}

/// serde_json's pretty printer with Foundation's spellings.
struct FoundationFormatter<'lt> {
    pretty: serde_json::ser::PrettyFormatter<'lt>,
}

impl FoundationFormatter<'_> {
    fn new() -> Self {
        FoundationFormatter {
            pretty: serde_json::ser::PrettyFormatter::with_indent(b"  "),
        }
    }
}

impl serde_json::ser::Formatter for FoundationFormatter<'_> {
    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_array(writer)
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_array(writer)
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pretty.begin_array_value(writer, first)
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_array_value(writer)
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_object(writer)
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object(writer)
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pretty.begin_object_key(writer, first)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b" : ")
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object_value(writer)
    }

    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        // Foundation escapes the solidus, which base64 is full of.
        let mut pieces = fragment.split('/');
        if let Some(first) = pieces.next() {
            writer.write_all(first.as_bytes())?;
        }
        for piece in pieces {
            writer.write_all(b"\\/")?;
            writer.write_all(piece.as_bytes())?;
        }
        Ok(())
    }
}

/// Lowercase hex, the spelling every patch log uses.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPSTREAM: &str = "[\n  {\n    \"afterDisasm\" : \"\\\"Loaded iBSS\\\"\",\n    \"beforeDisasm\" : \"\",\n    \"component\" : \"ibss\",\n    \"fileOffset\" : 672123,\n    \"originalBytes\" : \"PT09PT09PT09PT0=\",\n    \"patchDescription\" : \"serial label\",\n    \"patchID\" : \"ibss-cfw-serial_label\",\n    \"patchedBytes\" : \"TG9hZGVkIGlCU1M=\"\n  },\n  {\n    \"afterDisasm\" : \"nop \",\n    \"beforeDisasm\" : \"cbnz w0, 0x2182b78\",\n    \"component\" : \"kernelcache\",\n    \"fileOffset\" : 35137820,\n    \"originalBytes\" : \"YO7\\/NA==\",\n    \"patchDescription\" : \"NOP cbnz (rootvp auth) [_bsd_init]\",\n    \"patchID\" : \"kernel-boot-bsd_init_rootvp\",\n    \"patchedBytes\" : \"c\\/\\/\\/Fw==\",\n    \"virtualAddress\" : 18446741874838890780\n  }\n]";

    #[test]
    fn round_trips_upstream_json_byte_for_byte() {
        let records = records_from_json(UPSTREAM.as_bytes()).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].virtual_address, None);
        assert_eq!(records[0].patched_bytes, b"Loaded iBSS");
        assert_eq!(records[1].virtual_address, Some(18446741874838890780));
        assert_eq!(records[1].original_bytes, [0x60, 0xee, 0xff, 0x34]);
        assert_eq!(records_to_json(&records).unwrap(), UPSTREAM.as_bytes());
    }

    #[test]
    fn writes_an_empty_list_like_foundation() {
        assert_eq!(records_to_json(&[]).unwrap(), b"[\n\n]");
        assert!(records_from_json(b"[\n\n]").unwrap().is_empty());
    }
}
