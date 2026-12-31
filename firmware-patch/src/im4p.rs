// Ports FirmwarePatcher/Binary/IM4PHandler.swift and the IM4P half of Img4tool (libimg4-spm,
// MIT, by Lakr233), which vphone-cli loads and saves every firmware component with.

use std::ops::Range;

#[derive(Debug, thiserror::Error)]
pub enum IM4PError {
    #[error("The IM4P is malformed: {0}")]
    Malformed(&'static str),
    #[error("The IM4P payload could not be decompressed: {0}")]
    Decompression(String),
    #[error("The payload could not be compressed: {0}")]
    Compression(std::io::Error),
}

/// Their `PAYP` properties (`arms`/`tz0s` for the SEP) describe how the image is loaded, so a
/// rebuilt container keeps them.
const PAYP_PRESERVING_FOURCCS: [&str; 4] = ["trxm", "sptm", "krnl", "sepi"];
/// Written back LZFSE-compressed: the image the boot ROM decodes itself.
const LZFSE_FOURCCS: [&str; 1] = ["ibss"];

const SEQUENCE: u8 = 0x30;
const IA5_STRING: u8 = 0x16;
const OCTET_STRING: u8 = 0x04;
const INTEGER: u8 = 0x02;

/// One DER element: its tag, and where its whole encoding and its value sit in the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Element {
    tag: u8,
    start: usize,
    value_start: usize,
    end: usize,
}

impl Element {
    fn parse(data: &[u8], start: usize) -> Result<Element, IM4PError> {
        let tag: u8 = *data
            .get(start)
            .ok_or(IM4PError::Malformed("an element runs past the end"))?;
        let first: u8 = *data
            .get(start + 1)
            .ok_or(IM4PError::Malformed("an element runs past the end"))?;
        let (length, value_start): (usize, usize) = match first {
            0x80 => return Err(IM4PError::Malformed("indefinite lengths are not DER")),
            short if short < 0x80 => (short as usize, start + 2),
            long => {
                let count: usize = (long & 0x7F) as usize;
                let bytes: &[u8] = data
                    .get(start + 2..start + 2 + count)
                    .filter(|_| count <= 4)
                    .ok_or(IM4PError::Malformed("a length runs past the end"))?;
                let length: usize = bytes
                    .iter()
                    .fold(0usize, |length, byte| (length << 8) | *byte as usize);
                (length, start + 2 + count)
            }
        };
        let end: usize = value_start
            .checked_add(length)
            .filter(|end| *end <= data.len())
            .ok_or(IM4PError::Malformed("an element runs past the end"))?;
        Ok(Element {
            tag,
            start,
            value_start,
            end,
        })
    }

    fn children(&self, data: &[u8]) -> Result<Vec<Element>, IM4PError> {
        let mut children: Vec<Element> = Vec::new();
        let mut cursor: usize = self.value_start;
        while cursor < self.end {
            let child: Element = Element::parse(&data[..self.end], cursor)?;
            cursor = child.end;
            children.push(child);
        }
        Ok(children)
    }

    fn value<'lt>(&self, data: &'lt [u8]) -> &'lt [u8] {
        &data[self.value_start..self.end]
    }

    fn raw<'lt>(&self, data: &'lt [u8]) -> &'lt [u8] {
        &data[self.start..self.end]
    }

    fn integer(&self, data: &[u8]) -> u64 {
        self.value(data)
            .iter()
            .fold(0u64, |value, byte| (value << 8) | *byte as u64)
    }
}

/// A parsed IM4P container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IM4P {
    pub data: Vec<u8>,
}

impl IM4P {
    /// Parses `data` as an IM4P: a sequence of "IM4P", a fourcc, a description and a payload.
    pub fn parse(data: Vec<u8>) -> Result<IM4P, IM4PError> {
        IM4P::check(&data)?;
        Ok(IM4P { data })
    }

    fn check(data: &[u8]) -> Result<(), IM4PError> {
        let root: Element = Element::parse(data, 0)?;
        let children: Vec<Element> = match root.tag {
            SEQUENCE => root.children(data)?,
            _ => return Err(IM4PError::Malformed("it does not start with a sequence")),
        };
        match children.as_slice() {
            [kind, fourcc, description, _payload, ..]
                if kind.value(data) == b"IM4P"
                    && std::str::from_utf8(fourcc.value(data)).is_ok()
                    && std::str::from_utf8(description.value(data)).is_ok() =>
            {
                Ok(())
            }
            _ => Err(IM4PError::Malformed("it is not an IM4P sequence")),
        }
    }

    fn children(&self) -> Result<Vec<Element>, IM4PError> {
        let root: Element = Element::parse(&self.data, 0)?;
        if root.tag != SEQUENCE {
            return Err(IM4PError::Malformed("it does not start with a sequence"));
        }
        root.children(&self.data)
    }

    fn string_at(&self, index: usize) -> String {
        self.children()
            .ok()
            .and_then(|children| children.get(index).copied())
            .and_then(|child| String::from_utf8(child.value(&self.data).to_vec()).ok())
            .unwrap_or_default()
    }

    /// The 4-character type, such as `ibss` or `krnl`.
    pub fn fourcc(&self) -> String {
        self.string_at(1)
    }

    pub fn description(&self) -> String {
        self.string_at(2)
    }

    /// Where the payload's bytes sit in `data`.
    pub fn payload_range(&self) -> Result<Range<usize>, IM4PError> {
        let children: Vec<Element> = self.children()?;
        children
            .get(3)
            .map(|payload| payload.value_start..payload.end)
            .ok_or(IM4PError::Malformed("it has no payload"))
    }

    /// The payload, decompressed: LZSS (`complzss`) or LZFSE (`bvx2`, with a compression
    /// sequence after the payload). Encrypted payloads are returned as they are, as upstream does
    /// without keys.
    pub fn payload(&self) -> Result<Vec<u8>, IM4PError> {
        let children: Vec<Element> = self.children()?;
        let payload: &[u8] = children
            .get(3)
            .map(|payload| payload.value(&self.data))
            .ok_or(IM4PError::Malformed("it has no payload"))?;
        if lzss::is_lzss(payload) {
            return lzss::decompress(payload);
        }
        match bvx2_uncompressed_size(&self.data, &children) {
            Some(size) => {
                let mut decoded: Vec<u8> = Vec::with_capacity(size);
                lzfse_rust::decode_bytes(payload, &mut decoded)
                    .map_err(|error| IM4PError::Decompression(error.to_string()))?;
                decoded.truncate(size);
                Ok(decoded)
            }
            None => Ok(payload.to_vec()),
        }
    }

    /// A new container: `fourcc`, `description`, `payload`, LZFSE-compressed when asked.
    pub fn build(
        fourcc: &str,
        description: &str,
        payload: &[u8],
        lzfse: bool,
    ) -> Result<IM4P, IM4PError> {
        let mut elements: Vec<Vec<u8>> = vec![
            der(IA5_STRING, b"IM4P"),
            der(IA5_STRING, fourcc.as_bytes()),
            der(IA5_STRING, description.as_bytes()),
        ];
        if lzfse {
            let mut compressed: Vec<u8> = Vec::new();
            lzfse_rust::encode_bytes(payload, &mut compressed).map_err(IM4PError::Compression)?;
            elements.push(der(OCTET_STRING, &compressed));
            let info: Vec<u8> = [der_integer(1), der_integer(payload.len() as u64)].concat();
            elements.push(der(SEQUENCE, &info));
        } else {
            elements.push(der(OCTET_STRING, payload));
        }
        Ok(IM4P {
            data: der(SEQUENCE, &elements.concat()),
        })
    }

    /// The same container under another fourcc (`IM4P.renamed(to:)`).
    pub fn renamed(&self, fourcc: &str) -> Result<IM4P, IM4PError> {
        let children: Vec<Element> = self.children()?;
        if children.len() < 4 {
            return Err(IM4PError::Malformed("it has no payload"));
        }
        let mut content: Vec<u8> =
            [der(IA5_STRING, b"IM4P"), der(IA5_STRING, fourcc.as_bytes())].concat();
        for child in &children[2..] {
            content.extend_from_slice(child.raw(&self.data));
        }
        IM4P::parse(der(SEQUENCE, &content))
    }
}

fn bvx2_uncompressed_size(data: &[u8], children: &[Element]) -> Option<usize> {
    children.iter().skip(4).find_map(|child| {
        let parts: Vec<Element> = match child.tag {
            SEQUENCE => child.children(data).ok()?,
            _ => return None,
        };
        match parts.as_slice() {
            [version, size, ..] if version.integer(data) == 1 && size.integer(data) > 0 => {
                Some(size.integer(data) as usize)
            }
            _ => None,
        }
    })
}

fn der_length(length: usize) -> Vec<u8> {
    match length {
        short if short < 0x80 => vec![short as u8],
        _ => {
            let bytes: Vec<u8> = length
                .to_be_bytes()
                .into_iter()
                .skip_while(|byte| *byte == 0)
                .collect();
            [vec![0x80 | bytes.len() as u8], bytes].concat()
        }
    }
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    [vec![tag], der_length(value.len()), value.to_vec()].concat()
}

fn der_integer(value: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = value
        .to_be_bytes()
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    if bytes.first().is_none_or(|byte| byte & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    der(INTEGER, &bytes)
}

/// A firmware file as the pipeline loads it: an IM4P's payload, or a raw file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub payload: Vec<u8>,
    pub im4p: Option<IM4P>,
}

/// `IM4PHandler.load`: an IM4P when the bytes parse as one, else the raw bytes.
pub fn load(file: Vec<u8>) -> Result<Loaded, IM4PError> {
    match IM4P::check(&file) {
        Ok(()) => {
            let im4p = IM4P { data: file };
            Ok(Loaded {
                payload: im4p.payload()?,
                im4p: Some(im4p),
            })
        }
        Err(_) => Ok(Loaded {
            payload: file,
            im4p: None,
        }),
    }
}

/// `IM4PHandler.save`: the patched payload in a rebuilt container with the original's fourcc and
/// description, uncompressed except for iBSS, keeping the `PAYP` tail of the images that have one.
pub fn save(patched: &[u8], original: Option<&IM4P>) -> Result<Vec<u8>, IM4PError> {
    match original {
        None => Ok(patched.to_vec()),
        Some(original) => {
            let fourcc: String = original.fourcc();
            let rebuilt: IM4P = IM4P::build(
                &fourcc,
                &original.description(),
                patched,
                LZFSE_FOURCCS.contains(&fourcc.as_str()),
            )?;
            match (
                PAYP_PRESERVING_FOURCCS.contains(&fourcc.as_str()),
                payp_start(&original.data),
            ) {
                (true, Some(start)) => append_payp(rebuilt.data, &original.data[start..]),
                _ => Ok(rebuilt.data),
            }
        }
    }
}

/// Where the `[0]` element carrying the `PAYP` properties starts: the one whose DER length runs
/// exactly to the end of the container.
fn payp_start(data: &[u8]) -> Option<usize> {
    let marker: usize = memchr::memmem::rfind(data, b"PAYP")?;
    let lowest: usize = marker.saturating_sub(16);
    let highest: usize = marker.checked_sub(6)?;
    (lowest..=highest).rev().find(|start| {
        data[*start] == 0xA0
            && Element::parse(data, *start).is_ok_and(|element| element.end == data.len())
    })
}

fn append_payp(mut rebuilt: Vec<u8>, payp: &[u8]) -> Result<Vec<u8>, IM4PError> {
    let root: Element = Element::parse(&rebuilt, 0)?;
    if root.tag != SEQUENCE {
        return Err(IM4PError::Malformed(
            "the rebuilt IM4P has no top-level sequence",
        ));
    }
    let length: Vec<u8> = der_length(root.end - root.value_start + payp.len());
    rebuilt.splice(1..root.value_start, length);
    rebuilt.extend_from_slice(payp);
    Ok(rebuilt)
}

mod lzss {
    use super::IM4PError;

    const HEADER_SIZE: usize = 376;
    const RING_SIZE: usize = 4096;
    const MAX_MATCH: usize = 18;
    const THRESHOLD: usize = 2;

    pub fn is_lzss(data: &[u8]) -> bool {
        data.len() > HEADER_SIZE && data.starts_with(b"complzss")
    }

    pub fn decompress(data: &[u8]) -> Result<Vec<u8>, IM4PError> {
        let size: usize = u32::from_be_bytes([data[12], data[13], data[14], data[15]]) as usize;
        let source: &[u8] = &data[HEADER_SIZE..];
        let mut output: Vec<u8> = Vec::with_capacity(size);
        let mut ring: Vec<u8> = vec![0x20; RING_SIZE];
        let mut ring_position: usize = RING_SIZE - MAX_MATCH;
        let mut index: usize = 0;
        while index < source.len() && output.len() < size {
            let flags: u8 = source[index];
            index += 1;
            for bit in 0..8 {
                if index >= source.len() || output.len() >= size {
                    break;
                }
                if flags & (1 << bit) != 0 {
                    let byte: u8 = source[index];
                    index += 1;
                    output.push(byte);
                    ring[ring_position] = byte;
                    ring_position = (ring_position + 1) & (RING_SIZE - 1);
                } else {
                    if index + 1 >= source.len() {
                        break;
                    }
                    let low: usize = source[index] as usize;
                    let high: usize = source[index + 1] as usize;
                    index += 2;
                    let position: usize = low | ((high & 0xF0) << 4);
                    let length: usize = (high & 0x0F) + THRESHOLD + 1;
                    for offset in 0..length {
                        if output.len() >= size {
                            break;
                        }
                        let byte: u8 = ring[(position + offset) & (RING_SIZE - 1)];
                        output.push(byte);
                        ring[ring_position] = byte;
                        ring_position = (ring_position + 1) & (RING_SIZE - 1);
                    }
                }
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_a_plain_container() {
        let built = IM4P::build("ibec", "iBoot-1234", b"payload bytes", false).unwrap();
        let parsed = IM4P::parse(built.data.clone()).unwrap();
        assert_eq!(parsed.fourcc(), "ibec");
        assert_eq!(parsed.description(), "iBoot-1234");
        assert_eq!(parsed.payload().unwrap(), b"payload bytes");
        let renamed = parsed.renamed("rdtr").unwrap();
        assert_eq!(renamed.fourcc(), "rdtr");
        assert_eq!(renamed.payload().unwrap(), b"payload bytes");
    }

    #[test]
    fn round_trips_lzfse_and_keeps_payp() {
        let payload: Vec<u8> = (0..20000u32).map(|value| (value % 251) as u8).collect();
        let ibss = save(
            &payload,
            Some(&IM4P::build("ibss", "d", b"old", false).unwrap()),
        )
        .unwrap();
        assert_eq!(IM4P::parse(ibss).unwrap().payload().unwrap(), payload);

        // A TXM with a PAYP tail: [0] { SEQUENCE { "PAYP", ... } }.
        let payp: Vec<u8> = der(0xA0, &der(SEQUENCE, &der(IA5_STRING, b"PAYP")));
        let base = IM4P::build("trxm", "TXM", b"old", false).unwrap();
        let root = Element::parse(&base.data, 0).unwrap();
        let original = IM4P::parse(der(
            SEQUENCE,
            &[root.value(&base.data), payp.as_slice()].concat(),
        ))
        .unwrap();
        let saved = save(b"new", Some(&original)).unwrap();
        assert!(saved.ends_with(&payp));
        assert_eq!(IM4P::parse(saved).unwrap().payload().unwrap(), b"new");
    }
}
