//! Apple's DER encoding of a CFPropertyList (`utilities/der_plist.c` and the
//! per-type `der_*.c`). SOS hashes and signs the DER of a peer info's description
//! dictionary, so this must be **byte-exact** with Apple's encoder.
//!
//! Only the subset SOS uses is implemented: boolean, integer, data, UTF-8 string,
//! array and dictionary. The encoding rules, verified against the source:
//!   - CFDictionary → DER `SET` (tag `0x31`) of `SEQUENCE{key, value}` pairs, the
//!     pairs **sorted by their full encoded bytes** (`der_dictionary.c`, comparator
//!     `CFDataCompareDERData`: plain lexicographic, shorter sorts first — i.e. Rust
//!     slice ordering). This sort is what makes the signed digest deterministic.
//!   - CFArray → `SEQUENCE` (tag `0x30`), elements in order (`der_array.c`).
//!   - CFBoolean → `BOOLEAN`, true = `0x01` (not `0xff`; `der_boolean.c` notes the
//!     "mis-encoding is load-bearing for SOS").
//!   - CFNumber → `INTEGER`, minimal two's-complement big-endian (`der_number.c`).
//!   - CFData → `OCTET STRING` (`0x04`); CFString → `UTF8String` (`0x0c`).

use der::asn1::{OctetStringRef, Utf8StringRef};
use der::{Encode, Header, Length, Tag};

/// A CFPropertyList value, limited to the types SOS serializes. Dictionary entries
/// keep insertion order here; `encode` applies Apple's canonical SET sort.
#[derive(Debug, Clone, PartialEq)]
pub enum Plist {
    Bool(bool),
    Int(i64),
    Data(Vec<u8>),
    String(String),
    Array(Vec<Plist>),
    Dict(Vec<(Plist, Plist)>),
}

impl Plist {
    /// A string-keyed dictionary entry, the common case for SOS dictionaries.
    pub fn entry(key: &str, value: Plist) -> (Plist, Plist) {
        (Plist::String(key.to_string()), value)
    }

    /// DER-encode to Apple's canonical `der_encode_plist` bytes.
    pub fn encode(&self) -> Vec<u8> {
        // UNWRAP safety: the values are in-memory buffers far below DER's 256 MiB length
        // limit, and a `&str` is always valid UTF-8.
        let fits = "a SOS value fits in a DER length";
        match self {
            // Apple's boolean is 0x01, not DER's 0xff (`der_boolean.c`), so the
            // content is written by hand.
            Plist::Bool(b) => wrapped(Tag::Boolean, &[u8::from(*b)]),
            Plist::Int(v) => v.to_der().expect(fits),
            Plist::Data(bytes) => OctetStringRef::new(bytes)
                .and_then(|data| data.to_der())
                .expect(fits),
            Plist::String(s) => Utf8StringRef::new(s)
                .and_then(|string| string.to_der())
                .expect(fits),
            Plist::Array(items) => {
                sequence(&items.iter().flat_map(Plist::encode).collect::<Vec<u8>>())
            }
            Plist::Dict(entries) => {
                // Each pair is SEQUENCE{key, value}; pairs are sorted by their full
                // DER bytes, then concatenated inside a SET.
                let mut pairs: Vec<Vec<u8>> = entries
                    .iter()
                    .map(|(k, v)| sequence(&[k.encode(), v.encode()].concat()))
                    .collect();
                pairs.sort();
                wrapped(Tag::Set, &pairs.concat())
            }
        }
    }
}

/// `SEQUENCE { body }`, where `body` is already-encoded elements.
pub(super) fn sequence(body: &[u8]) -> Vec<u8> {
    wrapped(Tag::Sequence, body)
}

/// Tag + DER length + body.
fn wrapped(tag: Tag, body: &[u8]) -> Vec<u8> {
    // UNWRAP safety: the body is an in-memory buffer far below DER's 256 MiB length limit.
    let length = Length::try_from(body.len()).expect("a SOS value fits in a DER length");
    let mut out = Header::new(tag, length)
        .and_then(|header| header.to_der())
        .expect("a SOS value fits in a DER length");
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // INTEGER minimal-encoding known answers (DER requires the shortest form).
    #[test]
    fn integer_minimal_encoding() {
        assert_eq!(Plist::Int(0).encode(), [0x02, 0x01, 0x00]);
        assert_eq!(Plist::Int(1).encode(), [0x02, 0x01, 0x01]);
        assert_eq!(Plist::Int(127).encode(), [0x02, 0x01, 0x7f]);
        // 128 needs a leading 0x00 so the sign bit stays clear.
        assert_eq!(Plist::Int(128).encode(), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(Plist::Int(255).encode(), [0x02, 0x02, 0x00, 0xff]);
        assert_eq!(Plist::Int(256).encode(), [0x02, 0x02, 0x01, 0x00]);
        assert_eq!(Plist::Int(-1).encode(), [0x02, 0x01, 0xff]);
        assert_eq!(Plist::Int(-128).encode(), [0x02, 0x01, 0x80]);
        assert_eq!(Plist::Int(-129).encode(), [0x02, 0x02, 0xff, 0x7f]);
    }

    #[test]
    fn scalar_encodings() {
        assert_eq!(Plist::Bool(true).encode(), [0x01, 0x01, 0x01]);
        assert_eq!(Plist::Bool(false).encode(), [0x01, 0x01, 0x00]);
        assert_eq!(
            Plist::String("AB".into()).encode(),
            [0x0c, 0x02, b'A', b'B']
        );
        assert_eq!(
            Plist::Data(vec![0xde, 0xad]).encode(),
            [0x04, 0x02, 0xde, 0xad]
        );
    }

    // Long-form length for a body of 200 bytes: 0x81 0xC8.
    #[test]
    fn long_form_length() {
        let s = "x".repeat(200);
        let der = Plist::String(s).encode();
        assert_eq!(&der[..3], &[0x0c, 0x81, 0xc8]);
        assert_eq!(der.len(), 3 + 200);
    }

    // Array keeps order; wraps in SEQUENCE (0x30).
    #[test]
    fn array_in_order() {
        let der = Plist::Array(vec![Plist::Int(1), Plist::Int(2)]).encode();
        assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
    }

    // Dictionary is a SET (0x31) of SEQUENCE pairs, sorted by encoded bytes. Keys
    // "A" and "B": pair("A",..) < pair("B",..) lexicographically, so regardless of
    // insertion order the encoding is identical and canonical.
    #[test]
    fn dict_is_sorted_set() {
        let ab = Plist::Dict(vec![
            Plist::entry("A", Plist::Int(1)),
            Plist::entry("B", Plist::Int(2)),
        ])
        .encode();
        let ba = Plist::Dict(vec![
            Plist::entry("B", Plist::Int(2)),
            Plist::entry("A", Plist::Int(1)),
        ])
        .encode();
        assert_eq!(ab, ba, "SET sort makes dict encoding order-independent");
        assert_eq!(ab[0], 0x31, "outer tag is SET");
        // SET body: two SEQUENCE{UTF8 key, INTEGER value} pairs, A before B.
        #[rustfmt::skip]
        let expected = [
            0x31, 0x10,
            0x30, 0x06, 0x0c, 0x01, b'A', 0x02, 0x01, 0x01,
            0x30, 0x06, 0x0c, 0x01, b'B', 0x02, 0x01, 0x02,
        ];
        assert_eq!(ab, expected);
    }

    // A longer encoded pair sorts after a shorter one that is its prefix
    // (CFDataCompareDERData: shorter-as-prefix sorts first == Rust slice Ord).
    #[test]
    fn dict_sort_prefix_rule() {
        let der = Plist::Dict(vec![
            Plist::entry("AA", Plist::Bool(false)),
            Plist::entry("A", Plist::Bool(false)),
        ])
        .encode();
        // Pair for "A" (shorter) must come first in the SET body.
        let body = &der[2..];
        // first pair's key byte after SEQUENCE+len+UTF8+len:
        assert_eq!(body[4], b'A');
        assert_eq!(&body[2..5], &[0x0c, 0x01, b'A']); // "A", length 1
    }

    // The earlier hand-written encoder, kept as the reference the `der`-crate one must match.
    mod reference {
        use super::super::Plist;

        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                let mut bytes = body.len().to_be_bytes().to_vec();
                while bytes.first() == Some(&0) {
                    bytes.remove(0);
                }
                out.push(0x80 | bytes.len() as u8);
                out.extend(bytes);
            }
            out.extend_from_slice(body);
            out
        }

        fn integer(value: i64) -> Vec<u8> {
            let byte_of = |k: usize| (value >> (8 * (k - 1))) as u8;
            let mut n = 8usize;
            let first = byte_of(8);
            if first == 0xFF || first == 0x00 {
                loop {
                    n -= 1;
                    if !(n > 1 && byte_of(n) == first) {
                        break;
                    }
                }
                if (first & 0x80) != (byte_of(n) & 0x80) {
                    n += 1;
                }
            }
            (1..=n).rev().map(byte_of).collect()
        }

        pub fn encode(plist: &Plist) -> Vec<u8> {
            match plist {
                Plist::Bool(b) => tlv(0x01, &[u8::from(*b)]),
                Plist::Int(v) => tlv(0x02, &integer(*v)),
                Plist::Data(bytes) => tlv(0x04, bytes),
                Plist::String(s) => tlv(0x0c, s.as_bytes()),
                Plist::Array(items) => {
                    tlv(0x30, &items.iter().flat_map(encode).collect::<Vec<u8>>())
                }
                Plist::Dict(entries) => {
                    let mut pairs: Vec<Vec<u8>> = entries
                        .iter()
                        .map(|(k, v)| tlv(0x30, &[encode(k), encode(v)].concat()))
                        .collect();
                    pairs.sort();
                    tlv(0x31, &pairs.concat())
                }
            }
        }
    }

    #[test]
    fn matches_the_hand_written_encoder_on_integers_and_a_nested_tree() {
        let edges = [
            0i64,
            1,
            -1,
            127,
            128,
            255,
            256,
            -128,
            -129,
            -256,
            -257,
            32767,
            32768,
            -32768,
            -32769,
            8_388_607,
            8_388_608,
            i64::from(i32::MAX),
            i64::from(i32::MIN),
            i64::from(i32::MAX) + 1,
            i64::MAX,
            i64::MIN,
            i64::MAX - 1,
            i64::MIN + 1,
            0x00ff_ffff_ffff_ffff,
            -0x00ff_ffff_ffff_ffff,
        ];
        for value in edges {
            assert_eq!(
                Plist::Int(value).encode(),
                reference::encode(&Plist::Int(value)),
                "{value}"
            );
        }
        let tree = Plist::Dict(vec![
            Plist::entry(
                "Views",
                Plist::Array(vec![Plist::String("PCS-Photos".into()); 12]),
            ),
            Plist::entry("Blob", Plist::Data(vec![0xab; 300])),
            Plist::entry("Flag", Plist::Bool(true)),
            Plist::entry(
                "Nested",
                Plist::Dict(vec![Plist::entry("n", Plist::Int(-70_000))]),
            ),
            Plist::entry("Long", Plist::String("x".repeat(70_000))),
        ]);
        assert_eq!(tree.encode(), reference::encode(&tree));
    }
}
