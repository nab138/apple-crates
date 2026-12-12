// The DER structures KCJoining exchanges, as corecrypto's ccder emits them: definite lengths and
// minimal integers, which the `der` crate's derives produce.

use der::asn1::OctetStringRef;
use der::{Decode, Encode, Sequence, SliceReader};

/// A typed message: `SEQUENCE { INTEGER type, OCTET STRING first, OCTET STRING second OPTIONAL }`.
#[derive(Sequence)]
pub(crate) struct MessageBody<'lt> {
    pub message_type: u64,
    #[asn1(type = "OCTET STRING")]
    pub first: &'lt [u8],
    pub second: Option<OctetStringRef<'lt>>,
}

impl MessageBody<'_> {
    pub fn encode(message_type: u64, first: &[u8], second: Option<&[u8]>) -> Vec<u8> {
        // UNWRAP safety: the payloads are in-memory buffers far below DER's 256 MiB length limit.
        let second = second
            .map(OctetStringRef::new)
            .transpose()
            .expect("a KCJoining payload fits in a DER length");
        encode(&MessageBody {
            message_type,
            first,
            second,
        })
    }
}

/// The encrypted capsule of the duplex channel: `SEQUENCE { OCTET iv, OCTET ciphertext, OCTET tag }`.
#[derive(Sequence)]
pub(crate) struct CapsuleBody<'lt> {
    #[asn1(type = "OCTET STRING")]
    pub iv: &'lt [u8],
    #[asn1(type = "OCTET STRING")]
    pub ciphertext: &'lt [u8],
    #[asn1(type = "OCTET STRING")]
    pub tag: &'lt [u8],
}

/// The trusted device's challenge payload: `SEQUENCE { OCTET salt, OCTET B }`.
#[derive(Sequence)]
pub(crate) struct ChallengeBody<'lt> {
    #[asn1(type = "OCTET STRING")]
    pub salt: &'lt [u8],
    #[asn1(type = "OCTET STRING")]
    pub b_public: &'lt [u8],
}

/// The applicant's first message. It is a flat sequence, NOT a typed message:
/// `SEQUENCE { INTEGER 0, A, INTEGER 1, uuid, "o" }`.
#[derive(Sequence)]
pub(crate) struct InitialBody<'lt> {
    pub zero: u64,
    #[asn1(type = "OCTET STRING")]
    pub a_public: &'lt [u8],
    pub one: u64,
    #[asn1(type = "OCTET STRING")]
    pub uuid: &'lt [u8],
    #[asn1(type = "OCTET STRING")]
    pub role: &'lt [u8],
}

pub(crate) fn encode<T: Encode>(value: &T) -> Vec<u8> {
    // UNWRAP safety: these structures hold in-memory buffers far below DER's 256 MiB length limit.
    value
        .to_der()
        .expect("a KCJoining structure fits in a DER length")
}

/// Decode the first DER element of `bytes`. Bytes after it are ignored, as the trusted device's
/// replies have always been read.
pub(crate) fn decode<'lt, T: Decode<'lt>>(bytes: &'lt [u8]) -> Result<T, der::Error> {
    T::decode(&mut SliceReader::new(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(message_type: u64, first: &[u8]) -> Vec<u8> {
        MessageBody::encode(message_type, first, None)
    }

    #[test]
    fn integers_pad_the_sign_bit() {
        // 0 -> 02 01 00; 5 -> 02 01 05; 200 (0xC8, high bit set) -> 02 02 00 C8.
        assert_eq!(message(0, &[]), [0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00]);
        assert_eq!(message(5, &[])[2..5], [0x02, 0x01, 0x05]);
        assert_eq!(message(200, &[])[2..6], [0x02, 0x02, 0x00, 0xC8]);
    }

    #[test]
    fn long_form_lengths_round_trip() {
        let content = vec![0x42; 384];
        let encoded = message(1, &content);
        // SEQUENCE, long-form length 0x0184, then the INTEGER and the OCTET STRING 0x82 0x01 0x80.
        assert_eq!(&encoded[..4], &[0x30, 0x82, 0x01, 0x87]);
        assert_eq!(&encoded[7..11], &[0x04, 0x82, 0x01, 0x80]);
        assert_eq!(decode::<MessageBody>(&encoded).unwrap().first, content);
    }

    #[test]
    fn truncated_input_is_rejected() {
        assert!(decode::<MessageBody>(&[0x30, 0x05, 0x02, 0x01]).is_err());
        assert!(decode::<MessageBody>(&[0x30]).is_err());
    }

    #[test]
    fn bytes_after_the_first_element_are_ignored() {
        let mut encoded = message(2, &[1, 2, 3]);
        encoded.extend_from_slice(&[0xde, 0xad]);
        assert_eq!(decode::<MessageBody>(&encoded).unwrap().first, [1, 2, 3]);
    }
}
