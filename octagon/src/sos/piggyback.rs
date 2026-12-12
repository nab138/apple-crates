//! Decode the SOS **circle-joining blob** the sponsor returns to an applicant
//! (the `kCircleBlob` reply), byte-exact against Apple's open-source
//! `keychain/SecureObjectSync/SOSPiggyback.m` (`SOSPiggyBackBlobCreateFromDER`,
//! `SOSPiggyCopyInitialSyncData`).
//!
//! Wire layout (append, outer → inner):
//! ```text
//! blob   = SEQUENCE { gencount INTEGER, pubKey OCTET|NULL, signature OCTET|NULL }
//! followed by the initial-sync payload (piggyback version ≥ 1):
//! sync   = SEQUENCE {
//!            SEQUENCE { OCTET STRING* }          -- identities (keychain items)
//!            SEQUENCE {                           -- TLKs
//!              SEQUENCE { OCTET keydata, OCTET uuid(16), (INTEGER|UTF8String) view }*
//!            }
//!          }
//! ```
//! The TLKs carried here are the CKKS top-level keys that (with the synced
//! keychain) decrypt the PCS-protected Drive/Photos items.

use super::SosError;
use der::asn1::{Null, OctetStringRef, Utf8StringRef};
use der::{Choice, Decode, Reader, Sequence, SliceReader, Tag};

/// A decoded SOS circle-joining blob.
#[derive(Debug, Clone, PartialEq)]
pub struct JoiningBlob {
    /// The proposed circle generation count.
    pub generation: i64,
    /// The account/user public key (X9.63), when present.
    pub account_public_key: Option<Vec<u8>>,
    /// The approver's signature admitting the applicant, when present.
    pub signature: Option<Vec<u8>>,
    /// The initial-sync payload appended after the blob (piggyback ≥ v1).
    pub initial_sync: Option<InitialSync>,
}

/// The initial-sync keychain bootstrap carried in the joining blob.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InitialSync {
    /// Identity keychain items (raw `v_Data` blobs).
    pub identities: Vec<Vec<u8>>,
    /// CKKS top-level keys.
    pub tlks: Vec<Tlk>,
}

/// One CKKS TLK from the initial sync.
#[derive(Debug, Clone, PartialEq)]
pub struct Tlk {
    /// The key material (`kSecValueData`).
    pub key_data: Vec<u8>,
    /// The key's UUID (`kSecAttrAccount`).
    pub uuid: [u8; 16],
    /// The view the key belongs to (`kSecAttrServer`): the decoded view name, or
    /// `"view<n>"` for the legacy integer form whose ordinals (Manatee, Engram,
    /// AutoUnlock, Health) are CKKS-internal.
    pub view: String,
}

/// An OCTET STRING, or NULL for an absent value (`der_decode_data_or_null`).
#[derive(Choice)]
enum DataOrNull<'lt> {
    Data(OctetStringRef<'lt>),
    Null(Null),
}

impl DataOrNull<'_> {
    fn into_option(self) -> Option<Vec<u8>> {
        match self {
            DataOrNull::Data(data) => Some(data.as_bytes().to_vec()),
            DataOrNull::Null(_) => None,
        }
    }
}

#[derive(Sequence)]
struct BlobBody<'lt> {
    generation: i64,
    account_public_key: DataOrNull<'lt>,
    signature: DataOrNull<'lt>,
}

/// The view is a CHOICE: an INTEGER ordinal or a UTF8String name.
#[derive(Choice)]
enum ViewName<'lt> {
    Name(Utf8StringRef<'lt>),
    Ordinal(i64),
}

#[derive(Sequence)]
struct TlkBody<'lt> {
    #[asn1(type = "OCTET STRING")]
    key_data: &'lt [u8],
    #[asn1(type = "OCTET STRING")]
    uuid: &'lt [u8],
    view: ViewName<'lt>,
}

#[derive(Sequence)]
struct InitialSyncBody<'lt> {
    identities: Vec<OctetStringRef<'lt>>,
    tlks: Vec<TlkBody<'lt>>,
}

/// Decode a circle-joining blob (optionally followed by the initial-sync data).
pub fn decode_joining_blob(der: &[u8]) -> Result<JoiningBlob, SosError> {
    let mut reader = SliceReader::new(der)?;
    let blob = BlobBody::decode(&mut reader)?;

    // Anything after the blob SEQUENCE is the initial-sync payload (v1+).
    let initial_sync = if reader.is_finished() {
        None
    } else {
        Some(InitialSync::try_from(InitialSyncBody::decode(
            &mut reader,
        )?)?)
    };

    Ok(JoiningBlob {
        generation: blob.generation,
        account_public_key: blob.account_public_key.into_option(),
        signature: blob.signature.into_option(),
        initial_sync,
    })
}

impl TryFrom<InitialSyncBody<'_>> for InitialSync {
    type Error = SosError;

    fn try_from(body: InitialSyncBody<'_>) -> Result<Self, SosError> {
        Ok(InitialSync {
            identities: body
                .identities
                .into_iter()
                .map(|identity| identity.as_bytes().to_vec())
                .collect(),
            tlks: body
                .tlks
                .into_iter()
                .map(Tlk::try_from)
                .collect::<Result<Vec<Tlk>, SosError>>()?,
        })
    }
}

impl TryFrom<TlkBody<'_>> for Tlk {
    type Error = SosError;

    fn try_from(body: TlkBody<'_>) -> Result<Self, SosError> {
        Ok(Tlk {
            key_data: body.key_data.to_vec(),
            uuid: body.uuid.try_into().map_err(|_| {
                der::Error::new(
                    der::ErrorKind::Length {
                        tag: Tag::OctetString,
                    },
                    der::Length::ZERO,
                )
            })?,
            view: match body.view {
                ViewName::Name(name) => name.as_str().to_string(),
                ViewName::Ordinal(ordinal) => format!("view{ordinal}"),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG_INTEGER: u8 = 0x02;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_NULL: u8 = 0x05;
    const TAG_UTF8_STRING: u8 = 0x0c;
    const TAG_SEQUENCE: u8 = 0x30;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            let bytes = body.len().to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap();
            out.push(0x80 | (bytes.len() - start) as u8);
            out.extend_from_slice(&bytes[start..]);
        }
        out.extend_from_slice(body);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(TAG_SEQUENCE, &parts.concat())
    }

    #[test]
    fn decodes_blob_with_initial_sync_tlks() {
        let gencount = tlv(TAG_INTEGER, &[0x2a]); // 42
        let pubkey = tlv(TAG_OCTET_STRING, &[0x04; 65]);
        let sig = tlv(TAG_OCTET_STRING, &[0xAB; 70]);
        let blob = seq(&[gencount, pubkey, sig]);

        let ident = tlv(TAG_OCTET_STRING, b"identity-item");
        let idents = seq(&[ident]);
        let uuid = [0x11u8; 16];
        let tlk_item = seq(&[
            tlv(TAG_OCTET_STRING, &[0x99; 64]),
            tlv(TAG_OCTET_STRING, &uuid),
            tlv(TAG_UTF8_STRING, b"Manatee"),
        ]);
        let tlks = seq(&[tlk_item]);
        let sync = seq(&[idents, tlks]);

        let mut message = blob;
        message.extend(sync);

        let decoded = decode_joining_blob(&message).unwrap();
        assert_eq!(decoded.generation, 42);
        assert_eq!(
            decoded.account_public_key.as_deref(),
            Some(&[0x04u8; 65][..])
        );
        assert_eq!(decoded.signature.as_deref(), Some(&[0xABu8; 70][..]));
        let sync = decoded.initial_sync.unwrap();
        assert_eq!(sync.identities, vec![b"identity-item".to_vec()]);
        assert_eq!(sync.tlks.len(), 1);
        assert_eq!(sync.tlks[0].key_data, vec![0x99u8; 64]);
        assert_eq!(sync.tlks[0].uuid, uuid);
        assert_eq!(sync.tlks[0].view, "Manatee");
    }

    #[test]
    fn decodes_blob_with_null_fields_and_no_sync() {
        let gencount = tlv(TAG_INTEGER, &[0x01]);
        let null = tlv(TAG_NULL, &[]);
        let blob = seq(&[gencount, null.clone(), null]);
        let decoded = decode_joining_blob(&blob).unwrap();
        assert_eq!(decoded.generation, 1);
        assert_eq!(decoded.account_public_key, None);
        assert_eq!(decoded.signature, None);
        assert_eq!(decoded.initial_sync, None);
    }

    #[test]
    fn integer_view_ordinal_is_kept_losslessly() {
        let item = seq(&[
            tlv(TAG_OCTET_STRING, &[0x01; 64]),
            tlv(TAG_OCTET_STRING, &[0x22; 16]),
            tlv(TAG_INTEGER, &[0x03]),
        ]);
        let sync = seq(&[seq(&[]), seq(&[item])]);
        let mut message = seq(&[
            tlv(TAG_INTEGER, &[0x00]),
            tlv(TAG_NULL, &[]),
            tlv(TAG_NULL, &[]),
        ]);
        message.extend(sync);
        let decoded = decode_joining_blob(&message).unwrap();
        assert_eq!(decoded.initial_sync.unwrap().tlks[0].view, "view3");
    }
}
