use crate::duplex::{Duplex, DuplexError};
use crate::message::{Message, MessageError, MessageType};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CircleError {
    #[error("Cannot parse the circle message: {0}")]
    Message(#[from] MessageError),
    #[error("Expected a circle blob message, received {0:?}")]
    UnexpectedType(MessageType),
    #[error("Cannot decrypt the circle blob: {0}")]
    Duplex(#[from] DuplexError),
}

/// The sponsor's `kCircleBlob`: the Octagon voucher in `first` and, on the legacy flow, the SOS
/// circle-joining blob in `second`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircleBlob {
    pub first: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

/// The circle phase that follows a verified secret session. It owns the session's duplex
/// channel, so it can only be obtained from [`AnsweredSession::finish`](crate::AnsweredSession::finish).
pub struct CircleSession {
    duplex: Duplex,
}

impl CircleSession {
    pub(crate) fn new(duplex: Duplex) -> Self {
        CircleSession { duplex }
    }

    /// Build the proximity `kPeerInfo`: `first` (the Octagon prepare) and the optional `second`
    /// (the SOS peer info), each encrypted into its own capsule.
    pub fn encrypt_peer_info(&self, first: &[u8], second: Option<&[u8]>) -> Vec<u8> {
        Message {
            message_type: MessageType::PeerInfo,
            first: self.duplex.encrypt(first),
            second: second.map(|second| self.duplex.encrypt(second)),
        }
        .encode()
    }

    /// Build the `kPeerInfo` of the GSA cloud-circle flow, which carries `first` in the clear:
    /// gsa.apple.com relays it under TLS only, and the server rejects an encrypted one.
    pub fn encode_peer_info(&self, first: &[u8]) -> Vec<u8> {
        Message {
            message_type: MessageType::PeerInfo,
            first: first.to_vec(),
            second: None,
        }
        .encode()
    }

    /// Read a proximity `kCircleBlob`, whose payloads are encrypted capsules.
    pub fn decrypt_circle_blob(&self, message: &[u8]) -> Result<CircleBlob, CircleError> {
        let message = circle_blob_message(message)?;
        Ok(CircleBlob {
            first: self.duplex.decrypt(&message.first)?,
            second: message
                .second
                .map(|second| self.duplex.decrypt(&second))
                .transpose()?,
        })
    }

    /// Read a GSA cloud-circle `kCircleBlob`, whose payloads are in the clear.
    pub fn decode_circle_blob(&self, message: &[u8]) -> Result<CircleBlob, CircleError> {
        let message = circle_blob_message(message)?;
        Ok(CircleBlob {
            first: message.first,
            second: message.second,
        })
    }
}

fn circle_blob_message(bytes: &[u8]) -> Result<Message, CircleError> {
    let message = Message::decode(bytes)?;
    match message.message_type {
        MessageType::CircleBlob => Ok(message),
        other => Err(CircleError::UnexpectedType(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_KEY: [u8; 32] = [0x11; 32];

    fn circle() -> (CircleSession, Duplex) {
        (
            CircleSession::new(Duplex::applicant(&SESSION_KEY)),
            Duplex::sponsor(&SESSION_KEY),
        )
    }

    fn blob(first: Vec<u8>, second: Option<Vec<u8>>) -> Vec<u8> {
        Message {
            message_type: MessageType::CircleBlob,
            first,
            second,
        }
        .encode()
    }

    #[test]
    fn peer_info_is_encrypted_and_the_sponsor_can_read_it() {
        let (circle, sponsor) = circle();
        let message = Message::decode(
            &circle.encrypt_peer_info(b"octagon prepare", Some(b"SOS applicant peer info")),
        )
        .unwrap();
        assert_eq!(message.message_type, MessageType::PeerInfo);
        assert_eq!(sponsor.decrypt(&message.first).unwrap(), b"octagon prepare");
        assert_eq!(
            sponsor.decrypt(&message.second.unwrap()).unwrap(),
            b"SOS applicant peer info"
        );
    }

    #[test]
    fn plaintext_peer_info_is_a_clear_type_four_message() {
        let (circle, _) = circle();
        assert_eq!(
            circle.encode_peer_info(b"prepare"),
            [&[0x30, 0x0c, 0x02, 0x01, 0x04, 0x04, 0x07][..], b"prepare"].concat()
        );
    }

    #[test]
    fn circle_blob_from_the_sponsor_decrypts_to_voucher_and_sos() {
        let (circle, sponsor) = circle();
        let message = blob(
            sponsor.encrypt(b"octagon voucher"),
            Some(sponsor.encrypt(b"SOS circle joining blob")),
        );
        let blob = circle.decrypt_circle_blob(&message).unwrap();
        assert_eq!(blob.first, b"octagon voucher");
        assert_eq!(
            blob.second.as_deref(),
            Some(&b"SOS circle joining blob"[..])
        );
    }

    #[test]
    fn a_circle_blob_with_only_a_voucher_decrypts() {
        let (circle, sponsor) = circle();
        let blob = circle
            .decrypt_circle_blob(&blob(sponsor.encrypt(b"voucher only"), None))
            .unwrap();
        assert_eq!(blob.first, b"voucher only");
        assert_eq!(blob.second, None);
    }

    #[test]
    fn plaintext_circle_blob_is_read_in_the_clear() {
        let (circle, _) = circle();
        let blob = circle
            .decode_circle_blob(&blob(b"voucher".to_vec(), Some(b"sos".to_vec())))
            .unwrap();
        assert_eq!(blob.first, b"voucher");
        assert_eq!(blob.second.as_deref(), Some(&b"sos"[..]));
    }

    #[test]
    fn a_wrong_message_type_is_rejected() {
        let (circle, sponsor) = circle();
        let message = Message {
            message_type: MessageType::PeerInfo,
            first: sponsor.encrypt(b"x"),
            second: None,
        }
        .encode();
        assert!(matches!(
            circle.decrypt_circle_blob(&message),
            Err(CircleError::UnexpectedType(MessageType::PeerInfo))
        ));
        assert!(matches!(
            circle.decode_circle_blob(&message),
            Err(CircleError::UnexpectedType(MessageType::PeerInfo))
        ));
    }

    #[test]
    fn an_encrypted_blob_is_not_readable_as_plaintext_voucher() {
        let (circle, sponsor) = circle();
        let message = blob(sponsor.encrypt(b"voucher"), None);
        // The live flow tries the clear reader first and falls back; the clear read must not
        // pretend to decrypt.
        assert_ne!(
            circle.decode_circle_blob(&message).unwrap().first,
            b"voucher"
        );
    }
}
