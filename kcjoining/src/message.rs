use crate::asn1::{self, MessageBody};
use thiserror::Error;

/// The leading INTEGER of a typed KCJoining message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Error,
    Challenge,
    Response,
    Verification,
    PeerInfo,
    CircleBlob,
    Unknown(u64),
}

impl From<u64> for MessageType {
    fn from(value: u64) -> Self {
        match value {
            0 => MessageType::Error,
            1 => MessageType::Challenge,
            2 => MessageType::Response,
            3 => MessageType::Verification,
            4 => MessageType::PeerInfo,
            5 => MessageType::CircleBlob,
            other => MessageType::Unknown(other),
        }
    }
}

impl From<MessageType> for u64 {
    fn from(value: MessageType) -> Self {
        match value {
            MessageType::Error => 0,
            MessageType::Challenge => 1,
            MessageType::Response => 2,
            MessageType::Verification => 3,
            MessageType::PeerInfo => 4,
            MessageType::CircleBlob => 5,
            MessageType::Unknown(other) => other,
        }
    }
}

#[derive(Debug, Error)]
pub enum MessageError {
    #[error("The KCJoining message is malformed: {0}")]
    Malformed(#[from] der::Error),
}

/// A typed KCJoining message: `SEQUENCE { INTEGER type, OCTET STRING first, OCTET STRING second OPTIONAL }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub message_type: MessageType,
    pub first: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        MessageBody::encode(
            self.message_type.into(),
            &self.first,
            self.second.as_deref(),
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Message, MessageError> {
        let body: MessageBody = asn1::decode(bytes)?;
        Ok(Message {
            message_type: MessageType::from(body.message_type),
            first: body.first.to_vec(),
            second: body.second.map(|second| second.as_bytes().to_vec()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_message_round_trips_with_and_without_second() {
        let one = Message {
            message_type: MessageType::Response,
            first: vec![1, 2, 3],
            second: None,
        };
        assert_eq!(Message::decode(&one.encode()).unwrap(), one);

        let two = Message {
            message_type: MessageType::Verification,
            first: vec![9; 32],
            second: Some(vec![7, 7, 7]),
        };
        assert_eq!(Message::decode(&two.encode()).unwrap(), two);
    }

    #[test]
    fn message_types_are_lossless() {
        (0..300u64).for_each(|value| assert_eq!(u64::from(MessageType::from(value)), value));
        assert_eq!(MessageType::from(77), MessageType::Unknown(77));
    }

    #[test]
    fn malformed_messages_are_rejected() {
        // Not a sequence, no type, no first payload, a truncated second payload.
        for bytes in [
            &[0x04, 0x00][..],
            &[0x30, 0x00],
            &[0x30, 0x03, 0x02, 0x01, 0x03],
            &[0x30, 0x08, 0x02, 0x01, 0x03, 0x04, 0x01, 0x00, 0x04, 0x05],
        ] {
            assert!(matches!(
                Message::decode(bytes),
                Err(MessageError::Malformed(_))
            ));
        }
    }

    // The bytes the earlier hand-written encoder produced.
    #[test]
    fn messages_keep_their_wire_bytes() {
        let one = Message {
            message_type: MessageType::Response,
            first: vec![1, 2, 3],
            second: None,
        };
        assert_eq!(
            one.encode(),
            [0x30, 0x08, 0x02, 0x01, 0x02, 0x04, 0x03, 1, 2, 3]
        );
        let two = Message {
            message_type: MessageType::Unknown(200),
            first: vec![9; 2],
            second: Some(vec![7]),
        };
        assert_eq!(
            two.encode(),
            [
                0x30, 0x0b, 0x02, 0x02, 0x00, 0xc8, 0x04, 0x02, 9, 9, 0x04, 0x01, 7
            ]
        );
    }
}
