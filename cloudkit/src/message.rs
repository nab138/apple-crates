use quick_protobuf::{BytesReader, MessageRead, MessageWrite, Writer};

/// Serialize a generated message, without a length prefix (`wire::frame` adds it).
pub(crate) fn encode<M: MessageWrite>(message: &M) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.get_size());
    // UNWRAP safety: writing into a Vec has no failure mode, and the generated
    // writers only fail on a backend error.
    message
        .write_message(&mut Writer::new(&mut out))
        .expect("a Vec accepts every protobuf write");
    out
}

/// Parse a generated message that has no length prefix.
pub(crate) fn decode<'lt, M: MessageRead<'lt>>(
    bytes: &'lt [u8],
) -> Result<M, quick_protobuf::Error> {
    M::from_reader(&mut BytesReader::from_bytes(bytes), bytes)
}
