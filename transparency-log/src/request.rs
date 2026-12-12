use quick_protobuf::{BytesReader, MessageRead, MessageWrite, Writer};

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("Could not reach the transparency log: {0}")]
    Network(#[from] reqwest::Error),
    #[error("The transparency log sent an unreadable response: {0}")]
    Parsing(#[from] quick_protobuf::Error),
}

pub(crate) fn request_uuid() -> String {
    uuid::Uuid::new_v4().to_string().to_uppercase()
}

/// Posts a protobuf request to one of the bag's endpoints and reads the protobuf response.
pub(crate) async fn post<Request: MessageWrite, Response: for<'lt> MessageRead<'lt>>(
    client: &reqwest::Client,
    url: &str,
    request_uuid: &str,
    request: &Request,
) -> Result<Response, RequestError> {
    let mut body: Vec<u8> = Vec::new();
    request.write_message(&mut Writer::new(&mut body))?;

    let bytes = client
        .post(url)
        .header("X-Apple-Request-UUID", request_uuid)
        .header("Content-Type", "application/protobuf")
        .body(body)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    Ok(Response::from_reader(
        &mut BytesReader::from_bytes(&bytes),
        &bytes,
    )?)
}
