use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::{
    Request, Response, decode_request_body, encode_response, validate_body_length,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug)]
pub enum ReadFailure {
    Wire { code: ErrorCode, request_id: u64 },
    Io(std::io::ErrorKind),
}
fn read_error(error: std::io::Error) -> ReadFailure {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        ReadFailure::Wire {
            code: ErrorCode::TruncatedFrame,
            request_id: 0,
        }
    } else {
        ReadFailure::Io(error.kind())
    }
}

/// Caller places one deadline around the entire prefix/body read.
pub async fn read_request(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<Option<Request>, ReadFailure> {
    let mut prefix = [0; 4];
    match reader.read(&mut prefix[..1]).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        // No frame prefix has started. For TLS, UnexpectedEof here can mean a
        // peer omitted close_notify; it does not prove a truncated MSTR frame.
        Err(error) => return Err(ReadFailure::Io(error.kind())),
    }
    reader
        .read_exact(&mut prefix[1..])
        .await
        .map_err(read_error)?;
    let length = u32::from_be_bytes(prefix) as usize;
    validate_body_length(length).map_err(|code| ReadFailure::Wire {
        code,
        request_id: 0,
    })?;
    // No peer-sized allocation occurs before the fixed limit check above.
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await.map_err(read_error)?;
    decode_request_body(&body)
        .map(Some)
        .map_err(|error| ReadFailure::Wire {
            code: error.code,
            request_id: error.request_id,
        })
}

pub async fn write_response(
    writer: &mut (impl AsyncWrite + Unpin),
    response: &Response,
) -> std::io::Result<()> {
    let frame = encode_response(response)
        .map_err(|_| std::io::Error::other("internal response encoding failure"))?;
    writer.write_all(&frame).await?;
    // Tokio Rustls buffers encrypted output. Complete the response under the
    // caller's existing write deadline before reading another request.
    writer.flush().await
}
