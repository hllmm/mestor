use crate::VerifiedChannel;
use mestor_protocol::{
    error::ErrorCode,
    frame::{
        Request, RequestId, RequestMessage, ResponseMessage, decode_response, encode_request,
        response_body_length,
    },
    mailbox::{MailboxRequest, MailboxResponse},
};
use std::{future::Future, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const MAX_REQUEST_ID: u64 = 32;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxFailure {
    Offline,
    Trust,
    Protocol,
    Server(ErrorCode),
}

pub trait MailboxConnector {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    fn connect(
        &self,
    ) -> impl Future<Output = Result<VerifiedChannel<Self::Stream>, MailboxFailure>>;
}

pub struct MailboxConnection<C: MailboxConnector> {
    connector: C,
    cached: Option<Exchange<C::Stream>>,
}

impl<C: MailboxConnector> MailboxConnection<C> {
    pub fn new(connector: C) -> Self {
        Self {
            connector,
            cached: None,
        }
    }

    pub fn disconnect(&mut self) {
        self.cached = None;
    }

    pub async fn request(
        &mut self,
        request: MailboxRequest,
    ) -> Result<MailboxResponse, MailboxFailure> {
        if matches!(request, MailboxRequest::Manage { .. }) {
            return Err(MailboxFailure::Protocol);
        }
        // A canceled exchange leaves no reusable stream with a pending response.
        let mut exchange = match self.cached.take() {
            Some(exchange) => exchange,
            None => {
                let stream = self.connector.connect().await?;
                let mut exchange = Exchange { stream, next: 1 };
                if !matches!(
                    exchange
                        .call(RequestMessage::Hello {
                            min_minor: 0,
                            max_minor: 0
                        })
                        .await?,
                    ResponseMessage::Hello {
                        selected_minor: 0,
                        ..
                    }
                ) {
                    return Err(MailboxFailure::Protocol);
                }
                exchange
            }
        };
        let result = match exchange.call(RequestMessage::Mailbox(request)).await {
            Ok(ResponseMessage::Mailbox(reply)) => Ok(reply),
            Ok(_) => Err(MailboxFailure::Protocol),
            Err(error) => Err(error),
        };
        if exchange.next <= MAX_REQUEST_ID
            && matches!(
                result,
                Ok(_)
                    | Err(MailboxFailure::Server(
                        ErrorCode::Busy
                            | ErrorCode::MailboxUnavailable
                            | ErrorCode::MailboxQuota
                            | ErrorCode::SubmissionConflict
                            | ErrorCode::SubmissionExpired
                    ))
            )
        {
            self.cached = Some(exchange);
        }
        result
    }
}

struct Exchange<S> {
    stream: VerifiedChannel<S>,
    next: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Exchange<S> {
    async fn call(&mut self, message: RequestMessage) -> Result<ResponseMessage, MailboxFailure> {
        let id = self.next;
        self.next += 1;
        let request = Request::new(
            RequestId::new(id).map_err(|_| MailboxFailure::Protocol)?,
            message,
        );
        let request =
            Zeroizing::new(encode_request(&request).map_err(|_| MailboxFailure::Protocol)?);
        tokio::time::timeout(EXCHANGE_TIMEOUT, async {
            self.stream
                .write_all(&request)
                .await
                .map_err(|_| MailboxFailure::Offline)?;
            self.stream
                .flush()
                .await
                .map_err(|_| MailboxFailure::Offline)?;
            let prefix = self
                .stream
                .read_u32()
                .await
                .map_err(|_| MailboxFailure::Offline)?;
            let len = response_body_length(prefix).map_err(|_| MailboxFailure::Protocol)?;
            let mut bytes = Zeroizing::new(vec![0; 4 + len]);
            bytes[..4].copy_from_slice(&prefix.to_be_bytes());
            self.stream
                .read_exact(&mut bytes[4..])
                .await
                .map_err(|_| MailboxFailure::Offline)?;
            let response = decode_response(&bytes).map_err(|_| MailboxFailure::Protocol)?;
            if response.request_id != id {
                return Err(MailboxFailure::Protocol);
            }
            match response.message {
                ResponseMessage::Error(code) => Err(MailboxFailure::Server(code)),
                message => Ok(message),
            }
        })
        .await
        .map_err(|_| MailboxFailure::Offline)?
    }
}
