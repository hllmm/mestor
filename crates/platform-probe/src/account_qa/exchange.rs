use mestor_embedded_tor::{EmbeddedTor, TorError};
use mestor_protocol::{
    error::ErrorCode,
    frame::{
        Request, RequestId, RequestMessage, ResponseMessage, decode_response, encode_request,
        response_body_length,
    },
};
use mestor_service_channel::{BoundContext, ClientEndpoint, VerifiedChannel};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum Failure {
    Offline,
    Trust,
    Protocol,
    Server(ErrorCode),
    Local,
    Chat,
    Input(&'static str),
    Login,
    Backup,
    Recovery,
}

impl Failure {
    pub fn text(&self) -> &'static str {
        match self {
            Self::Offline => {
                "The onion service is unavailable. Retry when your connection returns."
            }
            Self::Trust => "The service identity could not be verified.",
            Self::Protocol => "The service returned an unexpected reply.",
            Self::Local => "Protected device storage is unavailable.",
            Self::Chat => "Chat could not complete this action.",
            Self::Input(text) => text,
            Self::Login => "Sign-in failed. Check your username and password.",
            Self::Backup => {
                "The ownership backup could not be verified. Your other device stays active."
            }
            Self::Recovery => {
                "Recovery could not be confirmed. Check the account ID and recovery code. If you already submitted the reset, try signing in with your new password."
            }
            Self::Server(code) => match code {
                ErrorCode::Busy => "The service is busy. Wait a moment and try again.",
                ErrorCode::CaptchaRejected => {
                    "Alignment rejected. Try again or start a new challenge."
                }
                ErrorCode::RegistrationRejected => {
                    "Registration rejected. Check the username and get a fresh verification grant."
                }
                ErrorCode::AuthenticationRejected => {
                    "This action was not authorized. Sign in again if your session has expired."
                }
                ErrorCode::DirectoryUnavailable => {
                    "No discoverable account has that exact username."
                }
                ErrorCode::RevisionConflict => "Settings changed. Reload them before saving.",
                ErrorCode::UsernameUnavailable => "That username is unavailable.",
                ErrorCode::Timeout => "The service timed out. Check the connection and retry.",
                _ => "The service could not complete this action.",
            },
        }
    }
}

pub struct Exchange<S> {
    channel: VerifiedChannel<S>,
    next: u64,
}

pub async fn connect(
    tor: &EmbeddedTor,
    endpoint: &ClientEndpoint,
) -> Result<
    (
        Exchange<impl AsyncRead + AsyncWrite + Unpin + use<>>,
        BoundContext,
    ),
    Failure,
> {
    let mut channel = tor
        .connect_authenticated(endpoint)
        .await
        .map_err(|error| match error {
            TorError::ServiceChannel(_) => Failure::Trust,
            _ => Failure::Offline,
        })?;
    let binding = channel.take_context().map_err(|_| Failure::Trust)?;
    let mut stream = Exchange { channel, next: 1 };
    if !matches!(
        stream
            .send(RequestMessage::Hello {
                min_minor: 0,
                max_minor: 0
            })
            .await?,
        ResponseMessage::Hello { .. }
    ) {
        return Err(Failure::Protocol);
    }
    Ok((stream, binding))
}

impl<S: AsyncRead + AsyncWrite + Unpin> Exchange<S> {
    pub async fn send(&mut self, message: RequestMessage) -> Result<ResponseMessage, Failure> {
        let id = self.next;
        self.next += 1;
        let request = Request::new(RequestId::new(id).map_err(|_| Failure::Protocol)?, message);
        let bytes = Zeroizing::new(encode_request(&request).map_err(|_| Failure::Protocol)?);
        tokio::time::timeout(Duration::from_secs(30), async {
            self.channel
                .write_all(&bytes)
                .await
                .map_err(|_| Failure::Offline)?;
            self.channel.flush().await.map_err(|_| Failure::Offline)?;
            let prefix = self
                .channel
                .read_u32()
                .await
                .map_err(|_| Failure::Offline)?;
            let len = response_body_length(prefix).map_err(|_| Failure::Protocol)?;
            let mut frame = Zeroizing::new(vec![0; len + 4]);
            frame[..4].copy_from_slice(&prefix.to_be_bytes());
            self.channel
                .read_exact(&mut frame[4..])
                .await
                .map_err(|_| Failure::Offline)?;
            let response = decode_response(&frame).map_err(|_| Failure::Protocol)?;
            if response.request_id != id {
                return Err(Failure::Protocol);
            }
            match response.message {
                ResponseMessage::Error(code) => Err(Failure::Server(code)),
                message => Ok(message),
            }
        })
        .await
        .map_err(|_| Failure::Offline)?
    }

    pub async fn auth(
        &mut self,
        request: mestor_protocol::authentication::AuthenticationRequest,
    ) -> Result<mestor_protocol::authentication::AuthenticationResponse, Failure> {
        match self.send(RequestMessage::Authentication(request)).await? {
            ResponseMessage::Authentication(reply) => Ok(reply),
            _ => Err(Failure::Protocol),
        }
    }
}
