use crate::account::{AccountRequest, MAX_OPAQUE_BYTES};
use crate::authentication::AuthenticationRequest;
use crate::captcha::CaptchaRequest;
use crate::error::ErrorCode;
use crate::frame::{
    CURRENT_VERSION, MAX_FRAME_BODY, Request, RequestMessage, Response, ResponseMessage,
};
use crate::mailbox::MailboxRequest;
use crate::registration::RegistrationRequest;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    AwaitHello,
    Ready,
    Closed,
}

pub enum Dispatch {
    Reply(Response),
    Captcha {
        request_id: u64,
        request: CaptchaRequest,
    },
    Registration {
        request_id: u64,
        request: RegistrationRequest,
    },
    Authentication {
        request_id: u64,
        request: AuthenticationRequest,
    },
    Mailbox {
        request_id: u64,
        request: MailboxRequest,
    },
}

/// Connection sequencing only. This state never represents an authenticated account.
pub struct ConnectionSession {
    state: ConnectionState,
    last_id: u64,
    count: u32,
    request_limit: u32,
}
impl ConnectionSession {
    pub fn new(request_limit: u32) -> Self {
        Self {
            state: ConnectionState::AwaitHello,
            last_id: 0,
            count: 0,
            request_limit,
        }
    }
    pub fn state(&self) -> ConnectionState {
        self.state
    }
    pub fn handle(&mut self, request: Request) -> Response {
        match self.route(request) {
            Dispatch::Reply(response) => response,
            Dispatch::Captcha { request_id, .. }
            | Dispatch::Registration { request_id, .. }
            | Dispatch::Authentication { request_id, .. }
            | Dispatch::Mailbox { request_id, .. } => {
                Response::error(request_id, ErrorCode::OperationUnavailable)
            }
        }
    }
    pub fn route(&mut self, request: Request) -> Dispatch {
        let id = request.id.get();
        let outcome = match self.admit(&request) {
            Ok(()) => match request.message {
                RequestMessage::Captcha(request) if self.state == ConnectionState::Ready => {
                    return Dispatch::Captcha {
                        request_id: id,
                        request,
                    };
                }
                RequestMessage::Registration(request) if self.state == ConnectionState::Ready => {
                    return Dispatch::Registration {
                        request_id: id,
                        request,
                    };
                }
                RequestMessage::Authentication(request) if self.state == ConnectionState::Ready => {
                    return Dispatch::Authentication {
                        request_id: id,
                        request,
                    };
                }
                RequestMessage::Mailbox(request) if self.state == ConnectionState::Ready => {
                    return Dispatch::Mailbox {
                        request_id: id,
                        request,
                    };
                }
                message => self.dispatch(message),
            },
            Err(code) => Err(code),
        };
        let message = match outcome {
            Ok(message) => message,
            Err(code) => {
                if code != ErrorCode::OperationUnavailable {
                    self.state = ConnectionState::Closed;
                }
                ResponseMessage::Error(code)
            }
        };
        Dispatch::Reply(Response {
            request_id: id,
            version: CURRENT_VERSION,
            message,
        })
    }
    fn admit(&mut self, request: &Request) -> Result<(), ErrorCode> {
        if self.state == ConnectionState::Closed {
            return Err(ErrorCode::UnexpectedMessage);
        }
        if request.version != CURRENT_VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        if request.id.get() <= self.last_id {
            return Err(ErrorCode::ReusedRequestId);
        }
        if self.count >= self.request_limit {
            return Err(ErrorCode::RequestLimit);
        }
        self.last_id = request.id.get();
        self.count += 1;
        Ok(())
    }
    fn dispatch(&mut self, message: RequestMessage) -> Result<ResponseMessage, ErrorCode> {
        match (self.state, message) {
            (
                ConnectionState::AwaitHello,
                RequestMessage::Hello {
                    min_minor,
                    max_minor,
                },
            ) => {
                if min_minor > max_minor || min_minor > CURRENT_VERSION.minor {
                    return Err(ErrorCode::UnsupportedVersion);
                }
                self.state = ConnectionState::Ready;
                Ok(ResponseMessage::Hello {
                    selected_minor: CURRENT_VERSION.minor,
                    max_frame_body: MAX_FRAME_BODY as u32,
                    max_opaque_bytes: MAX_OPAQUE_BYTES as u16,
                })
            }
            (ConnectionState::Ready, RequestMessage::Ping { nonce }) => {
                Ok(ResponseMessage::Pong { nonce })
            }
            (
                ConnectionState::Ready,
                RequestMessage::Account(
                    AccountRequest::RegisterStart { .. } | AccountRequest::LoginStart { .. },
                ),
            ) => Err(ErrorCode::OperationUnavailable),
            _ => Err(ErrorCode::UnexpectedMessage),
        }
    }
}
