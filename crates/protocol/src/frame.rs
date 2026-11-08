use crate::account::{AccountRequest, FlowId, MAX_OPAQUE_BYTES, OpaqueMessage, Username};
use crate::authentication::{
    AuthenticationRequest, AuthenticationResponse, DeviceReplacement, OwnershipBackup,
    SessionAction, SessionScope, SessionToken,
};
use crate::captcha::{
    CaptchaRequest, CaptchaResponse, ChallengeImages, GrantToken, IMAGE_BYTES, RegistrationScope,
    Turn,
};
use crate::contact::MessagingCertificate;
use crate::directory::{
    DirectoryAction, DirectoryEntry, DirectoryRequest, DirectoryResponse, DisplayName,
    MAILBOX_HOST_BYTES, MAX_DISPLAY_NAME_BYTES, MailboxProvider, OnionMailbox,
};
use crate::error::ErrorCode;
use crate::mailbox::{
    Capability, Delivery, Envelope, MAX_ENVELOPE_BYTES, MAX_PAGE_BYTES, MAX_PAGE_ITEMS,
    MailboxRequest, MailboxResponse, ManageAction, Page, Receipt, Scope,
};
use crate::password_change::{PasswordBasis, PasswordBegin, PasswordCommit};
use crate::prekeys::PublicPrekey;
use crate::recovery::{RecoveryRecord, RecoveryRequest, RecoveryResponse, ResetChallenge};
use crate::registration::{
    ReceiptQuery, RegisterBegin, RegisterFinish, RegisterPrepared, RegistrationRequest,
    RegistrationResponse,
};
use std::num::NonZeroU64;

pub const MAGIC: &[u8; 4] = b"MSTR";
pub const HEADER_BYTES: usize = 20;
/// Excludes the four-byte length prefix and includes the fixed header.
pub const MAX_FRAME_BODY: usize = 65_536;
const EXTENDED_LENGTH: u32 = 1 << 31;
const SUBMIT_TAG: u16 = 0x161;
const PAGE_TAG: u16 = 0x8162;
const MAX_SUBMIT_BODY: usize = HEADER_BYTES + 32 + 16 + 8 + 4 + MAX_ENVELOPE_BYTES;
const MAX_PAGE_BODY: usize = HEADER_BYTES + 2 + MAX_PAGE_ITEMS * (8 + 32 + 8 + 4) + MAX_PAGE_BYTES;
pub const CURRENT_VERSION: Version = Version { major: 1, minor: 0 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestId(NonZeroU64);
impl RequestId {
    pub fn new(value: u64) -> Result<Self, ErrorCode> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(ErrorCode::InvalidRequestId)
    }
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestMessage {
    Hello { min_minor: u16, max_minor: u16 },
    Ping { nonce: u64 },
    Account(AccountRequest),
    Captcha(CaptchaRequest),
    Registration(RegistrationRequest),
    Authentication(AuthenticationRequest),
    Mailbox(MailboxRequest),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: RequestId,
    pub version: Version,
    pub message: RequestMessage,
}
impl Request {
    pub fn new(id: RequestId, message: RequestMessage) -> Self {
        Self {
            id,
            version: CURRENT_VERSION,
            message,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseMessage {
    Hello {
        selected_minor: u16,
        max_frame_body: u32,
        max_opaque_bytes: u16,
    },
    Pong {
        nonce: u64,
    },
    Error(ErrorCode),
    Captcha(CaptchaResponse),
    Registration(RegistrationResponse),
    Authentication(AuthenticationResponse),
    Mailbox(MailboxResponse),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// Zero is reserved for failures before a valid request ID could be decoded.
    pub request_id: u64,
    pub version: Version,
    pub message: ResponseMessage,
}
impl Response {
    pub fn error(request_id: u64, code: ErrorCode) -> Self {
        Self {
            request_id,
            version: CURRENT_VERSION,
            message: ResponseMessage::Error(code),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub code: ErrorCode,
    pub request_id: u64,
}
impl From<ErrorCode> for DecodeError {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            request_id: 0,
        }
    }
}

pub fn validate_body_length(length: usize) -> Result<(), ErrorCode> {
    validate_limit(length, MAX_FRAME_BODY)
}

fn validate_limit(length: usize, limit: usize) -> Result<(), ErrorCode> {
    if length > limit {
        Err(ErrorCode::FrameTooLarge)
    } else if length < HEADER_BYTES {
        Err(ErrorCode::InvalidLength)
    } else {
        Ok(())
    }
}

pub fn request_body_length(prefix: u32) -> Result<usize, ErrorCode> {
    body_length(prefix, MAX_SUBMIT_BODY)
}

pub fn response_body_length(prefix: u32) -> Result<usize, ErrorCode> {
    body_length(prefix, MAX_PAGE_BODY)
}

fn body_length(prefix: u32, extended_limit: usize) -> Result<usize, ErrorCode> {
    if prefix & EXTENDED_LENGTH == 0 {
        let length = prefix as usize;
        validate_body_length(length)?;
        return Ok(length);
    }
    let length = (prefix & !EXTENDED_LENGTH) as usize;
    if length <= MAX_FRAME_BODY {
        return Err(ErrorCode::InvalidLength);
    }
    validate_limit(length, extended_limit)?;
    Ok(length)
}

fn tag_limit(kind: u16) -> usize {
    match kind {
        SUBMIT_TAG => MAX_SUBMIT_BODY,
        PAGE_TAG => MAX_PAGE_BODY,
        _ => MAX_FRAME_BODY,
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], ErrorCode> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ErrorCode::MalformedPayload)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(ErrorCode::MalformedPayload)?;
        self.position = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, ErrorCode> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ErrorCode> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn u32(&mut self) -> Result<u32, ErrorCode> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    fn u64(&mut self) -> Result<u64, ErrorCode> {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(bytes))
    }
    fn positive_u64(&mut self) -> Result<u64, ErrorCode> {
        let value = self.u64()?;
        if value == 0 {
            return Err(ErrorCode::MalformedPayload);
        }
        Ok(value)
    }
    fn mailbox_action(&mut self) -> Result<ManageAction, ErrorCode> {
        match self.u8()? {
            1 => {
                let scope = match self.u8()? {
                    1 => Scope::Invitation(self.flow()?),
                    2 => Scope::Contact(self.flow()?),
                    3 => Scope::Fetch,
                    4 => Scope::Ack,
                    _ => return Err(ErrorCode::MalformedPayload),
                };
                Ok(ManageAction::Install {
                    scope,
                    digest: self.fixed()?,
                })
            }
            2 => Ok(ManageAction::Revoke {
                digest: self.fixed()?,
            }),
            3 => Ok(ManageAction::Block {
                contact: self.flow()?,
            }),
            4 => Ok(ManageAction::PublishPrekey {
                created_at: self.positive_u64()?,
                bundle: PublicPrekey::new(self.fixed()?)?,
            }),
            _ => Err(ErrorCode::MalformedPayload),
        }
    }
    fn envelope(&mut self, remaining: usize) -> Result<Envelope, ErrorCode> {
        let length = self.u32()? as usize;
        if length > MAX_ENVELOPE_BYTES || length > remaining {
            return Err(ErrorCode::FieldTooLarge);
        }
        Envelope::new(self.take(length)?.to_vec())
    }
    fn mailbox_receipt(&mut self) -> Result<Receipt, ErrorCode> {
        Ok(Receipt {
            sequence: self.positive_u64()?,
            digest: self.fixed()?,
            expires_at: self.positive_u64()?,
        })
    }
    fn password_basis(&mut self) -> Result<PasswordBasis, ErrorCode> {
        Ok(PasswordBasis {
            operation: self.flow()?,
            account: self.flow()?,
            device_key: self.fixed()?,
            generation: self.positive_u64()?,
            backup_revision: self.positive_u64()?,
            credential_revision: self.positive_u64()?,
        })
    }
    fn password_begin(&mut self) -> Result<PasswordBegin, ErrorCode> {
        Ok(PasswordBegin {
            basis: self.password_basis()?,
            opaque: self.opaque()?,
            ownership_proof: self.fixed()?,
        })
    }
    fn password_commit(&mut self) -> Result<PasswordCommit, ErrorCode> {
        Ok(PasswordCommit {
            basis: self.password_basis()?,
            upload: self.opaque()?,
            backup: Box::new(self.fixed()?),
            ownership_proof: self.fixed()?,
        })
    }
    fn flow(&mut self) -> Result<FlowId, ErrorCode> {
        FlowId::new(self.fixed()?)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ErrorCode> {
        self.take(N)?
            .try_into()
            .map_err(|_| ErrorCode::MalformedPayload)
    }
    fn session_scope(&mut self) -> Result<SessionScope, ErrorCode> {
        match self.u8()? {
            1 => Ok(SessionScope::Device),
            2 => Ok(SessionScope::Recovery),
            _ => Err(ErrorCode::MalformedPayload),
        }
    }
    fn scope(&mut self) -> Result<RegistrationScope, ErrorCode> {
        let operation = self.flow()?;
        let mut nonce = [0; 32];
        nonce.copy_from_slice(self.take(32)?);
        RegistrationScope::new(operation, nonce)
    }
    fn captcha_image(&mut self) -> Result<Box<[u8; IMAGE_BYTES]>, ErrorCode> {
        Box::<[u8]>::from(self.take(IMAGE_BYTES)?)
            .try_into()
            .map_err(|_| ErrorCode::MalformedPayload)
    }
    fn username(&mut self) -> Result<Username, ErrorCode> {
        let length = self.u8()? as usize;
        if length > crate::account::MAX_USERNAME_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        Username::new(
            std::str::from_utf8(self.take(length)?).map_err(|_| ErrorCode::InvalidUsername)?,
        )
    }
    fn display_name(&mut self) -> Result<DisplayName, ErrorCode> {
        let length = self.u8()? as usize;
        if length > MAX_DISPLAY_NAME_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        let name =
            std::str::from_utf8(self.take(length)?).map_err(|_| ErrorCode::MalformedPayload)?;
        DisplayName::new(name)
    }
    fn boolean(&mut self) -> Result<bool, ErrorCode> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ErrorCode::MalformedPayload),
        }
    }
    fn directory_entry(&mut self) -> Result<DirectoryEntry, ErrorCode> {
        Ok(DirectoryEntry {
            account: self.flow()?,
            username: self.username()?,
            display_name: self.display_name()?,
            ownership_key: self.fixed()?,
        })
    }
    fn mailbox_provider(&mut self) -> Result<MailboxProvider, ErrorCode> {
        match self.u8()? {
            0 => Ok(MailboxProvider::BuiltIn),
            1 => {
                let hostname = std::str::from_utf8(self.take(MAILBOX_HOST_BYTES)?)
                    .map_err(|_| ErrorCode::MalformedPayload)?;
                Ok(MailboxProvider::Onion(OnionMailbox::new(
                    hostname,
                    self.u16()?,
                )?))
            }
            _ => Err(ErrorCode::MalformedPayload),
        }
    }
    fn opaque(&mut self) -> Result<OpaqueMessage, ErrorCode> {
        let length = self.u16()? as usize;
        if length > MAX_OPAQUE_BYTES {
            return Err(ErrorCode::FieldTooLarge);
        }
        OpaqueMessage::new(self.take(length)?)
    }
    fn end(self) -> Result<(), ErrorCode> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ErrorCode::MalformedPayload)
        }
    }
}

fn version_check(version: Version) -> Result<(), ErrorCode> {
    if version.major != CURRENT_VERSION.major || version.minor > CURRENT_VERSION.minor {
        return Err(ErrorCode::UnsupportedVersion);
    }
    Ok(())
}

fn header(body: &[u8], extended_tag: u16) -> Result<(Version, u64, u16, Cursor<'_>), DecodeError> {
    validate_limit(body.len(), tag_limit(extended_tag))?;
    let mut reader = Cursor::new(body);
    if reader.take(4)? != MAGIC {
        return Err(ErrorCode::InvalidMagic.into());
    }
    let version = Version {
        major: reader.u16()?,
        minor: reader.u16()?,
    };
    let id = reader.u64()?;
    let kind = reader.u16()?;
    if kind != extended_tag {
        validate_body_length(body.len()).map_err(|code| DecodeError {
            code,
            request_id: id,
        })?;
    }
    if reader.u16()? != 0 {
        return Err(DecodeError {
            code: ErrorCode::InvalidFlags,
            request_id: id,
        });
    }
    version_check(version).map_err(|code| DecodeError {
        code,
        request_id: id,
    })?;
    Ok((version, id, kind, reader))
}

fn body_from_frame(
    frame: &[u8],
    length_of: fn(u32) -> Result<usize, ErrorCode>,
) -> Result<&[u8], DecodeError> {
    let prefix = frame.get(..4).ok_or(ErrorCode::TruncatedFrame)?;
    let length = length_of(u32::from_be_bytes([
        prefix[0], prefix[1], prefix[2], prefix[3],
    ]))?;
    if frame.len() < length + 4 {
        return Err(ErrorCode::TruncatedFrame.into());
    }
    if frame.len() != length + 4 {
        return Err(ErrorCode::InvalidLength.into());
    }
    Ok(&frame[4..])
}

pub fn decode_request(frame: &[u8]) -> Result<Request, DecodeError> {
    decode_request_body(body_from_frame(frame, request_body_length)?)
}
pub fn decode_request_body(body: &[u8]) -> Result<Request, DecodeError> {
    let (version, id, kind, mut reader) = header(body, SUBMIT_TAG)?;
    let parsed = (|| -> Result<Request, ErrorCode> {
        let id = RequestId::new(id)?;
        let message = match kind {
            1 => {
                let min_minor = reader.u16()?;
                let max_minor = reader.u16()?;
                if min_minor > max_minor {
                    return Err(ErrorCode::MalformedPayload);
                }
                RequestMessage::Hello {
                    min_minor,
                    max_minor,
                }
            }
            2 => RequestMessage::Ping {
                nonce: reader.u64()?,
            },
            0x100 => RequestMessage::Account(AccountRequest::RegisterStart {
                operation: reader.flow()?,
                username: reader.username()?,
                opaque: reader.opaque()?,
            }),
            0x101 => RequestMessage::Account(AccountRequest::RegisterFinish {
                flow: reader.flow()?,
                opaque: reader.opaque()?,
            }),
            0x102 => RequestMessage::Account(AccountRequest::LoginStart {
                username: reader.username()?,
                opaque: reader.opaque()?,
            }),
            0x103 => RequestMessage::Account(AccountRequest::LoginFinish {
                flow: reader.flow()?,
                opaque: reader.opaque()?,
            }),
            0x110 => RequestMessage::Captcha(CaptchaRequest::Start(reader.scope()?)),
            0x111 => RequestMessage::Captcha(CaptchaRequest::Solve {
                scope: reader.scope()?,
                challenge: reader.flow()?,
                turn: Turn::new(reader.u8()?)?,
            }),
            0x120 => RequestMessage::Registration(RegistrationRequest::Begin(RegisterBegin {
                scope: reader.scope()?,
                grant: GrantToken::new(reader.fixed()?)?,
                username: reader.username()?,
                channel: reader.fixed()?,
                opaque: reader.opaque()?,
            })),
            0x121 => RequestMessage::Registration(RegistrationRequest::Finish(RegisterFinish {
                account: reader.flow()?,
                upload: reader.opaque()?,
                ownership_key: reader.fixed()?,
                device_key: reader.fixed()?,
                device_authorization: reader.fixed()?,
                backup: Box::new(reader.fixed()?),
            })),
            0x122 => RequestMessage::Registration(RegistrationRequest::Receipt(ReceiptQuery {
                scope: reader.scope()?,
                channel: reader.fixed()?,
                request_digest: reader.fixed()?,
            })),
            0x130 => RequestMessage::Authentication(AuthenticationRequest::Begin {
                username: reader.username()?,
                opaque: reader.opaque()?,
            }),
            0x131 => RequestMessage::Authentication(AuthenticationRequest::Finish {
                opaque: reader.opaque()?,
                device_key: reader.fixed()?,
                proof: reader.fixed()?,
            }),
            0x132..=0x134 | 0x136 | 0x139 => {
                RequestMessage::Authentication(AuthenticationRequest::Session {
                    action: match kind {
                        0x132 => SessionAction::Resume,
                        0x133 => SessionAction::Logout,
                        0x134 => SessionAction::FetchBackup,
                        0x136 => SessionAction::PasswordBackup,
                        _ => SessionAction::ReplacementBackup,
                    },
                    token: SessionToken::new(reader.fixed()?)?,
                    proof: reader.fixed()?,
                })
            }
            0x135 | 0x13a => RequestMessage::Authentication(AuthenticationRequest::ReplaceDevice {
                token: SessionToken::new(reader.fixed()?)?,
                change: DeviceReplacement {
                    operation: reader.flow()?,
                    account: reader.flow()?,
                    expected_generation: reader.positive_u64()?,
                    backup_revision: reader.positive_u64()?,
                    credential_revision: reader.positive_u64()?,
                    device_key: reader.fixed()?,
                    ownership_proof: reader.fixed()?,
                },
                handoff: if kind == 0x13a {
                    Some(reader.fixed()?)
                } else {
                    None
                },
                proof: reader.fixed()?,
            }),
            0x137 => RequestMessage::Authentication(AuthenticationRequest::BeginPassword {
                token: SessionToken::new(reader.fixed()?)?,
                begin: reader.password_begin()?,
                proof: reader.fixed()?,
            }),
            0x138 => RequestMessage::Authentication(AuthenticationRequest::CommitPassword {
                token: SessionToken::new(reader.fixed()?)?,
                change: reader.password_commit()?,
                proof: reader.fixed()?,
            }),
            0x140 => RequestMessage::Authentication(AuthenticationRequest::Recovery(
                RecoveryRequest::Install {
                    token: SessionToken::new(reader.fixed()?)?,
                    record: RecoveryRecord {
                        account: reader.flow()?,
                        credential_revision: reader.positive_u64()?,
                        verifier: reader.fixed()?,
                        envelope: reader.fixed()?,
                        ownership_proof: reader.fixed()?,
                    },
                    proof: reader.fixed()?,
                },
            )),
            0x141 => RequestMessage::Authentication(AuthenticationRequest::Recovery(
                RecoveryRequest::Open {
                    account: reader.flow()?,
                    locator: reader.fixed()?,
                    candidate: reader.fixed()?,
                },
            )),
            0x142 => RequestMessage::Authentication(AuthenticationRequest::Recovery(
                RecoveryRequest::Begin {
                    begin: reader.password_begin()?,
                    device_proof: reader.fixed()?,
                    recovery_proof: reader.fixed()?,
                },
            )),
            0x143 => RequestMessage::Authentication(AuthenticationRequest::Recovery(
                RecoveryRequest::Commit {
                    token: SessionToken::new(reader.fixed()?)?,
                    change: reader.password_commit()?,
                    proof: reader.fixed()?,
                },
            )),
            0x150 => {
                let token = SessionToken::new(reader.fixed()?)?;
                let action = match reader.u8()? {
                    1 => DirectoryAction::Lookup(reader.username()?),
                    2 => DirectoryAction::Own,
                    3 => DirectoryAction::Update {
                        discoverable: reader.boolean()?,
                        expected_revision: reader.positive_u64()?,
                        display_name: reader.display_name()?,
                    },
                    4 => DirectoryAction::Rename {
                        expected_revision: reader.positive_u64()?,
                        username: reader.username()?,
                    },
                    5 => DirectoryAction::Mailbox,
                    6 => DirectoryAction::SetMailbox {
                        expected_revision: reader.positive_u64()?,
                        provider: reader.mailbox_provider()?,
                    },
                    8 => DirectoryAction::PublishMessaging(MessagingCertificate::new(
                        reader.fixed()?,
                    )?),
                    9 => DirectoryAction::LookupMessaging {
                        account: reader.flow()?,
                        ownership_key: reader.fixed()?,
                    },
                    10 => DirectoryAction::PrepareHandoff {
                        operation: reader.flow()?,
                        expected_generation: reader.positive_u64()?,
                        destination_key: reader.fixed()?,
                        archive_digest: reader.fixed()?,
                    },
                    11 => DirectoryAction::CancelHandoff {
                        operation: reader.flow()?,
                    },
                    12 => DirectoryAction::VerifyHandoff {
                        operation: reader.flow()?,
                        archive_digest: reader.fixed()?,
                    },
                    7 => DirectoryAction::Delete {
                        expected_revision: reader.positive_u64()?,
                    },
                    _ => return Err(ErrorCode::MalformedPayload),
                };
                RequestMessage::Authentication(AuthenticationRequest::Directory(DirectoryRequest {
                    token,
                    action,
                    proof: reader.fixed()?,
                }))
            }
            0x160 => RequestMessage::Mailbox(MailboxRequest::Manage {
                token: SessionToken::new(reader.fixed()?)?,
                action: reader.mailbox_action()?,
                proof: reader.fixed()?,
            }),
            SUBMIT_TAG => RequestMessage::Mailbox(MailboxRequest::Submit {
                capability: Capability::new(reader.fixed()?)?,
                submission: reader.flow()?,
                created_at: reader.positive_u64()?,
                envelope: reader.envelope(MAX_ENVELOPE_BYTES)?,
            }),
            0x162 => RequestMessage::Mailbox(MailboxRequest::Fetch {
                capability: Capability::new(reader.fixed()?)?,
                after: reader.u64()?,
            }),
            0x163 => RequestMessage::Mailbox(MailboxRequest::Ack {
                capability: Capability::new(reader.fixed()?)?,
                sequence: reader.positive_u64()?,
                digest: reader.fixed()?,
            }),
            0x165 => RequestMessage::Mailbox(MailboxRequest::ClaimPrekey {
                capability: Capability::new(reader.fixed()?)?,
                claim: reader.flow()?,
            }),
            0x164 => RequestMessage::Mailbox(MailboxRequest::FetchInvitations {
                capability: Capability::new(reader.fixed()?)?,
                after: reader.u64()?,
            }),
            _ => return Err(ErrorCode::UnknownMessage),
        };
        reader.end()?;
        Ok(Request {
            id,
            version,
            message,
        })
    })();
    parsed.map_err(|code| DecodeError {
        code,
        request_id: id,
    })
}

pub fn decode_response(frame: &[u8]) -> Result<Response, DecodeError> {
    let (version, request_id, kind, mut reader) =
        header(body_from_frame(frame, response_body_length)?, PAGE_TAG)?;
    let parsed = (|| -> Result<Response, ErrorCode> {
        let message = match kind {
            0x8001 => {
                let selected_minor = reader.u16()?;
                let max_frame_body = reader.u32()?;
                let max_opaque_bytes = reader.u16()?;
                validate_hello_response(version, selected_minor, max_frame_body, max_opaque_bytes)?;
                ResponseMessage::Hello {
                    selected_minor,
                    max_frame_body,
                    max_opaque_bytes,
                }
            }
            0x8002 => ResponseMessage::Pong {
                nonce: reader.u64()?,
            },
            0x8110 => ResponseMessage::Captcha(CaptchaResponse::Challenge(ChallengeImages {
                id: reader.flow()?,
                reference: reader.captcha_image()?,
                scrambled: reader.captcha_image()?,
            })),
            0x8111 => {
                let mut token = [0; 32];
                token.copy_from_slice(reader.take(32)?);
                ResponseMessage::Captcha(CaptchaResponse::Granted(GrantToken::new(token)?))
            }
            0x8120 => {
                ResponseMessage::Registration(RegistrationResponse::Prepared(RegisterPrepared {
                    account: reader.flow()?,
                    channel: reader.fixed()?,
                    opaque: reader.opaque()?,
                }))
            }
            0x8121 => {
                ResponseMessage::Registration(RegistrationResponse::Committed(reader.flow()?))
            }
            0x8130 => ResponseMessage::Authentication(AuthenticationResponse::Challenge {
                account: reader.flow()?,
                opaque: reader.opaque()?,
            }),
            0x8131 => ResponseMessage::Authentication(AuthenticationResponse::Accepted {
                scope: reader.session_scope()?,
                token: SessionToken::new(reader.fixed()?)?,
            }),
            0x8132 => ResponseMessage::Authentication(AuthenticationResponse::Resumed(
                reader.session_scope()?,
            )),
            0x8133 => ResponseMessage::Authentication(AuthenticationResponse::LoggedOut),
            0x8134 | 0x8136 => {
                let account = reader.flow()?;
                let ownership_key = reader.fixed()?;
                let backup_revision = reader.positive_u64()?;
                let credential_revision = reader.positive_u64()?;
                let backup = OwnershipBackup {
                    account,
                    ownership_key,
                    backup_revision,
                    credential_revision,
                    device_generation: if kind == 0x8136 {
                        reader.positive_u64()?
                    } else {
                        0
                    },
                    envelope: Box::new(reader.fixed()?),
                };
                ResponseMessage::Authentication(if kind == 0x8136 {
                    AuthenticationResponse::BackupForMutation(backup)
                } else {
                    AuthenticationResponse::Backup(backup)
                })
            }
            0x8135 => ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(
                reader.positive_u64()?,
            )),
            0x8137 => ResponseMessage::Authentication(AuthenticationResponse::PasswordPrepared(
                reader.opaque()?,
            )),
            0x8138 => ResponseMessage::Authentication(AuthenticationResponse::PasswordChanged(
                reader.positive_u64()?,
            )),
            0x8140 => ResponseMessage::Authentication(AuthenticationResponse::Recovery(
                RecoveryResponse::Installed,
            )),
            0x8141 => ResponseMessage::Authentication(AuthenticationResponse::Recovery(
                RecoveryResponse::Challenge(ResetChallenge {
                    token: SessionToken::new(reader.fixed()?)?,
                    owner: reader.fixed()?,
                    generation: reader.positive_u64()?,
                    backup_revision: reader.positive_u64()?,
                    credential_revision: reader.positive_u64()?,
                    envelope: reader.fixed()?,
                }),
            )),
            0x8143 => ResponseMessage::Authentication(AuthenticationResponse::Recovery(
                RecoveryResponse::Reset {
                    generation: reader.positive_u64()?,
                },
            )),
            0x8150 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Found(reader.directory_entry()?),
            )),
            0x8151 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Own {
                    entry: reader.directory_entry()?,
                    revision: reader.positive_u64()?,
                    discoverable: reader.boolean()?,
                },
            )),
            0x8152 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Mailbox {
                    revision: reader.positive_u64()?,
                    provider: reader.mailbox_provider()?,
                },
            )),
            0x8154 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::MessagingIdentity(MessagingCertificate::new(reader.fixed()?)?),
            )),
            0x8155 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::HandoffPrepared {
                    expires_at: reader.positive_u64()?,
                },
            )),
            0x8156 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::HandoffCancelled,
            )),
            0x8157 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::HandoffActive,
            )),
            0x8153 => ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Deleted,
            )),
            0x80ff => ResponseMessage::Error(
                ErrorCode::from_wire(reader.u16()?).ok_or(ErrorCode::MalformedPayload)?,
            ),
            0x8160 => ResponseMessage::Mailbox(MailboxResponse::Managed),
            0x8161 => {
                ResponseMessage::Mailbox(MailboxResponse::Submitted(reader.mailbox_receipt()?))
            }
            PAGE_TAG => {
                let count = reader.u8()? as usize;
                if count > MAX_PAGE_ITEMS {
                    return Err(ErrorCode::FieldTooLarge);
                }
                let more = reader.boolean()?;
                let mut remaining = MAX_PAGE_BYTES;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let receipt = reader.mailbox_receipt()?;
                    let envelope = reader.envelope(remaining)?;
                    remaining -= envelope.as_bytes().len();
                    items.push(Delivery { receipt, envelope });
                }
                ResponseMessage::Mailbox(MailboxResponse::Page(Page::new(items, more)?))
            }
            0x8163 => ResponseMessage::Mailbox(MailboxResponse::Acked),
            0x8165 => ResponseMessage::Mailbox(MailboxResponse::ClaimedPrekey(PublicPrekey::new(
                reader.fixed()?,
            )?)),
            _ => return Err(ErrorCode::UnknownMessage),
        };
        if request_id == 0 && !matches!(message, ResponseMessage::Error(_)) {
            return Err(ErrorCode::InvalidRequestId);
        }
        reader.end()?;
        Ok(Response {
            version,
            request_id,
            message,
        })
    })();
    parsed.map_err(|code| DecodeError { code, request_id })
}

fn encode_header(version: Version, id: u64, kind: u16) -> Result<Vec<u8>, ErrorCode> {
    version_check(version)?;
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&version.major.to_be_bytes());
    frame.extend_from_slice(&version.minor.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    Ok(frame)
}
fn finish(mut frame: Vec<u8>, kind: u16) -> Result<Vec<u8>, ErrorCode> {
    let length = frame.len() - 4;
    validate_limit(length, tag_limit(kind))?;
    let mut prefix = length as u32;
    if length > MAX_FRAME_BODY {
        prefix |= EXTENDED_LENGTH;
    }
    frame[..4].copy_from_slice(&prefix.to_be_bytes());
    Ok(frame)
}
fn put_username(out: &mut Vec<u8>, username: &Username) {
    out.push(username.as_str().len() as u8);
    out.extend_from_slice(username.as_str().as_bytes());
}
fn put_display_name(out: &mut Vec<u8>, name: &DisplayName) {
    let bytes = name.as_str().as_bytes();
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}
fn put_mailbox_provider(out: &mut Vec<u8>, provider: &MailboxProvider) {
    match provider {
        MailboxProvider::BuiltIn => out.push(0),
        MailboxProvider::Onion(mailbox) => {
            out.push(1);
            out.extend_from_slice(mailbox.hostname().as_bytes());
            out.extend_from_slice(&mailbox.port().to_be_bytes());
        }
    }
}
fn put_positive_u64(out: &mut Vec<u8>, value: u64) -> Result<(), ErrorCode> {
    if value == 0 {
        return Err(ErrorCode::MalformedPayload);
    }
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}
fn put_directory_entry(out: &mut Vec<u8>, entry: &DirectoryEntry) {
    out.extend_from_slice(entry.account.as_bytes());
    put_username(out, &entry.username);
    put_display_name(out, &entry.display_name);
    out.extend_from_slice(&entry.ownership_key);
}
fn put_opaque(out: &mut Vec<u8>, opaque: &OpaqueMessage) {
    out.extend_from_slice(&(opaque.as_bytes().len() as u16).to_be_bytes());
    out.extend_from_slice(opaque.as_bytes());
}
fn put_scope(out: &mut Vec<u8>, scope: &RegistrationScope) {
    out.extend_from_slice(scope.operation().as_bytes());
    out.extend_from_slice(scope.nonce());
}
fn put_envelope(out: &mut Vec<u8>, envelope: &Envelope) {
    out.extend_from_slice(&(envelope.as_bytes().len() as u32).to_be_bytes());
    out.extend_from_slice(envelope.as_bytes());
}

fn put_receipt(out: &mut Vec<u8>, receipt: &Receipt) -> Result<(), ErrorCode> {
    put_positive_u64(out, receipt.sequence)?;
    out.extend_from_slice(&receipt.digest);
    put_positive_u64(out, receipt.expires_at)
}
pub fn encode_request(request: &Request) -> Result<Vec<u8>, ErrorCode> {
    let kind = match &request.message {
        RequestMessage::Hello { .. } => 1,
        RequestMessage::Ping { .. } => 2,
        RequestMessage::Captcha(CaptchaRequest::Start(_)) => 0x110,
        RequestMessage::Captcha(CaptchaRequest::Solve { .. }) => 0x111,
        RequestMessage::Registration(RegistrationRequest::Begin(_)) => 0x120,
        RequestMessage::Registration(RegistrationRequest::Finish(_)) => 0x121,
        RequestMessage::Registration(RegistrationRequest::Receipt(_)) => 0x122,
        RequestMessage::Mailbox(request) => match request {
            MailboxRequest::Manage { .. } => 0x160,
            MailboxRequest::Submit { .. } => SUBMIT_TAG,
            MailboxRequest::Fetch { .. } => 0x162,
            MailboxRequest::Ack { .. } => 0x163,
            MailboxRequest::FetchInvitations { .. } => 0x164,
            MailboxRequest::ClaimPrekey { .. } => 0x165,
        },
        RequestMessage::Authentication(request) => match request {
            AuthenticationRequest::Directory(_) => 0x150,
            AuthenticationRequest::Recovery(request) => match request {
                RecoveryRequest::Install { .. } => 0x140,
                RecoveryRequest::Open { .. } => 0x141,
                RecoveryRequest::Begin { .. } => 0x142,
                RecoveryRequest::Commit { .. } => 0x143,
            },
            AuthenticationRequest::Begin { .. } => 0x130,
            AuthenticationRequest::Finish { .. } => 0x131,
            AuthenticationRequest::Session {
                action: SessionAction::Resume,
                ..
            } => 0x132,
            AuthenticationRequest::Session {
                action: SessionAction::Logout,
                ..
            } => 0x133,
            AuthenticationRequest::Session {
                action: SessionAction::FetchBackup,
                ..
            } => 0x134,
            AuthenticationRequest::ReplaceDevice { handoff: None, .. } => 0x135,
            AuthenticationRequest::ReplaceDevice {
                handoff: Some(_), ..
            } => 0x13a,
            AuthenticationRequest::Session {
                action: SessionAction::PasswordBackup,
                ..
            } => 0x136,
            AuthenticationRequest::BeginPassword { .. } => 0x137,
            AuthenticationRequest::CommitPassword { .. } => 0x138,
            AuthenticationRequest::Session {
                action: SessionAction::ReplacementBackup,
                ..
            } => 0x139,
        },
        RequestMessage::Account(account) => match account {
            AccountRequest::RegisterStart { .. } => 0x100,
            AccountRequest::RegisterFinish { .. } => 0x101,
            AccountRequest::LoginStart { .. } => 0x102,
            AccountRequest::LoginFinish { .. } => 0x103,
        },
    };
    let mut out = encode_header(request.version, request.id.get(), kind)?;
    match &request.message {
        RequestMessage::Hello {
            min_minor,
            max_minor,
        } => {
            if min_minor > max_minor {
                return Err(ErrorCode::MalformedPayload);
            }
            out.extend_from_slice(&min_minor.to_be_bytes());
            out.extend_from_slice(&max_minor.to_be_bytes());
        }
        RequestMessage::Ping { nonce } => out.extend_from_slice(&nonce.to_be_bytes()),
        RequestMessage::Captcha(CaptchaRequest::Start(scope)) => put_scope(&mut out, scope),
        RequestMessage::Captcha(CaptchaRequest::Solve {
            scope,
            challenge,
            turn,
        }) => {
            put_scope(&mut out, scope);
            out.extend_from_slice(challenge.as_bytes());
            out.push(turn.steps());
        }
        RequestMessage::Registration(RegistrationRequest::Begin(begin)) => {
            put_scope(&mut out, &begin.scope);
            out.extend_from_slice(begin.grant.as_bytes());
            put_username(&mut out, &begin.username);
            out.extend_from_slice(&begin.channel);
            put_opaque(&mut out, &begin.opaque);
        }
        RequestMessage::Registration(RegistrationRequest::Finish(finish)) => {
            out.extend_from_slice(finish.account.as_bytes());
            put_opaque(&mut out, &finish.upload);
            out.extend_from_slice(&finish.ownership_key);
            out.extend_from_slice(&finish.device_key);
            out.extend_from_slice(&finish.device_authorization);
            out.extend_from_slice(finish.backup.as_ref());
        }
        RequestMessage::Registration(RegistrationRequest::Receipt(query)) => {
            put_scope(&mut out, &query.scope);
            out.extend_from_slice(&query.channel);
            out.extend_from_slice(&query.request_digest);
        }
        RequestMessage::Authentication(request) => match request {
            AuthenticationRequest::Directory(request) => {
                out.extend_from_slice(request.token.as_bytes());
                match &request.action {
                    DirectoryAction::Lookup(username) => {
                        out.push(1);
                        put_username(&mut out, username);
                    }
                    DirectoryAction::Own => out.push(2),
                    DirectoryAction::Update {
                        expected_revision,
                        display_name,
                        discoverable,
                    } => {
                        out.extend_from_slice(&[3, u8::from(*discoverable)]);
                        put_positive_u64(&mut out, *expected_revision)?;
                        put_display_name(&mut out, display_name);
                    }
                    DirectoryAction::Rename {
                        expected_revision,
                        username,
                    } => {
                        out.push(4);
                        put_positive_u64(&mut out, *expected_revision)?;
                        put_username(&mut out, username);
                    }
                    DirectoryAction::Mailbox => out.push(5),
                    DirectoryAction::SetMailbox {
                        expected_revision,
                        provider,
                    } => {
                        out.push(6);
                        put_positive_u64(&mut out, *expected_revision)?;
                        put_mailbox_provider(&mut out, provider);
                    }
                    DirectoryAction::PublishMessaging(certificate) => {
                        out.push(8);
                        out.extend_from_slice(certificate.as_bytes());
                    }
                    DirectoryAction::LookupMessaging {
                        account,
                        ownership_key,
                    } => {
                        out.push(9);
                        out.extend_from_slice(account.as_bytes());
                        out.extend_from_slice(ownership_key);
                    }
                    DirectoryAction::PrepareHandoff {
                        operation,
                        expected_generation,
                        destination_key,
                        archive_digest,
                    } => {
                        out.push(10);
                        out.extend_from_slice(operation.as_bytes());
                        put_positive_u64(&mut out, *expected_generation)?;
                        out.extend_from_slice(destination_key);
                        out.extend_from_slice(archive_digest);
                    }
                    DirectoryAction::CancelHandoff { operation } => {
                        out.push(11);
                        out.extend_from_slice(operation.as_bytes());
                    }
                    DirectoryAction::VerifyHandoff {
                        operation,
                        archive_digest,
                    } => {
                        out.push(12);
                        out.extend_from_slice(operation.as_bytes());
                        out.extend_from_slice(archive_digest);
                    }
                    DirectoryAction::Delete { expected_revision } => {
                        out.push(7);
                        put_positive_u64(&mut out, *expected_revision)?;
                    }
                }
                out.extend_from_slice(&request.proof);
            }
            AuthenticationRequest::Recovery(RecoveryRequest::Install {
                token,
                record,
                proof,
            }) => {
                if record.credential_revision == 0 {
                    return Err(ErrorCode::MalformedPayload);
                }
                out.extend_from_slice(token.as_bytes());
                out.extend_from_slice(record.account.as_bytes());
                out.extend_from_slice(&record.credential_revision.to_be_bytes());
                out.extend_from_slice(&record.verifier);
                out.extend_from_slice(&record.envelope);
                out.extend_from_slice(&record.ownership_proof);
                out.extend_from_slice(proof);
            }
            AuthenticationRequest::Recovery(RecoveryRequest::Open {
                account,
                locator,
                candidate,
            }) => {
                out.extend_from_slice(account.as_bytes());
                out.extend_from_slice(locator);
                out.extend_from_slice(candidate);
            }
            AuthenticationRequest::Recovery(RecoveryRequest::Begin {
                begin,
                device_proof,
                recovery_proof,
            }) => {
                put_password_basis(&mut out, &begin.basis)?;
                put_opaque(&mut out, &begin.opaque);
                out.extend_from_slice(&begin.ownership_proof);
                out.extend_from_slice(device_proof);
                out.extend_from_slice(recovery_proof);
            }
            AuthenticationRequest::BeginPassword {
                token,
                begin,
                proof,
            } => {
                out.extend_from_slice(token.as_bytes());
                put_password_basis(&mut out, &begin.basis)?;
                put_opaque(&mut out, &begin.opaque);
                out.extend_from_slice(&begin.ownership_proof);
                out.extend_from_slice(proof);
            }
            AuthenticationRequest::CommitPassword {
                token,
                change,
                proof,
            }
            | AuthenticationRequest::Recovery(RecoveryRequest::Commit {
                token,
                change,
                proof,
            }) => {
                out.extend_from_slice(token.as_bytes());
                put_password_basis(&mut out, &change.basis)?;
                put_opaque(&mut out, &change.upload);
                out.extend_from_slice(change.backup.as_ref());
                out.extend_from_slice(&change.ownership_proof);
                out.extend_from_slice(proof);
            }
            AuthenticationRequest::Begin { username, opaque } => {
                put_username(&mut out, username);
                put_opaque(&mut out, opaque);
            }
            AuthenticationRequest::Finish {
                opaque,
                device_key,
                proof,
            } => {
                put_opaque(&mut out, opaque);
                out.extend_from_slice(device_key);
                out.extend_from_slice(proof);
            }
            AuthenticationRequest::Session { token, proof, .. } => {
                out.extend_from_slice(token.as_bytes());
                out.extend_from_slice(proof);
            }
            AuthenticationRequest::ReplaceDevice {
                token,
                change,
                handoff,
                proof,
            } => {
                if [
                    change.expected_generation,
                    change.backup_revision,
                    change.credential_revision,
                ]
                .contains(&0)
                {
                    return Err(ErrorCode::MalformedPayload);
                }
                out.extend_from_slice(token.as_bytes());
                out.extend_from_slice(change.operation.as_bytes());
                out.extend_from_slice(change.account.as_bytes());
                out.extend_from_slice(&change.expected_generation.to_be_bytes());
                out.extend_from_slice(&change.backup_revision.to_be_bytes());
                out.extend_from_slice(&change.credential_revision.to_be_bytes());
                out.extend_from_slice(&change.device_key);
                out.extend_from_slice(&change.ownership_proof);
                if let Some(archive) = handoff {
                    out.extend_from_slice(archive);
                }
                out.extend_from_slice(proof);
            }
        },
        RequestMessage::Mailbox(request) => match request {
            MailboxRequest::Manage {
                token,
                action,
                proof,
            } => {
                out.extend_from_slice(token.as_bytes());
                action.encode(&mut out);
                out.extend_from_slice(proof);
            }
            MailboxRequest::Submit {
                capability,
                submission,
                created_at,
                envelope,
            } => {
                out.extend_from_slice(capability.as_bytes());
                out.extend_from_slice(submission.as_bytes());
                put_positive_u64(&mut out, *created_at)?;
                put_envelope(&mut out, envelope);
            }
            MailboxRequest::Fetch { capability, after }
            | MailboxRequest::FetchInvitations { capability, after } => {
                out.extend_from_slice(capability.as_bytes());
                out.extend_from_slice(&after.to_be_bytes());
            }
            MailboxRequest::ClaimPrekey { capability, claim } => {
                out.extend_from_slice(capability.as_bytes());
                out.extend_from_slice(claim.as_bytes());
            }
            MailboxRequest::Ack {
                capability,
                sequence,
                digest,
            } => {
                out.extend_from_slice(capability.as_bytes());
                put_positive_u64(&mut out, *sequence)?;
                out.extend_from_slice(digest);
            }
        },
        RequestMessage::Account(account) => match account {
            AccountRequest::RegisterStart {
                operation,
                username,
                opaque,
            } => {
                out.extend_from_slice(operation.as_bytes());
                put_username(&mut out, username);
                put_opaque(&mut out, opaque);
            }
            AccountRequest::LoginStart { username, opaque } => {
                put_username(&mut out, username);
                put_opaque(&mut out, opaque);
            }
            AccountRequest::RegisterFinish { flow, opaque }
            | AccountRequest::LoginFinish { flow, opaque } => {
                out.extend_from_slice(flow.as_bytes());
                put_opaque(&mut out, opaque);
            }
        },
    }
    finish(out, kind)
}
pub fn encode_response(response: &Response) -> Result<Vec<u8>, ErrorCode> {
    let kind = match &response.message {
        ResponseMessage::Hello { .. } => 0x8001,
        ResponseMessage::Pong { .. } => 0x8002,
        ResponseMessage::Error(_) => 0x80ff,
        ResponseMessage::Captcha(CaptchaResponse::Challenge(_)) => 0x8110,
        ResponseMessage::Captcha(CaptchaResponse::Granted(_)) => 0x8111,
        ResponseMessage::Registration(RegistrationResponse::Prepared(_)) => 0x8120,
        ResponseMessage::Registration(RegistrationResponse::Committed(_)) => 0x8121,
        ResponseMessage::Mailbox(response) => match response {
            MailboxResponse::Managed => 0x8160,
            MailboxResponse::Submitted(_) => 0x8161,
            MailboxResponse::Page(_) => PAGE_TAG,
            MailboxResponse::Acked => 0x8163,
            MailboxResponse::ClaimedPrekey(_) => 0x8165,
        },
        ResponseMessage::Authentication(response) => match response {
            AuthenticationResponse::Directory(DirectoryResponse::Found(_)) => 0x8150,
            AuthenticationResponse::Directory(DirectoryResponse::Own { .. }) => 0x8151,
            AuthenticationResponse::Directory(DirectoryResponse::Mailbox { .. }) => 0x8152,
            AuthenticationResponse::Directory(DirectoryResponse::Deleted) => 0x8153,
            AuthenticationResponse::Directory(DirectoryResponse::MessagingIdentity(_)) => 0x8154,
            AuthenticationResponse::Directory(DirectoryResponse::HandoffPrepared { .. }) => 0x8155,
            AuthenticationResponse::Directory(DirectoryResponse::HandoffCancelled) => 0x8156,
            AuthenticationResponse::Directory(DirectoryResponse::HandoffActive) => 0x8157,
            AuthenticationResponse::Recovery(response) => match response {
                RecoveryResponse::Installed => 0x8140,
                RecoveryResponse::Challenge(_) => 0x8141,
                RecoveryResponse::Reset { .. } => 0x8143,
            },
            AuthenticationResponse::Challenge { .. } => 0x8130,
            AuthenticationResponse::Accepted { .. } => 0x8131,
            AuthenticationResponse::Resumed(_) => 0x8132,
            AuthenticationResponse::LoggedOut => 0x8133,
            AuthenticationResponse::Backup(_) => 0x8134,
            AuthenticationResponse::BackupForMutation(_) => 0x8136,
            AuthenticationResponse::DeviceReplaced(_) => 0x8135,
            AuthenticationResponse::PasswordPrepared(_) => 0x8137,
            AuthenticationResponse::PasswordChanged(_) => 0x8138,
        },
    };
    if response.request_id == 0 && !matches!(response.message, ResponseMessage::Error(_)) {
        return Err(ErrorCode::InvalidRequestId);
    }
    let mut out = encode_header(response.version, response.request_id, kind)?;
    match &response.message {
        ResponseMessage::Hello {
            selected_minor,
            max_frame_body,
            max_opaque_bytes,
        } => {
            validate_hello_response(
                response.version,
                *selected_minor,
                *max_frame_body,
                *max_opaque_bytes,
            )?;
            out.extend_from_slice(&selected_minor.to_be_bytes());
            out.extend_from_slice(&max_frame_body.to_be_bytes());
            out.extend_from_slice(&max_opaque_bytes.to_be_bytes());
        }
        ResponseMessage::Pong { nonce } => out.extend_from_slice(&nonce.to_be_bytes()),
        ResponseMessage::Error(code) => out.extend_from_slice(&(*code as u16).to_be_bytes()),
        ResponseMessage::Mailbox(response) => match response {
            MailboxResponse::Managed | MailboxResponse::Acked => {}
            MailboxResponse::ClaimedPrekey(bundle) => out.extend_from_slice(bundle.as_bytes()),
            MailboxResponse::Submitted(receipt) => put_receipt(&mut out, receipt)?,
            MailboxResponse::Page(page) => {
                out.extend_from_slice(&[page.items().len() as u8, u8::from(page.more())]);
                for item in page.items() {
                    put_receipt(&mut out, &item.receipt)?;
                    put_envelope(&mut out, &item.envelope);
                }
            }
        },
        ResponseMessage::Captcha(CaptchaResponse::Challenge(images)) => {
            out.extend_from_slice(images.id.as_bytes());
            out.extend_from_slice(images.reference.as_ref());
            out.extend_from_slice(images.scrambled.as_ref());
        }
        ResponseMessage::Captcha(CaptchaResponse::Granted(token)) => {
            out.extend_from_slice(token.as_bytes());
        }
        ResponseMessage::Registration(RegistrationResponse::Prepared(prepared)) => {
            out.extend_from_slice(prepared.account.as_bytes());
            out.extend_from_slice(&prepared.channel);
            put_opaque(&mut out, &prepared.opaque);
        }
        ResponseMessage::Registration(RegistrationResponse::Committed(account)) => {
            out.extend_from_slice(account.as_bytes());
        }
        ResponseMessage::Authentication(response) => match response {
            AuthenticationResponse::Directory(response) => match response {
                DirectoryResponse::Found(entry) => put_directory_entry(&mut out, entry),
                DirectoryResponse::Own {
                    entry,
                    revision,
                    discoverable,
                } => {
                    put_directory_entry(&mut out, entry);
                    put_positive_u64(&mut out, *revision)?;
                    out.push(u8::from(*discoverable));
                }
                DirectoryResponse::Mailbox { revision, provider } => {
                    put_positive_u64(&mut out, *revision)?;
                    put_mailbox_provider(&mut out, provider);
                }
                DirectoryResponse::Deleted
                | DirectoryResponse::HandoffCancelled
                | DirectoryResponse::HandoffActive => {}
                DirectoryResponse::HandoffPrepared { expires_at } => {
                    put_positive_u64(&mut out, *expires_at)?
                }
                DirectoryResponse::MessagingIdentity(certificate) => {
                    out.extend_from_slice(certificate.as_bytes())
                }
            },
            AuthenticationResponse::Recovery(RecoveryResponse::Installed) => {}
            AuthenticationResponse::Recovery(RecoveryResponse::Challenge(challenge)) => {
                if [
                    challenge.generation,
                    challenge.backup_revision,
                    challenge.credential_revision,
                ]
                .contains(&0)
                {
                    return Err(ErrorCode::MalformedPayload);
                }
                out.extend_from_slice(challenge.token.as_bytes());
                out.extend_from_slice(&challenge.owner);
                out.extend_from_slice(&challenge.generation.to_be_bytes());
                out.extend_from_slice(&challenge.backup_revision.to_be_bytes());
                out.extend_from_slice(&challenge.credential_revision.to_be_bytes());
                out.extend_from_slice(&challenge.envelope);
            }
            AuthenticationResponse::Challenge { account, opaque } => {
                out.extend_from_slice(account.as_bytes());
                put_opaque(&mut out, opaque);
            }
            AuthenticationResponse::Accepted { scope, token } => {
                out.push(*scope as u8);
                out.extend_from_slice(token.as_bytes());
            }
            AuthenticationResponse::Resumed(scope) => out.push(*scope as u8),
            AuthenticationResponse::LoggedOut => {}
            AuthenticationResponse::Backup(backup)
            | AuthenticationResponse::BackupForMutation(backup) => {
                let for_mutation = kind == 0x8136;
                if [backup.backup_revision, backup.credential_revision].contains(&0)
                    || (for_mutation != (backup.device_generation != 0))
                {
                    return Err(ErrorCode::MalformedPayload);
                }
                out.extend_from_slice(backup.account.as_bytes());
                out.extend_from_slice(&backup.ownership_key);
                out.extend_from_slice(&backup.backup_revision.to_be_bytes());
                out.extend_from_slice(&backup.credential_revision.to_be_bytes());
                if for_mutation {
                    out.extend_from_slice(&backup.device_generation.to_be_bytes());
                }
                out.extend_from_slice(backup.envelope.as_ref());
            }
            AuthenticationResponse::PasswordPrepared(opaque) => put_opaque(&mut out, opaque),
            AuthenticationResponse::DeviceReplaced(generation)
            | AuthenticationResponse::PasswordChanged(generation)
            | AuthenticationResponse::Recovery(RecoveryResponse::Reset { generation }) => {
                if *generation == 0 {
                    return Err(ErrorCode::MalformedPayload);
                }
                out.extend_from_slice(&generation.to_be_bytes());
            }
        },
    }
    finish(out, kind)
}

fn put_password_basis(out: &mut Vec<u8>, basis: &PasswordBasis) -> Result<(), ErrorCode> {
    if [
        basis.generation,
        basis.backup_revision,
        basis.credential_revision,
    ]
    .contains(&0)
    {
        return Err(ErrorCode::MalformedPayload);
    }
    out.extend_from_slice(basis.operation.as_bytes());
    out.extend_from_slice(basis.account.as_bytes());
    out.extend_from_slice(&basis.device_key);
    out.extend_from_slice(&basis.generation.to_be_bytes());
    out.extend_from_slice(&basis.backup_revision.to_be_bytes());
    out.extend_from_slice(&basis.credential_revision.to_be_bytes());
    Ok(())
}

fn validate_hello_response(
    version: Version,
    minor: u16,
    frame: u32,
    opaque: u16,
) -> Result<(), ErrorCode> {
    if minor != version.minor {
        return Err(ErrorCode::UnsupportedVersion);
    }
    validate_body_length(frame as usize)?;
    if opaque == 0 || opaque as usize > MAX_OPAQUE_BYTES {
        return Err(ErrorCode::FieldTooLarge);
    }
    Ok(())
}
