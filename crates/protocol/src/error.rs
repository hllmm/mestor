use std::fmt;

/// Stable wire codes; errors never contain peer-supplied text or payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorCode {
    InvalidLength = 1,
    FrameTooLarge = 2,
    TruncatedFrame = 3,
    InvalidMagic = 4,
    UnsupportedVersion = 5,
    UnknownMessage = 6,
    InvalidFlags = 7,
    InvalidRequestId = 8,
    MalformedPayload = 9,
    FieldTooLarge = 10,
    InvalidUsername = 11,
    UnexpectedMessage = 12,
    ReusedRequestId = 13,
    RequestLimit = 14,
    OperationUnavailable = 15,
    Timeout = 16,
    Internal = 17,
    CaptchaRejected = 18,
    Busy = 19,
    RegistrationRejected = 20,
    AuthenticationRejected = 21,
    DirectoryUnavailable = 22,
    RevisionConflict = 23,
    UsernameUnavailable = 24,
    MailboxUnavailable = 25,
    MailboxQuota = 26,
    SubmissionConflict = 27,
    SubmissionExpired = 28,
}

impl ErrorCode {
    pub fn from_wire(value: u16) -> Option<Self> {
        use ErrorCode::*;
        Some(match value {
            1 => InvalidLength,
            2 => FrameTooLarge,
            3 => TruncatedFrame,
            4 => InvalidMagic,
            5 => UnsupportedVersion,
            6 => UnknownMessage,
            7 => InvalidFlags,
            8 => InvalidRequestId,
            9 => MalformedPayload,
            10 => FieldTooLarge,
            11 => InvalidUsername,
            12 => UnexpectedMessage,
            13 => ReusedRequestId,
            14 => RequestLimit,
            15 => OperationUnavailable,
            16 => Timeout,
            17 => Internal,
            18 => CaptchaRejected,
            19 => Busy,
            20 => RegistrationRejected,
            21 => AuthenticationRejected,
            22 => DirectoryUnavailable,
            23 => RevisionConflict,
            24 => UsernameUnavailable,
            25 => MailboxUnavailable,
            26 => MailboxQuota,
            27 => SubmissionConflict,
            28 => SubmissionExpired,
            _ => return None,
        })
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ErrorCode {}
