use mestor_protocol::account::*;
use mestor_protocol::authentication::{AuthenticationResponse, OwnershipBackup};
use mestor_protocol::captcha::RegistrationScope;
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::*;
use mestor_protocol::registration::{ReceiptQuery, RegistrationRequest};
use mestor_protocol::session::*;

fn fixture(text: &str) -> Vec<u8> {
    text.split_ascii_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}
fn hello(id: u64) -> Request {
    Request::new(
        RequestId::new(id).unwrap(),
        RequestMessage::Hello {
            min_minor: 0,
            max_minor: 0,
        },
    )
}
fn assert_code(bytes: &[u8], expected: ErrorCode) {
    assert_eq!(decode_request(bytes).unwrap_err().code, expected);
}

#[test]
fn versioned_client_and_server_fixtures_are_stable() {
    let bytes = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_hello.hex"
    ));
    assert_eq!(decode_request(&bytes).unwrap(), hello(1));
    assert_eq!(encode_request(&hello(1)).unwrap(), bytes);
    let response = ConnectionSession::new(8).handle(hello(1));
    let expected = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_server_hello.hex"
    ));
    assert_eq!(encode_response(&response).unwrap(), expected);
    assert_eq!(decode_response(&expected).unwrap(), response);
}

#[test]
fn registration_receipt_fixture_is_exact_and_requires_an_enabled_service() {
    let bytes = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_registration_receipt.hex"
    ));
    let query = Request::new(
        RequestId::new(3).unwrap(),
        RequestMessage::Registration(RegistrationRequest::Receipt(ReceiptQuery {
            scope: RegistrationScope::new(FlowId::new([0x11; 16]).unwrap(), [0x22; 32]).unwrap(),
            channel: [0x33; 32],
            request_digest: [0x44; 32],
        })),
    );
    assert_eq!(decode_request(&bytes).unwrap(), query);
    assert_eq!(encode_request(&query).unwrap(), bytes);
    let mut short = bytes.clone();
    short.pop();
    short[3] -= 1;
    assert_code(&short, ErrorCode::MalformedPayload);
    let mut extra = bytes;
    extra.push(0);
    extra[3] += 1;
    assert_code(&extra, ErrorCode::MalformedPayload);
    let mut session = ConnectionSession::new(8);
    session.handle(hello(1));
    assert_eq!(
        session.handle(query),
        Response::error(3, ErrorCode::OperationUnavailable)
    );
}

#[test]
fn forward_minor_range_negotiates_existing_format() {
    let bytes = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_forward_hello.hex"
    ));
    let request = decode_request(&bytes).unwrap();
    assert_eq!(encode_request(&request).unwrap(), bytes);
    assert!(matches!(
        ConnectionSession::new(8).handle(request).message,
        ResponseMessage::Hello {
            selected_minor: 0,
            ..
        }
    ));
}

#[test]
fn read_only_backup_stays_compatible_and_mutations_have_a_separate_generation() {
    let fixture = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_ownership_backup.hex"
    ));
    let mut backup = OwnershipBackup {
        account: FlowId::new([0x11; 16]).unwrap(),
        ownership_key: [0x22; 32],
        backup_revision: 1,
        credential_revision: 2,
        device_generation: 0,
        envelope: Box::new([0x33; 121]),
    };
    let read_only = Response {
        request_id: 2,
        version: CURRENT_VERSION,
        message: ResponseMessage::Authentication(AuthenticationResponse::Backup(backup.clone())),
    };
    assert_eq!(encode_response(&read_only).unwrap(), fixture);
    assert_eq!(decode_response(&fixture).unwrap(), read_only);
    backup.device_generation = 3;
    let mut changed = Response {
        message: ResponseMessage::Authentication(AuthenticationResponse::BackupForMutation(
            backup.clone(),
        )),
        ..read_only
    };
    let bytes = encode_response(&changed).unwrap();
    assert_eq!(bytes.len(), fixture.len() + 8);
    assert_eq!(&bytes[20..22], &[0x81, 0x36]);
    assert_eq!(decode_response(&bytes).unwrap(), changed);
    changed.message = ResponseMessage::Authentication(AuthenticationResponse::Backup(backup));
    assert_eq!(encode_response(&changed), Err(ErrorCode::MalformedPayload));
}

#[test]
fn invalid_outer_lengths_are_rejected() {
    for length in [0, 1, (HEADER_BYTES - 1) as u32] {
        assert_code(&length.to_be_bytes(), ErrorCode::InvalidLength);
    }
    for length in [MAX_FRAME_BODY as u32 + 1, u32::MAX] {
        assert_code(&length.to_be_bytes(), ErrorCode::FrameTooLarge);
    }
}

#[test]
fn every_truncated_prefix_and_body_is_rejected() {
    let bytes = encode_request(&hello(1)).unwrap();
    for length in 0..bytes.len() {
        assert_code(&bytes[..length], ErrorCode::TruncatedFrame);
    }
    let mut extra = bytes;
    extra.push(0);
    assert_code(&extra, ErrorCode::InvalidLength);
}

#[test]
fn invalid_header_fields_have_typed_errors() {
    for (offset, value, code) in [
        (4, 0, ErrorCode::InvalidMagic),
        (9, 2, ErrorCode::UnsupportedVersion),
        (11, 1, ErrorCode::UnsupportedVersion),
        (21, 0xff, ErrorCode::UnknownMessage),
        (23, 1, ErrorCode::InvalidFlags),
    ] {
        let mut bytes = encode_request(&hello(1)).unwrap();
        bytes[offset] = value;
        assert_code(&bytes, code);
    }
    let mut bytes = encode_request(&hello(1)).unwrap();
    bytes[12..20].fill(0);
    assert_code(&bytes, ErrorCode::InvalidRequestId);
}

#[test]
fn account_envelopes_round_trip_with_maximum_opaque_size() {
    let opaque = OpaqueMessage::new(&vec![7; MAX_OPAQUE_BYTES]).unwrap();
    let username = Username::new(&"a".repeat(MAX_USERNAME_BYTES)).unwrap();
    let flow = FlowId::new([1; 16]).unwrap();
    let messages = [
        AccountRequest::RegisterStart {
            operation: flow,
            username: username.clone(),
            opaque: opaque.clone(),
        },
        AccountRequest::RegisterFinish {
            flow,
            opaque: opaque.clone(),
        },
        AccountRequest::LoginStart {
            username,
            opaque: opaque.clone(),
        },
        AccountRequest::LoginFinish { flow, opaque },
    ];
    for message in messages {
        let request = Request::new(RequestId::new(1).unwrap(), RequestMessage::Account(message));
        assert_eq!(
            decode_request(&encode_request(&request).unwrap()).unwrap(),
            request
        );
    }
}

#[test]
fn field_limits_are_checked_before_reading_claimed_field() {
    let request = Request::new(
        RequestId::new(1).unwrap(),
        RequestMessage::Account(AccountRequest::LoginStart {
            username: Username::new("alice").unwrap(),
            opaque: OpaqueMessage::new(b"synthetic").unwrap(),
        }),
    );
    let mut bytes = encode_request(&request).unwrap();
    bytes[24] = 255;
    assert_code(&bytes, ErrorCode::FieldTooLarge);
    let mut bytes = encode_request(&request).unwrap();
    bytes[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_code(&bytes, ErrorCode::FieldTooLarge);
}

#[test]
fn canonical_username_and_empty_fields_are_enforced() {
    for name in ["ab", "Alice", "a-b", "a b", "ééé", "a\0b"] {
        assert_eq!(Username::new(name).unwrap_err(), ErrorCode::InvalidUsername);
    }
    assert!(OpaqueMessage::new(&[]).is_err());
    assert!(OpaqueMessage::new(&vec![0; MAX_OPAQUE_BYTES + 1]).is_err());
    assert!(FlowId::new([0; 16]).is_err());
    assert!(RequestId::new(0).is_err());
}

#[test]
fn trailing_nested_encodings_are_not_recursively_interpreted() {
    let mut bytes = encode_request(&hello(1)).unwrap();
    bytes.extend(std::iter::repeat_n(1, 8_000));
    let length = bytes.len() as u32 - 4;
    bytes[..4].copy_from_slice(&length.to_be_bytes());
    assert_code(&bytes, ErrorCode::MalformedPayload);
}

#[test]
fn reordered_or_repeated_hello_closes_connection() {
    let ping = Request::new(
        RequestId::new(1).unwrap(),
        RequestMessage::Ping { nonce: 7 },
    );
    let mut session = ConnectionSession::new(8);
    assert_eq!(
        session.handle(ping).message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
    assert_eq!(session.state(), ConnectionState::Closed);
    let mut session = ConnectionSession::new(8);
    session.handle(hello(1));
    assert_eq!(
        session.handle(hello(2)).message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
}

#[test]
fn duplicate_ids_and_request_budget_are_enforced() {
    let mut session = ConnectionSession::new(8);
    session.handle(hello(2));
    assert_eq!(
        session.handle(hello(1)).message,
        ResponseMessage::Error(ErrorCode::ReusedRequestId)
    );
    let mut session = ConnectionSession::new(1);
    session.handle(hello(1));
    let ping = Request::new(
        RequestId::new(2).unwrap(),
        RequestMessage::Ping { nonce: 7 },
    );
    assert_eq!(
        session.handle(ping).message,
        ResponseMessage::Error(ErrorCode::RequestLimit)
    );
}

#[test]
fn account_starts_cannot_grant_authentication_and_finishes_are_out_of_order() {
    let mut session = ConnectionSession::new(8);
    session.handle(hello(1));
    let opaque = OpaqueMessage::new(b"canary-secret").unwrap();
    let request = Request::new(
        RequestId::new(2).unwrap(),
        RequestMessage::Account(AccountRequest::LoginStart {
            username: Username::new("alice").unwrap(),
            opaque: opaque.clone(),
        }),
    );
    assert_eq!(
        session.handle(request).message,
        ResponseMessage::Error(ErrorCode::OperationUnavailable)
    );
    assert_eq!(session.state(), ConnectionState::Ready);
    let finish = Request::new(
        RequestId::new(3).unwrap(),
        RequestMessage::Account(AccountRequest::LoginFinish {
            flow: FlowId::new([1; 16]).unwrap(),
            opaque,
        }),
    );
    assert_eq!(
        session.handle(finish).message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
}

#[test]
fn debug_and_error_responses_do_not_echo_sensitive_fields() {
    let request = Request::new(
        RequestId::new(2).unwrap(),
        RequestMessage::Account(AccountRequest::LoginStart {
            username: Username::new("canary_user").unwrap(),
            opaque: OpaqueMessage::new(b"canary-secret").unwrap(),
        }),
    );
    let debug = format!("{request:?}");
    assert!(!debug.contains("canary_user") && !debug.contains("canary-secret"));
    for raw in 1..=17 {
        let response = Response::error(0, ErrorCode::from_wire(raw).unwrap());
        let bytes = encode_response(&response).unwrap();
        assert_eq!(bytes.len(), 26);
        assert_eq!(decode_response(&bytes).unwrap(), response);
    }
}

#[test]
fn arbitrary_short_inputs_never_panic() {
    let mut state = 0x1234_5678u32;
    for length in 0..512 {
        let bytes: Vec<_> = (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let _ = decode_request(&bytes);
        let _ = decode_response(&bytes);
    }
}

#[test]
fn structured_header_payload_mutations_never_panic() {
    let mut state = 0x8765_4321u32;
    for kind in [1u16, 2, 0x100, 0x101, 0x102, 0x103, 0x8001, 0x8002, 0x80ff] {
        for length in 0..128 {
            let mut frame = encode_request(&hello(1)).unwrap();
            frame.truncate(24);
            frame[20..22].copy_from_slice(&kind.to_be_bytes());
            frame.extend((0..length).map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            }));
            let body = frame.len() as u32 - 4;
            frame[..4].copy_from_slice(&body.to_be_bytes());
            let _ = decode_request(&frame);
            let _ = decode_response(&frame);
        }
    }
}

#[test]
fn server_hello_cannot_inflate_limits_or_select_unknown_format() {
    let original = fixture(include_str!(
        "../../../tests/fixtures/protocol/v1_server_hello.hex"
    ));
    let mut minor = original.clone();
    minor[25] = 1;
    assert_eq!(
        decode_response(&minor).unwrap_err().code,
        ErrorCode::UnsupportedVersion
    );
    let mut limit = original.clone();
    limit[26..30].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_response(&limit).unwrap_err().code,
        ErrorCode::FrameTooLarge
    );
    let mut opaque = original;
    opaque[30..32].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        decode_response(&opaque).unwrap_err().code,
        ErrorCode::FieldTooLarge
    );
}
