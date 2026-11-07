use mestor_protocol::{
    account::FlowId,
    captcha::{
        CaptchaRequest, CaptchaResponse, ChallengeImages, GrantToken, IMAGE_BYTES,
        RegistrationScope, Turn,
    },
    error::ErrorCode,
    frame::*,
};

#[test]
fn captcha_payloads_are_fixed_size_and_reject_invalid_turns_and_nonces() {
    let scope = RegistrationScope::new(FlowId::new([1; 16]).unwrap(), [2; 32]).unwrap();
    let request = Request::new(
        RequestId::new(4).unwrap(),
        RequestMessage::Captcha(CaptchaRequest::Solve {
            scope,
            challenge: FlowId::new([3; 16]).unwrap(),
            turn: Turn::new(71).unwrap(),
        }),
    );
    let mut encoded = encode_request(&request).unwrap();
    assert_eq!(encoded.len(), 4 + 20 + 65);
    assert_eq!(decode_request(&encoded).unwrap(), request);
    *encoded.last_mut().unwrap() = 72;
    assert_eq!(
        decode_request(&encoded).unwrap_err().code,
        ErrorCode::MalformedPayload
    );
    *encoded.last_mut().unwrap() = 71;
    encoded[40..72].fill(0);
    assert_eq!(
        decode_request(&encoded).unwrap_err().code,
        ErrorCode::MalformedPayload
    );

    let response = Response {
        version: CURRENT_VERSION,
        request_id: 4,
        message: ResponseMessage::Captcha(CaptchaResponse::Challenge(ChallengeImages {
            id: FlowId::new([3; 16]).unwrap(),
            reference: Box::new([11; IMAGE_BYTES]),
            scrambled: Box::new([12; IMAGE_BYTES]),
        })),
    };
    let mut encoded = encode_response(&response).unwrap();
    assert_eq!(encoded.len(), 4 + 20 + 16 + 2 * IMAGE_BYTES);
    assert_eq!(decode_response(&encoded).unwrap(), response);
    encoded.pop();
    let size = (encoded.len() - 4) as u32;
    encoded[..4].copy_from_slice(&size.to_be_bytes());
    assert_eq!(
        decode_response(&encoded).unwrap_err().code,
        ErrorCode::MalformedPayload
    );
}

#[test]
fn registration_scope_and_token_debug_redact_their_bytes() {
    let scope = RegistrationScope::new(FlowId::new([1; 16]).unwrap(), [90; 32]).unwrap();
    let other = RegistrationScope::new(FlowId::new([2; 16]).unwrap(), [90; 32]).unwrap();
    assert_ne!(scope.commitment(), other.commitment());
    assert!(!format!("{scope:?}").contains("90"));
    let token = GrantToken::new([91; 32]).unwrap();
    let response = Response {
        version: CURRENT_VERSION,
        request_id: 4,
        message: ResponseMessage::Captcha(CaptchaResponse::Granted(token)),
    };
    assert!(!format!("{response:?}").contains("91"));
    assert_eq!(
        decode_response(&encode_response(&response).unwrap()).unwrap(),
        response
    );
}
