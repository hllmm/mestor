use mestor_protocol::{
    account::FlowId, authentication::SessionToken, error::ErrorCode, frame::*, mailbox::*,
};

fn id(n: u8) -> FlowId {
    FlowId::new([n; 16]).unwrap()
}

fn request(message: MailboxRequest) -> Request {
    Request::new(RequestId::new(1).unwrap(), RequestMessage::Mailbox(message))
}

#[test]
fn full_size_submit_uses_a_bounded_extended_prefix() {
    let capability = Capability::new([42; 32]).unwrap();
    let request = request(MailboxRequest::Submit {
        capability: capability.clone(),
        submission: id(1),
        created_at: 123,
        envelope: Envelope::new(vec![7; MAX_ENVELOPE_BYTES]).unwrap(),
    });
    let frame = encode_request(&request).unwrap();
    let prefix = u32::from_be_bytes(frame[..4].try_into().unwrap());
    assert_eq!(request_body_length(prefix), Ok(frame.len() - 4));
    assert_eq!(
        request_body_length(prefix + 1),
        Err(ErrorCode::FrameTooLarge)
    );
    assert_eq!(decode_request(&frame).unwrap(), request);

    let mut legacy = frame.clone();
    legacy[0] &= 0x7f;
    assert_eq!(
        decode_request(&legacy).unwrap_err().code,
        ErrorCode::FrameTooLarge
    );

    let mut wrong_tag = frame;
    wrong_tag[20..22].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        decode_request(&wrong_tag).unwrap_err().code,
        ErrorCode::FrameTooLarge
    );
    assert!(!format!("{request:?}").contains("42"));
    assert_eq!(
        Envelope::new(vec![0; MAX_ENVELOPE_BYTES + 1]),
        Err(ErrorCode::FieldTooLarge)
    );
}

#[test]
fn page_codec_accepts_the_byte_ceiling_and_rejects_inconsistent_pages() {
    let items: Vec<_> = (1..=8)
        .map(|sequence| {
            let envelope = Envelope::new(vec![sequence as u8; MAX_ENVELOPE_BYTES]).unwrap();
            Delivery {
                receipt: Receipt {
                    sequence,
                    digest: envelope.digest(),
                    expires_at: 123,
                },
                envelope,
            }
        })
        .collect();
    let page = Page::new(items.clone(), true).unwrap();
    let response = Response {
        request_id: 2,
        version: CURRENT_VERSION,
        message: ResponseMessage::Mailbox(MailboxResponse::Page(page)),
    };
    let bytes = encode_response(&response).unwrap();
    let prefix = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    assert_eq!(response_body_length(prefix), Ok(bytes.len() - 4));
    assert_eq!(request_body_length(prefix), Err(ErrorCode::FrameTooLarge));
    assert_eq!(decode_response(&bytes).unwrap(), response);
    assert_eq!(
        Page::new(Vec::new(), true),
        Err(ErrorCode::MalformedPayload)
    );
    assert_eq!(
        Page::new(vec![items[0].clone(), items[0].clone()], false),
        Err(ErrorCode::MalformedPayload)
    );
    let mut oversized = items.clone();
    let mut extra = items[0].clone();
    extra.receipt.sequence = 9;
    oversized.push(extra);
    assert_eq!(Page::new(oversized, false), Err(ErrorCode::FieldTooLarge));
    let mut invalid_count = bytes;
    invalid_count[4 + HEADER_BYTES] = 51;
    assert_eq!(
        decode_response(&invalid_count).unwrap_err().code,
        ErrorCode::FieldTooLarge
    );
}

#[test]
fn management_signature_covers_scope_contact_and_channel() {
    let token = SessionToken::new([3; 32]).unwrap();
    let digest = Capability::new([4; 32]).unwrap().digest();
    let actions = [
        ManageAction::Install {
            scope: Scope::Invitation(id(7)),
            digest,
        },
        ManageAction::Install {
            scope: Scope::Contact(id(7)),
            digest,
        },
        ManageAction::Install {
            scope: Scope::Contact(id(8)),
            digest,
        },
        ManageAction::Install {
            scope: Scope::Fetch,
            digest,
        },
        ManageAction::Install {
            scope: Scope::Ack,
            digest,
        },
        ManageAction::Revoke { digest },
        ManageAction::Block { contact: id(7) },
    ];
    for (index, action) in actions.iter().enumerate() {
        let proof = action.proof_message(&[5; 32], &token);
        assert_ne!(proof, action.proof_message(&[6; 32], &token));
        for other in &actions[..index] {
            assert_ne!(proof, other.proof_message(&[5; 32], &token));
        }
        let request = request(MailboxRequest::Manage {
            token: token.clone(),
            action: action.clone(),
            proof: [9; 64],
        });
        assert_eq!(
            decode_request(&encode_request(&request).unwrap()).unwrap(),
            request
        );
    }
}

#[test]
fn invitation_fetch_has_a_distinct_bounded_wire_tag() {
    let fetch = request(MailboxRequest::FetchInvitations {
        capability: Capability::new([42; 32]).unwrap(),
        after: 123,
    });
    let frame = encode_request(&fetch).unwrap();
    assert_eq!(&frame[20..22], &0x0164u16.to_be_bytes());
    assert_eq!(decode_request(&frame).unwrap(), fetch);
}
