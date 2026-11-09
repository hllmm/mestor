use mestor_protocol::{
    account::FlowId,
    frame::{
        CURRENT_VERSION, Request, RequestId, RequestMessage, Response, ResponseMessage,
        encode_request, encode_response,
    },
    mailbox::{
        Capability, Delivery, Envelope, MAX_ENVELOPE_BYTES, MAX_PAGE_BYTES, MailboxRequest,
        MailboxResponse, Page, Receipt,
    },
};
use std::{fs, io, path::Path};

fn write_seed(target: &str, name: &str, bytes: &[u8]) -> io::Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(name), bytes)
}

fn main() -> io::Result<()> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures/protocol");
    for (target, fixture) in [
        ("request_frames", "v1_hello"),
        ("request_frames", "v1_forward_hello"),
        ("response_frames", "v1_server_hello"),
        ("response_frames", "v1_registration_receipt"),
        ("response_frames", "v1_ownership_backup"),
    ] {
        let bytes: Vec<u8> = fs::read_to_string(fixtures.join(format!("{fixture}.hex")))?
            .split_whitespace()
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect();
        write_seed(target, fixture, &bytes)?;
    }

    let envelope = Envelope::new(vec![1; MAX_ENVELOPE_BYTES]).unwrap();
    let submission = Request::new(
        RequestId::new(1).unwrap(),
        RequestMessage::Mailbox(MailboxRequest::Submit {
            capability: Capability::new([1; 32]).unwrap(),
            submission: FlowId::new([2; 16]).unwrap(),
            created_at: 1,
            envelope: envelope.clone(),
        }),
    );
    write_seed(
        "request_frames",
        "extended_submit",
        &encode_request(&submission).unwrap(),
    )?;

    let deliveries = (1..=(MAX_PAGE_BYTES / MAX_ENVELOPE_BYTES) as u64)
        .map(|sequence| Delivery {
            receipt: Receipt {
                sequence,
                digest: envelope.digest(),
                expires_at: 2,
            },
            envelope: envelope.clone(),
        })
        .collect();
    let response = Response {
        version: CURRENT_VERSION,
        request_id: 1,
        message: ResponseMessage::Mailbox(MailboxResponse::Page(
            Page::new(deliveries, false).unwrap(),
        )),
    };
    write_seed(
        "response_frames",
        "extended_page",
        &encode_response(&response).unwrap(),
    )
}
