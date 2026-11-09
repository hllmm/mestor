#![no_main]

use libfuzzer_sys::fuzz_target;
use mestor_protocol::frame::{Request, decode_request, decode_request_body, encode_request};

fn check_round_trip(request: Request) {
    let encoded = encode_request(&request).expect("a decoded request should encode");
    assert_eq!(decode_request(&encoded).unwrap(), request);
}

fuzz_target!(|bytes: &[u8]| {
    if let Ok(request) = decode_request(bytes) {
        check_round_trip(request);
    }
    // The server reads the prefix and body separately.
    if let Some(body) = bytes.get(4..)
        && let Ok(request) = decode_request_body(body)
    {
        check_round_trip(request);
    }
});
