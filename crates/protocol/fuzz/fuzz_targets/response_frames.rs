#![no_main]

use libfuzzer_sys::fuzz_target;
use mestor_protocol::frame::{decode_response, encode_response};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(response) = decode_response(bytes) {
        let encoded = encode_response(&response).expect("a decoded response should encode");
        assert_eq!(decode_response(&encoded).unwrap(), response);
    }
});
