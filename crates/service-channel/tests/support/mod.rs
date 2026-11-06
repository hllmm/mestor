#![allow(dead_code)]
use mestor_service_channel::{ClientEndpoint, ServerEndpoint, ServiceTrust, VerifiedChannel};
use tokio::io::DuplexStream;

pub const HOST: &str = "lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion";
pub const CA: &[u8] = include_bytes!("../fixtures/root.der");
pub const CERT: &[u8] = include_bytes!("../fixtures/leaf.der");
pub const KEY: &[u8] = include_bytes!("../fixtures/TEST-ONLY-leaf-key.der");
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn record(pin: &[u8]) -> serde_json::Value {
    serde_json::json!({"schema":1,"hostname":HOST,"port":9847,"revision":1,
        "opaque_server_key_hex":hex(pin),"ca_der_hex":hex(CA)})
}
pub fn parse(record: &serde_json::Value) -> ServiceTrust {
    ServiceTrust::from_json(&serde_json::to_vec(record).unwrap()).unwrap()
}
pub fn trust() -> ServiceTrust {
    parse(&record(&[7; 32]))
}
pub async fn pair(
    trust: ServiceTrust,
) -> (VerifiedChannel<DuplexStream>, VerifiedChannel<DuplexStream>) {
    let client = ClientEndpoint::new(trust.clone()).unwrap();
    let server = ServerEndpoint::new(trust, CERT, KEY).unwrap();
    let (a, b) = tokio::io::duplex(16_384);
    let (a, b) = tokio::join!(client.connect(a), server.accept(b));
    (a.unwrap(), b.unwrap())
}
