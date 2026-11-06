# Service TLS and OPAQUE binding contract, version 1

The client establishes a validated v3 onion stream, then TLS 1.3, then protocol
frames. No MSTR/application bytes are sent before certificate/SAN and ALPN
verification. TLS terminates inside `mestor-server`, beyond Tor's local forwarding
hop. ALPN is exactly `mestor/1`; the current application version is 1.0. Plaintext,
TLS 1.2, missing/other ALPN and resumed handshakes do not produce a verified channel.
Both endpoints disable resumption and early data. See [ADR 0002](../architecture/adrs/0002-authenticated-service-channel.md).

## Trusted record

`ServiceTrust::load` reads at most 36,864 bytes from an application-bundled or
explicitly operator-provisioned JSON file. Schema 1 requires exactly these fields:

| Field | Rule |
| --- | --- |
| `schema` | Integer 1 |
| `hostname` | Canonical lowercase 62-byte onion DNS name; EmbeddedTor additionally validates v3 checksum/version/public key through upstream Arti types |
| `port` | Nonzero u16 virtual onion port, independent of the loopback port |
| `revision` | Nonzero u64; trusted installation must enforce increasing revisions |
| `opaque_server_key_hex` | Exactly 32 decoded bytes, all-zero rejected; provisioned serialized OPAQUE public-key pin |
| `ca_der_hex` | One DER private service CA, nonempty, at most 16,384 decoded bytes |

Unknown/duplicate fields, oversized files/hex, invalid names and zero identifiers
fail. No environment/OS/public root store or remote trust discovery is used.
The decoder checks the OPAQUE pin's encoding length; A5 must decode it with the
selected suite and compare it to the actual server setup/returned key. This crate
does not validate an arbitrary 32-byte Ristretto point.

Decoding does not prove file provenance or prevent a trusted operator selecting a
malicious record. Native bundle installation, protected persistence and the highest
accepted revision still need client-storage integration. An onion response cannot
authorize replacing the onion, CA, pin or revision. No automatic rotation, downgrade,
TOFU or alternate destination is implemented.

Server startup reads one directly CA-issued Ed25519 leaf and DER private key (each
capped at 16,384 bytes). It validates chain/name/expiry and certificate/key agreement
before listening. Clients independently perform standard Rustls WebPKI certificate
and handshake-signature verification. Private-key read buffers are cleared after
configuration; Rustls retains its signing key for the endpoint lifetime. The server
uses no client certificate: the peer is not an authenticated account.

## Binding encoding

After TLS completion, Rustls exports 32 bytes with RFC 9266's
`EXPORTER-Channel-Binding` label and an empty context. This is a channel identifier,
not an encryption key/session capability. Each `VerifiedChannel` supplies one
`BoundContext` via `take_context`; a second call fails. It has no public Clone
implementation. The context uses this fixed order:

| Bytes | Encoding |
| --- | --- |
| 30 | ASCII `Mestor/OPAQUE/tls-exporter/v1` followed by NUL |
| 2 + 2 | Big-endian protocol major/minor u16, currently 1 and 0 |
| 62 | Canonical onion hostname, no length prefix |
| 2 | Big-endian virtual port u16 |
| 8 | Big-endian trust revision u64 |
| 32 | Expected serialized OPAQUE server public key |
| 32 | TLS exporter |

Total: 170 bytes. Future negotiation changes must bind the selected version and
revise this contract deliberately. Supply these bytes as the OPAQUE AKE `context`
on both endpoints, retaining it with KE1/KE2 state through KE3. The upstream
finish-time argument caveat remains. Stable account IDs identify the client; the
public-key default identifies the server, keeping transport revisions out of stored
envelope identities.

Use one authentication mechanism instance per TLS connection and close it on success
or failure. A5 must enforce that lifecycle and withhold upload/export/session material
until its TLS/AKE/key-pin checks succeed. `as_bytes` can be borrowed/copied for the
upstream API; Rust types alone cannot enforce correct caller behavior or replace the
A5 state machine. The current server only dispatches Hello/Ping/unavailable errors.
Synthetic tests carry upstream registration/login messages over in-memory verified
TLS; they do not enable production account endpoints.

## Resource/error boundary

Handshakes have a 20-second deadline. Server handshakes use existing connection
tasks/permits; shutdown interrupts pending handshakes. The embedded client holds its
four-attempt permit through bootstrap, onion connection and TLS. Local record/file
parsing is bounded. Protocol frame limits remain unchanged; response writes flush
TLS output inside the write deadline. TLS failures produce alerts/closure, not MSTR
errors. Wrapper errors/Debug print coarse categories, not paths, addresses, keys,
bindings or payloads. Upstream logging still needs native integration review.
`CertificateRejected` identifies a Rustls invalid-certificate result without exposing
its details; generic transport/handshake failure is never treated as proof that a CA
was rejected. EOF before any new MSTR prefix is transport failure, including an
unclean TLS close; EOF after a prefix begins remains a framing truncation error.
