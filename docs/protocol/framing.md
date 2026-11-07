# Experimental Mestor framing v1.0

Status: A1 contract for private implementation. Hello is format negotiation, **not service authentication**. A2 must establish the intended service/channel trust before credentials are sent. Account operations remain unavailable until A5 implements the reviewed account contract.

All integers use fixed-width big-endian encoding. Each frame begins with a four-byte unsigned body length, excluding that prefix. Reject lengths below 20 or above 65,536 **before allocating the body**. Read exactly one frame; concatenated transport frames are read separately. In-memory decoding rejects trailing bytes.

| Body offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `MSTR` |
| 4 | 2 | Major version, currently 1 |
| 6 | 2 | Minor format, currently 0 |
| 8 | 8 | Request ID, nonzero and strictly increasing per connection |
| 16 | 2 | Message tag |
| 18 | 2 | Reserved flags; must be zero |
| 20 | bounded | Message-specific payload |

Unknown major/minor formats, tags, flags, zero request IDs, malformed fields, and trailing payload are rejected with typed errors. A decoder reads a fixed number of fields and never recursively interprets payloads. Cryptographic byte strings remain opaque; they are not JSON/Postcard or nested structures. Changing the wire shape/tag/error meaning requires explicit compatibility review and new fixtures.

| Tag | Direction | Payload |
| --- | --- | --- |
| `0001` | Client | Hello: min minor u16, max minor u16 |
| `0002` | Client | Ping: nonce u64 |
| `0100` | Client | Draft RegisterStart: operation ID 16 bytes, username, OPAQUE bytes |
| `0101` | Client | Draft RegisterFinish: flow ID 16 bytes, OPAQUE bytes |
| `0102` | Client | Draft LoginStart: username, OPAQUE bytes |
| `0103` | Client | Draft LoginFinish: flow ID 16 bytes, OPAQUE bytes |
| `0110` / `0111` | Client | Registration challenge start and solve |
| `8001` | Server | Hello: selected minor u16, frame-body limit u32, OPAQUE limit u16 |
| `8002` | Server | Pong: nonce u64 |
| `8110` / `8111` | Server | Fixed rotation rasters or a registration grant |
| `80ff` | Server | Error: stable error code u16; no peer text |

Username is a u8 length followed by 3–32 ASCII lowercase letters, digits, or underscores. This is canonical wire syntax; reserved names, display names, visibility, and transactional uniqueness belong to later account work. OPAQUE bytes are a u16 length followed by 1–1,024 uninterpreted bytes. Field limits are checked before copying or reading their claimed content. Flow/operation IDs are nonzero 16-byte correlation identifiers, not credentials or capabilities. Their generation and binding are not implemented by A1.

The account envelopes are an experimental PAKE transport scaffold, not complete registration/login/backup/device schemas or an accepted authentication adapter. Before account activation, A5 must extend/review them with authorization, binding, operation receipts, identity records, backups, and generation fencing. Bare session bearer/resume formats are deliberately not frozen before that trust contract is settled.

## State and compatibility

A connection starts in AwaitHello. Only Hello is accepted, with header minor 0 and a range including 0. The response selects 0. A future client advertising range 0–1 can use the existing format; a client requiring minor 1 cannot. No unknown-format fallback is performed. Ready accepts Ping; account starts return OperationUnavailable, and account finishes have no valid pending flow and are rejected. Reordered/repeated Hello, reused/decreasing request IDs, or an exhausted request budget close the connection. OperationUnavailable keeps the connection Ready and never establishes an account session.

`ErrorCode` values 1–19 are stable in `crates/protocol/src/error.rs`. Response request ID zero is allowed only for errors before a valid ID was available. All error frames are 26 bytes including the prefix. Debug formatting redacts usernames, opaque bytes, flow identifiers and registration secrets. No caller may log an entire wire frame or message payload. [Registration challenge payloads](registration-challenge.md).

Versioned fixtures in `tests/fixtures/protocol/` cover the baseline Hello, a forward-compatible advertised minor range, and ServerHello. Tests pin exact bytes, bounds, truncation, invalid header fields, account field limits, state transitions, and redaction. They do not establish Tor, authenticated enrollment, or cryptographic interoperability.
