# Experimental Mestor framing v1.0

Private framing contract. Hello negotiates the format. TLS establishes intended-service trust before the client sends credentials. Synthetic enrollment uses the A5 debug qualification service. [Service channel](service-channel.md), [registration](registration.md).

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
| `0120` / `0121` / `0122` | Client | Qualification registration begin, finish, and receipt query |
| `0130`–`0133` | Client | Qualification login begin, finish, resume, and logout |
| `0134` | Client | Qualification ownership backup fetch |
| `0135`–`0139` | Client | Qualification device replacement and password rotation requests |
| `0140`–`0143` | Client | Qualification recovery key install and lost-password reset |
| `0150` | Client | Qualification exact directory lookup or profile action |
| `8001` | Server | Hello: selected minor u16, frame-body limit u32, OPAQUE limit u16 |
| `8002` | Server | Pong: nonce u64 |
| `8110` / `8111` | Server | Fixed rotation rasters or a registration grant |
| `8120` / `8121` | Server | Qualification registration prepared or committed |
| `8130`–`8133` | Server | Qualification login challenge, accepted, resumed, and logged out |
| `8134` | Server | Qualification encrypted ownership backup |
| `8135`–`8138` | Server | Qualification device replacement result, mutation backup, and password rotation replies |
| `8140`, `8141`, `8143` | Server | Qualification recovery key installed, reset challenge, and reset result |
| `8150`–`8153` | Server | Qualification directory entry, own profile, mailbox preference, or deletion result |
| `80ff` | Server | Error: stable error code u16; no peer text |

Username is a u8 length followed by 3–32 ASCII lowercase letters, digits, or underscores. OPAQUE bytes are a u16 length followed by 1–1,024 uninterpreted bytes. Field limits are checked before copying or reading their claimed content. Flow and operation IDs are nonzero 16-byte correlation identifiers. The qualification service applies name reservations and transactional uniqueness. [Registration rules](registration.md).

The draft PAKE tags remain reserved. The qualification tags carry enrollment, OPAQUE login, and proof-bound session requests. [Qualification enrollment](registration.md), [login and sessions](login.md).

## State and compatibility

A connection starts in AwaitHello. Only Hello is accepted, with header minor 0 and a range including 0. The response selects 0. A future client advertising range 0–1 can use the existing format; a client requiring minor 1 cannot. No unknown-format fallback is performed. Ready accepts Ping. The default service returns OperationUnavailable for qualification requests. Draft account finishes require pending state and are rejected. Reordered or repeated Hello, reused or decreasing request IDs, and an exhausted request budget close the connection. OperationUnavailable keeps the connection Ready.

`ErrorCode` values 1–24 are stable in `crates/protocol/src/error.rs`. Response request ID zero is allowed only for errors before a valid ID was available. All error frames are 26 bytes including the prefix. Debug formatting redacts usernames, opaque bytes, flow identifiers and authentication secrets. No caller may log an entire wire frame or message payload. [Registration challenge payloads](registration-challenge.md), [directory actions](directory.md).

Versioned fixtures in `tests/fixtures/protocol/` cover the baseline Hello, a forward-compatible advertised minor range, ServerHello, and the qualification receipt query. Framing tests pin exact bytes, bounds, truncation, invalid header fields, account field limits, state transitions, and redaction.
