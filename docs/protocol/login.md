# Private OPAQUE login and sessions

The debug qualification service accepts synthetic login and session requests
after Hello on verified TLS 1.3. It uses the same pinned OPAQUE suite, stable
client identifier, and Argon2id profile as enrollment. Login takes nonempty,
unmodified UTF-8 up to 1,024 bytes. The registration minimum applies when
creating a password. [Registration profile](registration.md), [service binding](service-channel.md).

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0130` | LoginBegin | canonical username, OPAQUE KE1 |
| `8130` | LoginChallenge | OPAQUE client identifier (16), KE2 |
| `0131` | LoginFinish | OPAQUE KE3, Ed25519 device public key (32), signature (64) |
| `8131` | LoginAccepted | scope (u8), token (32) |
| `0132` | Resume | token (32), device signature (64) |
| `8132` | Resumed | scope (u8) |
| `0133` | Logout | token (32), device signature (64) |
| `8133` | LoggedOut | empty |

OPAQUE messages and usernames use the standard bounded length prefixes.
Scope 1 is device. Scope 2 is recovery. AKE uses the full verified TLS
`BoundContext` at both endpoints. The client checks the OPAQUE server pin
before sending KE3. LoginFinish must arrive on the connection that issued the
challenge, within 30 seconds and the usual frame deadline. Each connection
allows one login, enrollment, receipt, resume, or logout exchange. The server
closes after its terminal reply.

## Unknown handles and attempts

The server looks up both discoverable and hidden active accounts by canonical
name. A missing or retired handle uses the upstream OPAQUE fake-record path
and a stable dummy identifier derived from a setup-local HMAC-SHA256 secret.
Known and missing names get the same challenge tag, fields, and lengths.
Authentication failures use `AuthenticationRejected` (21). One fixed
60-second monotonic window admits at most eight begins per canonical name
and 128 across the service. The global ceiling returns `Busy` (19).

Matching the shape leaves two privacy questions for production review.
Database and cryptographic timing need measurement. A caller who already
knows an account identifier can compare it with the identifier in a challenge.
This includes correlating an identifier across a username change. The
qualification service uses disposable data and a single in-memory setup.

## Device proof and token lifetime

For LoginFinish, the device signs SHA-256 of
`Mestor/login-device/v1\0 || BoundContext || KE3`. The server verifies
OPAQUE and the signature, then rechecks the current credential revision and
device generation in the issuance transaction. Proof from the active device
gets a one-hour device session. Proof from a new device gets a ten-minute
recovery session and leaves the existing device authorization intact.

Each session has a random 32-byte token. SQLite stores only SHA-256 of
`Mestor/session-token/v1\0 || token`. At most 256 rows are retained. Issuance
prunes up to 32 expired or revoked rows. Resume and logout require a fresh
TLS connection and a device signature over SHA-256 of
`domain || BoundContext || token_hash`, using
`Mestor/session-resume/v1\0` and `Mestor/session-logout/v1\0` respectively.
The client checks the issuer hostname, virtual port, and OPAQUE pin before
sending a token. The server rechecks expiry, account status, credential
revision, and device authorization. Resume confirms scope without extending
expiry. Logout revokes the token in the same transaction as proof
verification. These exchanges currently end with a confirmation and closure.
Account data requests and recovery replacement are separate plan steps.
[Ownership backup retrieval](recovery.md).

## Qualification scope

TLS tests cover known and fake challenge shape, bad passwords and TLS
contexts, attempt limits, device versus recovery scope, token and proof replay,
expiry, logout, revoked devices, credential revision changes, and hashed
storage. The client adapter accepts an in-memory synthetic device seed.

- Windows passed 90 default and 105 qualification tests, with Clippy in both configurations.
- Ubuntu on WSL2 passed 63 default and 76 qualification tests, with Clippy in both configurations. The default release linked, and the release build rejected the qualification feature.
- The authentication adapter passed Android NDK compilation checks for ARM64 and x86-64.

Windows DPAPI and Android Keystore support are available behind the client
storage feature. App lifecycle lock wiring, physical Android runtime, and
production privacy and dependency gates remain open. [Device-local storage](device-storage.md).
