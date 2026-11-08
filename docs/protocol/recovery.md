# Ownership backup recovery

A new device starts with a recovery-scoped OPAQUE session. The qualification
client can retain the authenticated OPAQUE export key for one backup open.
Ordinary login clears the export key. The recovery path keeps it in a
zeroizing buffer and consumes it when attempting decryption.
[Login and session contract](login.md).

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0134` | FetchBackup | recovery token (32), candidate device signature (64) |
| `8134` | Backup | account ID (16), ownership public key (32), backup revision (u64), credential revision (u64), wrapped envelope (121) |

FetchBackup uses a fresh verified TLS connection. The candidate signs
SHA-256 of `Mestor/session-backup/v1\0 || BoundContext || token_hash`. This
domain differs from resume and logout. In one SQLite transaction the server
checks the recovery scope, expiry, candidate signature, active account,
credential revision, and backup format. The response carries the existing
ciphertext. The current device stays authorized and the server closes the
connection after replying.

The client requires its authenticated account identifier and decrypts the
envelope under the same service, ownership key, format and suite, and
revision context used at enrollment. Format 1 implies the qualification
suite. Both revisions must be positive. The client derives the public
ownership key from the decrypted seed and compares it with the response.
The recovered ownership object keeps the seed in memory and exposes the
public key for verification. [Backup envelope](registration.md).

The tests recover the original ownership key, then resume the old device
session. They reject fetch requests from the device scope, a different
candidate, and a resume signature. Client decryption rejects a changed
account, either changed revision, and tampered ciphertext. An authenticated
envelope can still be rolled back together with its matching credentials
and metadata. Independent trusted revision history would be needed to detect
that case.

This flow restores the ownership identity. Device-generation replacement,
password change, a lost-password recovery key, and messaging state recovery
have separate plan steps.
