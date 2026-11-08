# Ownership backup recovery

A new device starts with a recovery-scoped OPAQUE session. The qualification
client can retain the authenticated OPAQUE export key for one backup open.
An active device can do the same after explicit login for password change.
Ordinary login clears the export key. The opt-in paths keep it in a zeroizing
buffer and consume it when attempting decryption.
[Login and session contract](login.md).

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0134` | FetchBackup | recovery token (32), candidate device signature (64) |
| `8134` | Backup | account ID (16), ownership public key (32), backup revision (u64), credential revision (u64), wrapped envelope (121) |
| `0135` | ReplaceDevice | token (32), operation ID (16), account ID (16), current generation, backup revision, credential revision (each u64), candidate key (32), ownership signature (64), candidate signature (64) |
| `8135` | DeviceReplaced | committed generation (u64) |
| `0136` | PasswordBackup | device token (32), device signature (64) |
| `8136` | BackupForMutation | same fields as Backup with the current generation (u64) immediately before the envelope |
| `0137` | BeginPassword | token (32), password basis, OPAQUE registration request, ownership signature (64), device signature (64) |
| `8137` | PasswordPrepared | OPAQUE registration response |
| `0138` | CommitPassword | token (32), password basis, OPAQUE upload, wrapped envelope (121), ownership signature (64), device signature (64) |
| `8138` | PasswordChanged | committed credential revision (u64) |
| `0139` | ReplacementBackup | recovery token (32), candidate signature (64) |

FetchBackup uses a fresh verified TLS connection. The candidate signs
SHA-256 of `Mestor/session-backup/v1\0 || BoundContext || token_hash`. This
domain differs from resume and logout. In one SQLite transaction the server
checks the recovery scope, expiry, candidate signature, active account,
credential revision, and backup format. The response carries the existing
ciphertext. The current device stays authorized and the server closes the
connection after replying. The original FetchBackup wire format is pinned
by a fixture. ReplacementBackup and PasswordBackup return a separate
generation-bearing format so that later mutations can compare their snapshot.
The proof domains are `Mestor/session-replacement-backup/v1\0` and
`Mestor/session-password-backup/v1\0`.

The client requires its authenticated account identifier and decrypts the
envelope under the same service, ownership key, format and suite, and
revision context used at enrollment. Format 1 implies the qualification
suite. Both revisions must be positive. The client derives the public
ownership key from the decrypted seed and compares it with the response.
The recovered ownership object keeps the seed in memory and can sign an
account change. The backup restores the ownership seed and corresponding
public key. Account ID and revisions identify the server record. Device
seeds, local preferences, mailbox configuration, contacts, message history,
and ratchet state have separate storage and recovery paths.
[Backup envelope](registration.md).

## Device replacement

The client protects the candidate seed locally before committing. It signs
the operation ID, account, expected generation and revisions, and candidate
key with the recovered ownership key. The ownership statement includes the
stable service identity. A second signature from the candidate binds that
exact authorized payload and the recovery token to the current TLS context.
The server requires both signatures and compares the generation and revisions
inside one transaction. The transaction revokes the old authorization,
inserts the next generation, advances the account revision, revokes all
outstanding sessions, and writes the operation receipt. A new login on the
candidate receives device scope.

## Password change

The active device signs BeginPassword and proves ownership before the
server evaluates the new password's OPRF request. The password basis contains
operation ID (16), account ID (16), device public key (32), current generation,
backup revision, and credential revision (each big-endian u64). The same basis
and token must appear at commit on that TLS channel. The exchange uses the
stable account ID and the normal frame and pending-state deadlines.

The client applies the enrollment password policy and verifies the OPAQUE
server pin. It encrypts the same ownership seed with a fresh data key and
the new OPAQUE export key. Both authenticated revisions advance by one.
At commit, both signatures cover the new upload and envelope. The server
rechecks the active device and old revisions, updates both records, advances
the account revision, revokes all sessions, and writes the receipt in one
transaction. The authorized device generation stays the same.

## Retries and limits

After a lost reply, resend the exact authorized change with a fresh
TLS-bound device signature. The original token hash and operation ID
select the receipt. Its digest includes the ownership signature and the
entire change. A matching receipt returns the historical result even after
the initiating session was revoked. A conflicting payload or expired
receipt fails. A fresh password commit without a receipt requires a new
BeginPassword exchange. Receipts expire after ten minutes with a cap of
256 per kind and bounded pruning.

Tests cover tampering, conflict and expiry, competing commits, lost replies,
failure after the first write, and a pending password change after its
device gets replaced. Both mutations preserve the ownership public key.
An authenticated backup can still be rolled back together with matching
credentials and metadata. Independent trusted revision history would be
needed to detect that case.

The TLS cases run in the server's `registration` integration binary.
Windows passed 91 default and 117 qualification tests. Ubuntu on WSL2
passed 64 default and 85 qualification tests and linked the default release
server. Clippy passed on both hosts. The authentication adapter with device
storage also passed Clippy on Android ARM64 and x86-64.

## Lost-password recovery proof

The remaining recovery-key path will use a client-generated 32-byte random
secret. HKDF-SHA256 will derive independent wrapping and Ed25519 signing
keys with distinct purpose labels and the stable service and account IDs.
The server will store a public verification key and a versioned wrapped
backup. A fresh verified TLS challenge will bind the account, current
revisions, candidate device, and a one-use server nonce. The client will
prove possession of the recovery signing key before OPRF evaluation and
prove ownership of the decrypted backup at commit. Commit will rotate
the OPAQUE record, backup, and device together, then invalidate the used
recovery verifier and old sessions. This route still needs implementation
and failure tests. CAPTCHA and operator registration grants confer
enrollment eligibility only.
