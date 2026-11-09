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

## Lost-password reset

The active device opens the ownership backup after an explicit OPAQUE
login for account changes. The client generates a random 32-byte recovery
code and derives independent wrapping and Ed25519 signing keys. HKDF-SHA256
uses salt `Mestor/recovery-key/v1\0` and info consisting of the purpose
`wrap\0` or `sign\0`, the stable service identity, and the account ID.
The user retains the code, account ID, and intended service record.

The client uses ChaCha20-Poly1305 to wrap the ownership seed. Format 1
contains the version (1 byte), random nonce (12), encrypted seed (32), and
tag (16). Associated data is `Mestor/recovery-envelope/v1\0`, the stable
service identity, account ID, credential revision (u64), and ownership
public key. The device and ownership keys both sign the install request.
SQLite stores the public verifier, its domain-separated SHA-256 locator,
and the envelope. One key is active per account. Repeating the exact
install succeeds. A different install conflicts while that key is active.

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0140` | Install | device token (32), account ID (16), credential revision (u64), verifier (32), recovery envelope (61), ownership and device signatures (64 each) |
| `8140` | Installed | empty |
| `0141` | Open | account ID (16), locator (32), candidate public key (32) |
| `8141` | Challenge | random nonce (32), ownership key (32), generation, backup revision, credential revision (u64 each), recovery envelope (61) |
| `0142` | Begin | password basis, OPAQUE registration request, ownership, candidate, and recovery signatures (64 each) |
| `8137` | PasswordPrepared | OPAQUE registration response |
| `0143` | Commit | same wire fields as CommitPassword, with the challenge nonce in place of the session token |
| `8143` | Reset | committed generation (u64) |

Open requires the locator derived from the installed verifier. A missing,
incorrect, or consumed code receives the same generic rejection. The
challenge is retained on the same verified TLS connection for up to
30 seconds, subject to the normal frame timeout. The candidate and
recovery signatures bind the nonce, TLS context, account, expected
revisions, candidate key, and OPAQUE request. Ownership proof demonstrates
that the client decrypted the recovery envelope. The server validates
all three signatures and checks that the key is current before evaluating
the OPRF request. The client verifies the OPAQUE pin before sending the
upload.

Commit uses distinct reset signatures over the replacement OPAQUE upload
and new password-wrapped backup. In one transaction the server checks the
expected revisions, replaces the device generation, writes the new OPAQUE
record and password backup, removes the recovery verifier, revokes sessions,
and writes the result receipt. A current-password change also invalidates
the recovery verifier. A device change alone preserves it. Lost replies
use the same commit and a fresh candidate signature over the new TLS
context. A verified matching receipt can return the committed generation
after the verifier has been removed. CAPTCHA and operator grants only
authorize new enrollment.

Database schema version 2 added the recovery table. The account
maintenance, mailbox, prekey, messaging certificate, and handoff migrations
take older databases to version 8. [Schema and backup compatibility](directory.md#deletion-and-retention).
[Lost-device messaging recovery](messaging-recovery.md) uses a separate local store
and has its own history limits.
The client vault can remove a confirmed
retired device slot and retry that removal safely. The new slot remains
available. Removing a file leaves existing storage and backup copies
subject to their platform retention behavior.

The reset tests cover missing and wrong codes, a tampered proof, a proof
replayed on another TLS connection, competing commits, a failed receipt
write, and recovery of a lost final reply. The valid reset retains the same
ownership public key and rejects the old password, sessions, and code.
Windows also verified retired-slot removal with DPAPI. Windows passed 92
default and 122 qualification tests. Ubuntu on WSL2 passed 65 default and
89 qualification tests and linked the default release server. Clippy passed
on both hosts and the Android authentication adapter for ARM64 and x86-64.

### Native account screens

On the active device, open **Set up a recovery code** in Account settings
and enter the current password. Save the account ID and displayed code
with the trusted service details, then activate the code. The code is
available for explicit clipboard copy while this form is open. The app
clears the draft when the form closes or the account locks.

On the sign-in screen, choose **Reset password with a recovery code**.
Enter the saved account ID, code and new password. A successful reset
activates the current device and returns to sign-in. Conversation history
uses the separate messaging recovery flow.

Before sending Reset Commit, the native client protects the new device
seed in the platform vault and journals its public key in `pending_resets`.
The existing slot stays mapped until a receipt confirms the reset. A lost
reply triggers one receipt attempt on a fresh verified connection. After
a process interruption, a device-scoped sign-in with the pending key can
confirm the reset and update the slot mapping. A prior local slot can
still be used if the pending key receives recovery scope. The code and
password are absent from the slot journal.

The Android API 35 x86-64 emulator passed the `recovery-reset` mode of
`org.mestor.probe/.AccountAccessibilityQualification` against the isolated
Linux onion host. It generated and activated a code, rejected a wrong
code, completed a reset, rejected the old password and the used code,
then signed in with the new password and checked the original account ID.
The generated and entered code fields were redacted from the Android
accessibility values. The test deleted its synthetic account.

Windows passed the 22 account qualification tests and the three server
recovery integration tests. Both Android ABIs built and the debug APK
passed signature and 16 KiB ZIP alignment checks. The test APK SHA-256 is
`82B250D4C8CCDD0E7EC030659BA7B20486FA49B72637848F97455EEAB4D169EF`.
Physical-device and Windows UI runs remain separate. Logs are under
`.validation/native-account-reset/`.
