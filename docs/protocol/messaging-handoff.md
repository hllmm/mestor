# Healthy-device conversation handoff

This procedure transfers the current conversation store between two
cooperating devices on the built-in mailbox. Start by signing in on the
destination with the account password. Copy its destination transfer code
to the source. In the source account settings, open **Transfer conversations**,
paste the code, and enter a new absolute file path. The source pauses its
conversations and saves an encrypted file. Move that file to the destination
and choose **Import and transfer conversations**. Sign in again after the
service confirms the replacement.

The current native qualification UI accepts absolute paths accessible to
the app. Android uses the app-accessible filesystem in the qualification
setup. The archive limit is 32 MiB of SQLite data plus fixed overhead.
A larger source store remains active when the preflight limit check fails.

## Archive and local state

The transfer code is hex for a 177-byte offer. It contains the account
ID (16), transfer operation ID (16), source authorization generation
(big-endian u64), destination device signing key (32), destination
X25519 public key in Signal encoding (33), expiry (big-endian u64), and
account-owner signature (64). The owner signs a domain-separated hash
bound to the verified service and all preceding fields. The destination
derives the encryption key separately from its protected device storage key.

The source records the offer in SQLite and blocks writes to conversation
tables in the same transaction. It copies the frozen database through
SQLite's backup API, preserving the Signal state, protected history,
contact permissions, pending ciphertext, inbox deduplication markers,
and acknowledgments. The archive header contains `MHT\x01`, the offer,
the source's owner-signed messaging certificate, a fresh ephemeral X25519
public key (33), and a nonce (12). The protected body contains the store
data key and the SQLite snapshot. X25519 and HKDF-SHA256 derive the
AES-256-GCM key. The header is authenticated as associated data. The
source Signal identity signs the hash of the header and encrypted body.

The destination checks the signed offer, source certificate and archive
signature before opening the SQLite copy. It checks the destination key,
authenticates the body, and wraps the inherited data key under its own
protected device key. It removes the source's fetch and ACK secrets, saves
the operation and archive digest, and durably installs the staged database
without overwriting an existing store. An identical install can resume
after restart.

## Commit and interruption

The source authorizes the operation, destination device signing key, and
archive SHA-256 digest through a signed device session. The authorization
lasts up to 24 hours. The destination submits the same operation and digest
after the database install, using the password-authenticated recovery
session and ownership proof. The service commits only against the prepared,
unexpired source generation. The signed digest is also part of its
idempotent replacement receipt.

The commit retires the old authorization and sessions, revokes the old
fetch and ACK grants, and associates the unchanged Signal certificate,
contact submission grants, and prekey state with the new authorization
generation. The Signal address and the mailbox queue stay stable, including
already issued prekey claims. The new device installs fresh fetch and ACK
secrets. Before the client opens the restored conversation store, a current
device session must verify that the server's active generation records the
same operation and archive digest.

An interrupted source export stays frozen and reuses the exact locally
saved archive when available. The active source can cancel the authorization
before resuming local writes. The destination can retry a durably installed
archive or discard it after the service cancels the matching operation.
If the commit reply is lost, retrying with a fresh channel proof can retrieve
the receipt. A fresh sign-in also confirms the new device authorization
and validates the staged archive. A failed server transaction leaves the
source authorization and mailbox state intact.

The procedure assumes the healthy source cooperates. A party that previously
copied its local plaintext, ratchet state, or remote bearer grants could
retain that material. Account revocation fences the source's authenticated
service session and owner mailbox access. Lost or compromised devices use
fresh Signal identity recovery with the separate resend policy.
[Lost-device messaging recovery](messaging-recovery.md).
