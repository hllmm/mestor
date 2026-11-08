# Durable encrypted text

The messaging store uses the pinned libsignal session implementation
with protected SQLite records. It shares the client database with the
contact store and checks the accepted contact and its current pin
inside each write transaction.

## Prekey publication and claim

A certified device provisions its local Signal key and registration ID
in the client store. Reserving a publication commits the private keys
and a stable publication ID before returning the public bundle. The
bundle has a reusable signed EC key and one-use EC and Kyber1024 keys.
A reservation retry returns the original creation time and public
bytes. On the first authenticated receive the one-use pair is consumed
in the same transaction as the message. A failed receive rolls back
the session update and both key removals.

The public bundle contains the one-use ID (u32), registration ID
(u32), one-use EC public key (33 bytes), signed EC public key (33),
signature (64), Kyber1024 public key (1,569) and signature (64). All
integers are big-endian. The signed EC ID and Signal device ID are
both 1. The one-use ID identifies both the EC and Kyber keys. The
receiver's expected certified identity supplies the verification key.
Libsignal verifies signatures during session establishment.

A current device publishes through mailbox Manage action 4. The
signed action carries the original Unix creation time (u64) and the
public bundle. The server keeps up to 128 bundles per device and
4,096 globally. Clients publish increasing key IDs. A byte-identical
retry of a retained bundle returns Managed without making a claimed
key available again. A generation fence removes the generation's
inventory and claims.

A peer claims a bundle using mailbox tag `0165`, an invitation or
contact submission capability (32) and a stable claim ID (16).
The transaction claims the oldest available bundle or returns the
same bundle on retry while the original claim remains valid. The
response uses `8165` and carries the public bundle. A blocked or
revoked route cannot claim or retry. Fetch and ACK capabilities
carry no claim permission.

The server expires publications seven days after their creation time.
The device retains unused private keys for up to three seven-day
windows plus the five-minute clock allowance, covering publication,
submission and queued delivery. The sender uses a new claim if the
previous claim is more than seven days old. The next reservation retires expired
keys. A per-generation watermark prevents expired publications from
becoming available again. [Mailbox authorization](mailbox.md).

## Send and receive

Text envelopes carry `MSE\x01`, the 16-byte opaque conversation
route, and the libsignal message type and ciphertext. The route lets
the synchronization worker choose the expected contact. It is the
same route known to the mailbox through its capability. The
authenticated body carries `MST\x01`, the logical message ID,
sender and recipient account IDs (16 bytes each), and 1 to 16,384
bytes of UTF-8. The receiver checks the expected contact and both
account IDs before committing.

The sender transaction advances the ratchet, writes protected history
and commits the stable submission ID, original creation time and
exact ciphertext to the outbox. The sender can read pending work
after commit. Retrying the same message ID and text reuses the
committed entry. An exact successful server upload receipt removes
the ciphertext from the pending list and keeps history. The worker
uses the original timestamp for the mailbox retry window.

The receiver verifies the mailbox ciphertext digest. The transaction
then advances the ratchet, consumes any one-use prekeys, writes the
protected history, and records the deduplication entry and pending
ACK. An exact replay recovers the ACK without touching the ratchet
or adding another history entry. A conflicting sequence or logical
message is rejected. A locally confirmed ACK is mailbox removal
state. Sender-facing delivery state uses separate authenticated receipts.
[Synchronization and receipts](synchronization.md).

## Local protection

AES-256-GCM protects the private identity, signed and one-use
prekeys, serialized sessions and message bodies with a caller-held
storage key. Each record uses a fresh nonce. Associated data binds
the service, account, generation, record kind and record locator.
The key is supplied separately from the database. SQLite receives
encrypted records and ciphertext, so ordinary journal and WAL
writes carry those encrypted values. Metadata such as relationship
state, IDs, timestamps, key counts, sequence numbers and ciphertext
lengths remains observable. An unlocked client handles plaintext
and can read its protected database.

Mailbox items remain capped at 64 KiB. The implementation uses
libsignal's pinned limits for forward jumps and retained skipped
message keys, with an additional 2 MiB ceiling on stored session
records. Polling, network backoff, expiry presentation and mobile
process lifecycle are handled by the synchronization work in M4.

## Qualification evidence

The process-exit fixture runs the real client store in a subprocess.
It terminates before the outbox insert, before incoming history and ACK
inserts, and before recording upload and ACK receipts. It also terminates
after each corresponding commit. Reopening checks ratchet rollback,
prekey availability, exact retransmission bytes, protected history,
one history entry, and replayable ACK state. The fixture supplies
synthetic mailbox receipts and checks database artifacts for plaintext
and private-key canaries.

A separate TLS fixture races two claims against one published prekey,
then restarts the server and verifies an exact claim retry. It checks
that publishing an already claimed key leaves it claimed, that
expired inventory cannot be republished under an old ID, and that
revoking the capability fences claims and retries. Client fixtures
also cover crossed initiations, out-of-order delivery after reopening,
tampering and prekey exhaustion.

The 2026-11-08 run passed 107 Windows default tests, 151 Windows
qualification tests, and 118 selected Linux qualification tests.
Clippy passed on Windows and Linux and for the Android arm64 and
x86_64 messaging libraries.
