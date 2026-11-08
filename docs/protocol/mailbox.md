# Durable built-in mailbox

The private TLS qualification service accepts mailbox operations on
verified streams after Hello. Bearer requests can share a bounded stream.
Signed Manage requests use a fresh stream and consume its channel binding. Each account has one built-in mailbox
identified internally by its stable account ID. The mailbox stores
opaque ciphertext and the metadata needed for authorization, ordering,
deduplication and expiry. The default TLS shell returns
OperationUnavailable. The contact client controls acceptance, capability
distribution and encryption. [Contacts](contacts.md).

## Wire messages

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0160` | Manage | device session token (32), action, signature (64) |
| `0161` | Submit | capability (32), submission ID (16), client creation time (u64), envelope |
| `0162` | Fetch ordinary envelopes | capability (32), exclusive sequence cursor (u64) |
| `0163` | ACK | capability (32), sequence (u64), ciphertext digest (32) |
| `0164` | Fetch invitation envelopes | capability (32), exclusive sequence cursor (u64) |
| `0165` | Claim public prekey | submit capability (32), claim ID (16) |
| `8160` | Managed | empty |
| `8161` | Submitted | receipt |
| `8162` | Page | count (u8), more (u8, 0 or 1), then receipt and envelope for each item |
| `8163` | ACKed | empty |
| `8165` | ClaimedPrekey | public prekey bundle (1,771) |

Times are Unix seconds. A receipt contains a positive sequence (u64),
SHA-256 of the ciphertext (32), and positive expiry time (u64). An
envelope is a u32 length followed by 1 to 65,536 opaque bytes. A fetch
cursor of zero starts from the beginning. A nonempty page with
`more=1` continues from its last sequence. Page contents are ordered
by increasing sequence. The two fetch operations share owner
authorization and use separate cursors. ACK works in either queue.
Pages are live views of outstanding
ciphertext. A new synchronization pass starts at zero to revisit any
unacknowledged earlier items. The extended length prefix is used only
for oversized Submit and Page frames. [Framing](framing.md).

## Authorization

The owner generates an independent random 32-byte secret for each
capability and installs only
`SHA-256("Mestor/mailbox-capability/v1\0" || secret)`. The bearer
secret is presented over verified TLS and is never persisted by the
server. The device signs
`SHA-256("Mestor/mailbox-manage/v1\0" || BoundContext || session_token_hash || action)`
with its authorized device key. The transaction verifies that the
device session is current and binds new capabilities to its generation.

| Action selector | Action fields |
| --- | --- |
| 1 Install | scope selector, route ID (16) for scope 1 or 2, capability digest (32) |
| 2 Revoke | capability digest (32) |
| 3 Block | route ID (16) |
| 4 Publish prekey | client creation time (u64), public prekey bundle (1,771) |

[Prekey publication and claim](messaging.md#prekey-publication-and-claim).

Scope 1 allows invitation submission, scope 2 allows accepted-contact
submission, scope 3 allows owner fetch, and scope 4 allows owner ACK.
Each submit scope is bound to one opaque route ID within the mailbox.
The owner installs the appropriate scope after obtaining the applicable
permission in its contact workflow. The fetch and ACK secrets grant
independent permissions.

Every operation checks account liveness, scope and device generation
in the same transaction as its read or write. A block fences the route
and revokes its existing capabilities. Route metadata is reserved on
grant installation so the metadata quota cannot prevent blocking an
existing route. Lost-device replacement removes old-generation capabilities.
A healthy-device handoff carries the active peer submission grants to the new
generation and rotates the owner's fetch and ACK secrets. A block or replacement
leaves earlier committed ciphertext available to the authorized mailbox owner
until ACK or expiry. [Healthy-device transfer](messaging-handoff.md). Account deletion
invalidates access immediately and drains mailbox rows in bounded
batches.

## Quotas, retry and expiry

| Limit | Default |
| --- | --- |
| Ordinary envelope | 64 KiB |
| Invitation envelope | 16 KiB |
| Ordinary queue per mailbox | 1,000 items or 16 MiB of ciphertext |
| Invitation queue per mailbox | 20 items or 256 KiB of ciphertext |
| Global invitation ciphertext | 4 MiB |
| Global queued ciphertext | 1 GiB |
| Fetch | 50 items or 512 KiB of ciphertext per page |
| Ciphertext retention | 7 days from acceptance |
| Expiry worker | Up to 100 rows per transaction |

The first applicable limit wins. The CLI accepts lower qualification
budgets using
`--mailbox-limits envelope,items,mailbox-bytes,global-bytes,page-items,page-bytes,ttl-seconds,batch`.
The fetch byte budget stays at least 64 KiB so the owner can still
retrieve a previously accepted maximum-size envelope after lowering
limits. The global physical ciphertext limit applies to both queues.
Receipt metadata is capped at 4,096 ordinary rows and 256 invitation
rows per mailbox. At most 4,096 invitation receipts are retained
globally within the combined ceiling of 65,536 receipts. Capabilities and routes each have ceilings of 256
per mailbox and 65,536 globally. These are qualification limits.

The deduplication key is the mailbox, submission scope, route ID and
submission ID. An identical ciphertext retry returns its original
receipt even after ACK. A different ciphertext digest under that key
returns SubmissionConflict. The client keeps the same submission ID,
creation time and bytes when retrying and stops after seven days.
The server rejects timestamps seven or more days old or over five
minutes in the future. A duplicate also expires for retry seven days
after original acceptance. Receipt rows remain eligible for replay
checks and ACK retries until cleanup after 14 days from acceptance.
Retries never extend ciphertext expiry or receipt retention.

ACK must match the owner, sequence and digest. An exact repeat
returns ACKed while the receipt remains. Fetch does not remove
ciphertext. ACKed confirms mailbox removal and carries no assertion
of sender-facing delivery or read status.

Expired ciphertext disappears from fetch immediately. It may still
count against physical queue quotas until the bounded expiry worker
releases it. Schema version 5 backfills existing invitation bytes.
Queued ciphertext, invitation ciphertext and receipt totals are maintained
transactionally.
The offline backup utility still has its 64-MiB source size bound.
Storage pages and older snapshots follow the existing retention
behavior. [Database and backups](../build/a3-database.md).

| Code | Meaning |
| --- | --- |
| 25 MailboxUnavailable | Missing, expired or wrong-scope authorization, or an unmatched ACK |
| 26 MailboxQuota | An applicable storage or metadata bound was reached |
| 27 SubmissionConflict | The scoped ID already refers to different ciphertext |
| 28 SubmissionExpired | The retry timestamp or original acceptance is outside the retry window |

## Verification

TLS tests exercise scoped and revoked tokens, channel-proof replay,
quota races, exact retries and changed ciphertext, lost upload and ACK
replies across server and SQLite reopen, and wrong-item or cross-owner
ACKs. Tests send 64-KiB envelopes and read a 512-KiB page followed by
the remaining item. Block and replacement races check the committed
queue and reject stale capabilities on streams opened before the fence.
Expiry tests verify that fetch hides expired payloads before physical
cleanup and that retained receipts do not requeue them. Migration tests
upgrade backups from schema versions 1 through 5, including a v4
mailbox with invitations and ordinary ciphertext. The invitation
queue tests cover its separate fetch operation, saturation and retrieval
after server restart.

The 2026-11-08 run passed 99 default and 141 qualification tests on
Windows and 71 default and 108 qualification tests on Linux. Clippy
passed on both hosts and for both Android client ABIs. The native
Linux release server linked successfully.
