# Text synchronization and delivery receipts

The synchronizer processes already committed text and receipt outboxes
against the built-in mailbox. The owner reader and ACK capabilities
are stored separately in one encrypted local record. Installing them
requires signed Manage operations. Accepted-contact submission
capabilities come from the contact store.

## Bounded cycles

The client reuses the verified TLS stream for bearer mailbox
operations. The client opens it through the embedded Tor connector.
A bearer operation commits the server-side stream to bearer mailbox
use. Signed management uses its own channel binding and a fresh
stream. The server rechecks the current capability and device
generation for every operation.

A cycle attempts up to 16 ACKs and 12 uploads and fetches at most two
pages. Per-peer uploads rotate across accepted contacts. A fetch
cursor advances across bounded pages and resets after a complete pass.
Malformed or unknown envelopes receive another opportunity after
the cursor resets. Only a locally committed delivery can enter the
pending ACK list. Expired ACK intents are retired after ciphertext
expiry.

Connection failures leave committed work in place. Canceling an
exchange drops the stream with its pending response. The next
attempt reconnects. A successful active cycle polls again after
250 milliseconds. Idle polling uses three seconds. Repeated
transient failures back off from one to 32 seconds. The caller
provides the worker's stop signal and opens both stores before
starting it.

## Delivery state

| State | Evidence |
| --- | --- |
| Sending | The exact ciphertext and stable submission ID are committed to the local outbox |
| Queued | The sender persisted the mailbox upload receipt |
| Delivered | The sender committed an authenticated E2EE receipt from the expected peer |
| Read | The sender committed an authenticated read receipt from the expected peer |
| Expired | The original retry window or confirmed mailbox retention elapsed before delivery evidence arrived |

On a new incoming message, the receiver commits history, the
ratchet, the pending mailbox ACK and the exact ciphertext for a
sender-facing delivery receipt in one transaction. The receipt
plaintext starts with `MSR\x01`, then the original logical message
ID, sender and recipient IDs (16 bytes each), and selector 1 for
delivered or 2 for read. It travels through the ordinary mailbox
and shares the conversation ratchet. Its own stable submission ID
supports exact upload retries. Receiving a receipt creates an ACK
without creating another sender-facing receipt.

Read receipts start off. An explicit read action can enqueue them
when enabled. Turning the setting off clears unsent read receipts.
State and preferences are restored from SQLite after restart.

## Qualification scope

The Windows and Linux tests exercise the synchronization worker
with real Signal sessions and injected mailbox faults. They cover
simultaneous sends, a four-day offline interval, quota rejection,
lost submit, fetch, ACK and receipt-upload responses, local restart,
and worker cancellation. A separate live TLS fixture verifies
stream reuse, extended pages, explicit reconnect, revocation on an
already open stream, and rejection of signed management on a
bearer stream.

The remaining M4 qualification includes the application screens,
invitation polling and the Android lifecycle connection. The
transport and SQLite tests cover these components separately from
the full Android and server-restart acceptance matrix.

The final Windows serial qualification passed 156 tests. The selected
Linux qualification passed 123 tests and the native release server
linked. Clippy passed on both hosts and for the Android arm64 and
x86_64 messaging and Tor libraries.
