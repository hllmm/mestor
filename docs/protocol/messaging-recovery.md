# Lost-device messaging recovery

Account replacement revokes the old device authorization and restores access to
the same account and ownership key. On the replacement device, open Chat and
unlock setup with the account password. Setup creates a fresh Signal identity
and private prekeys, installs built-in mailbox access, and publishes the
certificate for the current device generation. It retries the same publication
if the response is lost.

The directory certificate contains the stable account ID (16 bytes), Ed25519
ownership public key (32), device generation (big-endian u64), serialized Signal
identity public key (33), and owner signature (64). The owner signs
SHA-256 of the existing M2 messaging identity domain, 64-byte verified service
identity, account ID, generation, and Signal key. Directory selectors 8 and 9
publish and read this certificate.

In the contact's conversation, choose **Check for a device change**. The client
compares the result with the account ID and ownership key already pinned in
that conversation. It requires a strictly newer generation and a changed
Signal key. A successful change retires the old session, invitation state,
submission grant, and pending ciphertext in one transaction. The fingerprint
needs verification again. Both devices exchange fresh invitation links and
accept a new contact request before text sending resumes.

## Resend from a retained copy

After the new contact request succeeds, the sender can choose **Resend to
replacement device** on an eligible outgoing message. Eligibility requires a
protected local body, an unexpired original retry window, and no authenticated
delivery confirmation. The window ends at the earlier of seven days after
the original creation time and the original mailbox expiry when available.
The sender's privacy toggle controls availability replies and manual resends.
Turning it off cancels locally queued text and positive replies. An attempt
already recorded for the generation stays recorded, and ordinary chat history
follows local deletion.

The client re-encrypts the text in the new Signal session. The encrypted
`MSV\x01` body carries the original logical message ID in the usual text
header, followed by the recipient generation (8 bytes), attempt ID (16),
expiry (8), and UTF-8 text. The mailbox submission uses the attempt ID and
original creation time. Restart and transport retries reuse the committed
attempt ID and ciphertext. The recipient verifies the generation and expiry
and deduplicates against the stable logical ID, including a locally erased
message marker when present. Authenticated delivery receipts still refer to
the logical message ID.

## Check for earlier messages

After contact permission is re-established, the replacement device can choose
**Check for earlier messages** in that conversation. The encrypted
`MSQ\x01` body uses the usual account-bound header with a request ID in the
message-ID field. Its payload is a selector (one byte), the requester's
certified device generation (big-endian u64), and the expiry (big-endian u64).
Selector 0 requests a check. Selectors 1 and 2 report that at least one
eligible retained copy exists or that none is available for recovery.
Replies echo the request ID, generation, and deadline. The contact uses the
existing Signal session and reports the result as of the check. A reply
shares no message IDs, count, or body. An eligible copy can still be deleted
or expire before the sender chooses to resend it.

A check has the seven-day retry window. The same conversation reuses its
current request ID and exact ciphertext while the check is active. A contact
processes at most one active request, with an additional five-minute minimum
between distinct accepted requests if a peer supplies an earlier deadline.
The requester shows a waiting state until the contact replies or the check
expires. A disconnected contact, a client that does not understand the
request, and a delayed mailbox all leave the request waiting.

The recipient validates contact permission, the peer's pinned Signal
identity, and the claimed generation. A response updates only the matching
local request. Processing a query, queueing its reply, recording the
delivery, and advancing Signal state commit before the mailbox ACK. The
mailbox carries these packets in the same queue as text and receipts.

## Limits

The replacement device starts with an empty local chat store. Each contact
must check the published change and re-establish permission. A retained copy
must be queued manually by that contact. Once queued, mailbox delivery can
proceed asynchronously. Delivered, deleted, expired, and otherwise
unavailable copies have no resend action.

This path uses the built-in mailbox. A healthy-device transfer of the
protected conversation store, including history, pending work, and Signal
state, remains a separate qualification requirement. Account replacement
currently removes the old mailbox grants and published prekeys. Signal
session addresses and local record protection also bind to the device
generation. Continuity requires an explicit transfer and authorization
transition across those boundaries.
