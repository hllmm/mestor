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
The sender's privacy toggle controls manual resends. Turning it off cancels
locally queued recovery ciphertext. An attempt already recorded for the
generation stays recorded, and ordinary chat history follows local deletion.

The client re-encrypts the text in the new Signal session. The encrypted
`MSV\x01` body carries the original logical message ID in the usual text
header, followed by the recipient generation (8 bytes), attempt ID (16),
expiry (8), and UTF-8 text. The mailbox submission uses the attempt ID and
original creation time. Restart and transport retries reuse the committed
attempt ID and ciphertext. The recipient verifies the generation and expiry
and deduplicates against the stable logical ID, including a locally erased
message marker when present. Authenticated delivery receipts still refer to
the logical message ID.

## Limits

The replacement device starts with an empty local chat store. Each contact
must check the published change and re-establish permission. A retained copy
must be queued manually by that contact. Once queued, mailbox delivery can
proceed asynchronously. Delivered,
deleted, expired, and otherwise unavailable copies have no resend action.
The replacement screen explains that older messages depend on retained copies.
The sender can report unavailable or expired copies locally, but there is
currently no remote recovery request, no offline sender status, and no
authenticated negative result returned to the replacement device.

This path uses the built-in mailbox. A healthy-device transfer of the
protected conversation store, including history, pending work, and Signal
state, remains a separate qualification requirement.
