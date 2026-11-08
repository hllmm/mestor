# Invitations and contact trust

The contact client uses the pinned libsignal implementation for encrypted
invitation control messages. The mailbox treats them as opaque bytes and
keeps them in a separate bounded queue. Contact state is keyed by the
account's stable ID and stored in the client database.

## Peer identity and links

An identity certificate carries the account ID (16 bytes), Ed25519
ownership key (32), positive generation (u64), canonical libsignal
identity key (33), and Ed25519 signature (64). The ownership key signs
the SHA-256 digest of the following bytes in wire order.

```text
"Mestor/messaging-identity/v1\0" || service_id[64] ||
account_id[16] || generation[u64] || messaging_key[33]
```

Directory results can establish the expected account ID and ownership
key on first contact. The certified messaging key must also match the
prekey bundle before session setup. The client retains all three
identity fields and the generation. A refresh can update the username
when the identity matches. A replacement key or generation stops
automatic trust even if the ownership key authorized it. Device handoff
and explicit trust changes are covered by M5.

The shareable link uses `mestor://invite/v1/` and unpadded URL-safe
Base64. The body is the identity certificate, invitation route (16),
bearer secret (32), expiry (u64), and ownership signature (64).
The owner installs the secret's digest under invitation scope before
sharing the link. The signature covers the SHA-256 digest of these
bytes in wire order.

```text
"Mestor/invitation-link/v1\0" || service_id[64] ||
account_id[16] || generation[u64] || messaging_key[33] ||
invitation_route[16] || capability_digest[32] || expires_at[u64]
```

The link carries a bearer secret and can be used by anyone who obtains
it while it is valid. The client checks link expiry on import. The
mailbox capability is explicitly revoked by its owner and also ends
when its device generation ends. Links and invitations have a
maximum validity of seven days. All integers are big-endian.

The client can verify the 60-digit libsignal fingerprint or compare
the scannable bytes from the peer's QR code. Both bind the identities
to their service, account IDs, ownership keys, generations, and Signal
keys. A successful comparison persists verification. The symmetric
conversation ID uses the first 16 bytes of SHA-256 over
`"Mestor/contact-route/v1\0" || service_id || sorted_account_ids`.

## Encrypted control messages

The envelope starts with selector 1 for a libsignal Signal message
or 2 for a libsignal prekey message. The remaining bytes are libsignal's
serialized ciphertext. The plaintext begins with version 1, action
selector, request ID (16), sender account ID (16), recipient account
ID (16), and expiry (u64). Actions 1–3 then contain one capability (32).
The maximum envelope is 16 KiB.

| Selector | Action | Effect |
| --- | --- | --- |
| 1 | Request | Record a pending request and an invitation-scope capability for the reply |
| 2 | Accept | Accept the opposite-direction request and provide an installed ordinary-submit capability |
| 3 | Confirm | Complete the original request direction and provide the reciprocal ordinary-submit capability |
| 4 | Reject | Reject the opposite-direction request without installing a grant |
| 5 | Remove | End the accepted relationship and persist a route revocation |

Request, accept, confirm and reject for the same handshake share the
request ID and expiry. Remove uses a fresh event ID. Only the original
request initiator can confirm it. The responding client installs its
grant through signed mailbox management and records the successful
reply before sending Accept or Confirm. Both grants use the same
conversation route even if requests crossed. Request, accept, confirm
and reject travel through the invitation queue. The sender can share a
per-peer reply capability on the conversation route or use a signed
link to share an invitation route. Remove travels through the ordinary
queue using the accepted peer capability, so it can be sent after the
original invitation expires.

The client persists incoming and outgoing decisions and pins, limits
pending requests to one per peer and direction, and checks replay
digests before applying transitions. Exact repeats are idempotent and
conflicting repeats fail. A reject can be followed by a fresh request.
Removal and blocking are terminal. They discard the remote ordinary
submit capability, queue a route fence for signed mailbox management
and prevent delayed invitations from reopening the relationship. The
client keeps the fence pending until management returns success. A
shared invitation link may still accept traffic into the bounded
invitation queue until the owner revokes it. [Mailbox](mailbox.md).

Received bearer capabilities are encrypted in SQLite with AES-256-GCM
using a caller-supplied storage key, a random nonce and associated data
binding the service, local account, peer and record type. Reply
capabilities also bind the request ID. The database holds the
public identity certificate, relationship state and replay metadata.
The local storage key is supplied separately from the database.

The invitation API takes a verified peer certificate and a provisioned
libsignal bundle or session store. Qualification fixtures provision
these before exchange. Publication and retrieval of prekeys, atomic
session/inbox/outbox persistence, and restart-safe synchronization
are covered by M3 and M4. QR rendering and link handling in the
application UI are covered by M4.

## Qualification evidence

The 2026-11-08 private run used synthetic accounts and real libsignal
ciphertext. Client tests reopened the contact database before processing
an offline invitation and recovered a stored reply capability afterward.
They checked replay and tampering, accept and confirm, simultaneous
requests, rejection, removal, durable block intent, username rename,
and replacement-key rejection. Signal session and prekey stores were
provisioned in memory for these tests.

Separate TLS fixtures queued an invitation across a server and database
restart, checked independent invitation quotas, and exercised revocation
on old streams. A recovery fixture verified signatures produced using
ownership material decrypted from an actual encrypted backup.

Windows passed 103 default and 146 qualification tests. The selected
Linux suites passed 72 default server tests, 110 qualification tests and
three contact tests. Clippy passed on both hosts and the Linux server
linked in release mode.
Android arm64 and x86_64 passed cross-target Clippy checks.
