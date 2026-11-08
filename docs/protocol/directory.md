# Exact directory and profile discovery

Directory requests use the private qualification TLS service. Hello is
followed by one request on a fresh verified channel. The server checks
session expiry, account state, credential revision, and current device
authorization before running a directory action. A recovery-scope session
may cancel a handoff prepared for its own destination key.

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0150` | Directory request | device token (32), action, signature (64) |
| `8150` | Found | directory entry |
| `8151` | Own profile | directory entry, account revision (u64), discovery flag (u8) |
| `8152` | Mailbox preference | account revision (u64), provider |
| `8153` | Deleted | empty |
| `8154` | Messaging identity | owner-signed messaging certificate (153) |
| `8155` | Handoff prepared | expiry (u64) |
| `8156` | Handoff cancelled | empty |
| `8157` | Handoff active | empty |

An action starts with selector 1 for Lookup, 2 for Own, or 3 for Update.
Lookup appends a canonical username. Own has no additional fields. Update
appends a 0 or 1 discovery flag, a positive expected revision (u64), and
a display name. Selector 4 renames the account with an expected revision
and canonical username. Selector 5 reads the mailbox preference. Selector
6 updates it with an expected revision and provider. Selector 7 deletes
the account with an expected revision. A directory entry contains the
account ID (16), username, display name, and ownership public key (32).
Usernames use the existing
3–32 ASCII lowercase letters, digits, and underscores rule. Display
names use an unsigned one-byte length and up to 128 UTF-8 bytes. Empty
display names are allowed. Control characters are rejected.

The device signs SHA-256 of `Mestor/directory/v1\0 || BoundContext ||
token_hash || action`. In the digest, the action uses the same selector
and fixed-width fields as the wire request, followed by the exact
username or display-name bytes without their length prefix when present.
[Session proof rules](login.md).

Lookup matches one canonical username and returns entries for live,
discoverable accounts only. New accounts start hidden. Missing, hidden,
retired, and deleted targets receive DirectoryUnavailable (22). The lookup
surface offers exact matching. It exposes the ownership public key for
later contact verification. Login challenge privacy and timing analysis
remain separate.

Own reads the caller's profile whether it is hidden or discoverable.
Update compares the account revision and changes the display name and
discovery flag together. It returns the committed profile and its new
revision. A stale revision returns RevisionConflict (23). After a lost
update reply, Own retrieves the current profile.

## Messaging certificates

Selector 8 publishes a messaging certificate for the caller's current device
generation. The server checks the session, current generation, and ownership
signature. Repeating the same publication returns the certificate. Publishing a
different certificate for the same generation returns RevisionConflict (23).
Revoking the device removes the publication.

Selector 9 reads one current certificate by stable account ID (16) and the
known ownership public key (32). The lookup requires a signed device request
and works for hidden accounts. Missing, revoked, deleted, and root-mismatched
entries all return DirectoryUnavailable (22). Peers check the signature and
their local pins before adopting an update.
[Certificate format and recovery behavior](messaging-recovery.md).

## Healthy-device authorization

Selector 10 prepares a handoff with the operation ID (16), source
generation (u64), destination signing key (32), and archive digest (32).
Selector 11 cancels an operation by ID (16). A recovery session may cancel
only its own prepared destination operation. Selector 12 verifies the
operation (16) and digest (32) attached to the current authorized device.
[Transfer and commit behavior](messaging-handoff.md).

## Rename and mailbox preferences

Rename checks the revision, retires the current handle, claims the new
one, and advances the account revision in one SQLite transaction. The
stable account ID and ownership key carry over to the new handle. The
same active handle with the current revision returns the current profile.
Reserved, occupied, and retired handles return UsernameUnavailable (24).
The retired row keeps the handle and retirement time with the account
reference removed.

The built-in mailbox uses provider byte 0. Provider byte 1 carries a
62-byte lowercase v3 onion hostname and a positive big-endian port
(u16). The preference is readable by its owner and shares the account
revision with profile and rename operations. A change to built-in
removes the external preference row. The account service stores the
preference. Signed routes, provider trust and credentials, and live
mailbox migration belong to the provider phase.

## Deletion and retention

Delete requires a current device proof and the account revision. The
transaction clears the visible profile, marks the account deleted,
retires its handle, revokes the device and sessions, and removes the
recovery verifier. The deleted marker immediately fences login, lookup,
backup and recovery access, and old operation receipts, including
operations already waiting to finish.

An index over deleted accounts acts as the durable cleanup queue. The
qualification listener checks the oldest pending account once per
second. A transaction removes up to 32 session rows, 32 receipt rows,
and 32 device rows. Device deletion waits until the sessions are drained
to keep cascades bounded. The credential, ownership record, recovery
record, mailbox preference, and dependent identity backup are individually
bounded to one row per account. Once the dependents are gone, the worker
removes the account row. Failed batches roll back and retry from the
persistent marker. Retired handles stay reserved during alpha.

Schema version 3 added the preference table and cleanup index. Version
4 adds the built-in mailbox, versions 5 and 6 extend mailbox and prekey
storage, version 7 adds messaging certificates, and version 8 adds
device handoffs. Existing versions 1 through 7 migrate transactionally.
The offline backup command accepts versions 1 through 8.
Cleanup removes live rows. Older
backups and storage pages follow operator retention and platform storage
behavior. Restoring an older snapshot may restore earlier access and
account state.

## Quotas and evidence

The qualification service allows up to 16 signed directory actions per
account and 256 across the service in a 60-second window. Sessions from
the same account share its allowance. The quota check happens after
authentication and before directory reads or writes. The signed target
and the connection are verified before charging the quota.

TLS tests exercise opt-in discovery, generic hidden and missing
responses, canonical matching, Unicode display names, revision
conflicts, recovery-scope rejection, cross-channel proof replay,
modified action rejection, and quota sharing.

Maintenance tests cover competing rename claims, stable OPAQUE login
under the new handle, retired handles, mailbox revision checks, and
deleted-account access before cleanup. SQL fault tests verify that a failed
delete preserves access and that a failed cleanup batch rolls back. The
writer reopens a partially drained queue and completes cleanup without
removing unrelated accounts.

The 2026-11-08 run passed 93 default and 128 qualification tests on
Windows and 66 default and 95 qualification tests on Linux. Both
configurations passed Clippy on Windows and Linux. The native Linux
server release build linked successfully. The Android authentication
crate with device storage passed Clippy for arm64-v8a and x86_64 at
API 26.
