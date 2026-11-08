# Exact directory and profile discovery

Directory requests use the private qualification TLS service. Hello is
followed by one request on a fresh verified channel. The server checks
session expiry, account state, credential revision, and current device
authorization before running a directory action. Recovery-scope sessions
receive the generic authentication rejection.

| Tag | Message | Payload in wire order |
| --- | --- | --- |
| `0150` | Directory request | device token (32), action, signature (64) |
| `8150` | Found | directory entry |
| `8151` | Own profile | directory entry, account revision (u64), discovery flag (u8) |

An action starts with selector 1 for Lookup, 2 for Own, or 3 for Update.
Lookup appends a canonical username. Own has no additional fields. Update
appends a 0 or 1 discovery flag, a positive expected revision (u64), and
a display name. A directory entry contains the account ID (16), username,
display name, and ownership public key (32). Usernames use the existing
3–32 ASCII lowercase letters, digits, and underscores rule. Display
names use an unsigned one-byte length and up to 128 UTF-8 bytes. Empty
display names are allowed. Control characters are rejected.

The device signs SHA-256 of `Mestor/directory/v1\0 || BoundContext ||
token_hash || action`. In the digest, the action uses the same selector
and fixed-width fields as the wire request, followed by the exact
username or display-name bytes without their length prefix.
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

The qualification service allows up to 16 signed directory actions per
account and 256 across the service in a 60-second window. Sessions from
the same account share its allowance. The quota check happens after
authentication and before directory reads or writes. The signed target
and the connection are verified before charging the quota.

TLS tests exercise opt-in discovery, generic hidden and missing
responses, canonical matching, Unicode display names, revision
conflicts, recovery-scope rejection, cross-channel proof replay,
modified action rejection, and quota sharing.

Windows passed 92 default and 124 qualification tests. Ubuntu on WSL2
passed 65 default and 91 qualification tests and linked the default
release server. The registration artifact test uses a separate process
to isolate its tracing subscriber. Clippy passed on both hosts and the
Android authentication adapter for ARM64 and x86-64.
