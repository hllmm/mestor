# Private OPAQUE registration

The loopback TLS test harness enables synthetic enrollment with the debug-only
`registration-qualification` feature. Normal server startup keeps account
operations unavailable. The harness generates a fresh in-memory server setup and
requires its public key to match the trusted service record at startup. Use
synthetic credentials and a disposable database. [Dependency decision](../architecture/adrs/0001-platform-dependencies.md).

## Exchange

Start with Hello over the verified TLS 1.3 service channel. The client acquires a
scoped CAPTCHA or operator grant and uses one enrollment exchange per TLS
connection. Values in the table are in wire order. `scope` contains the 16-byte
operation ID followed by the 32-byte nonce. Username and OPAQUE lengths follow
the framing contract. [Grant issuance](registration-challenge.md), [framing](framing.md), [TLS binding](service-channel.md).

| Tag | Message | Payload |
| --- | --- | --- |
| `0120` | Begin | scope, grant (32), canonical username, channel confirmation (32), OPAQUE request |
| `8120` | Prepared | account ID (16), channel confirmation (32), OPAQUE response |
| `0121` | Finish | account ID (16), OPAQUE upload, Ed25519 ownership key (32), Ed25519 device key (32), ownership signature (64), backup (121) |
| `0122` | Receipt | scope, channel confirmation (32), request digest (32) |
| `8121` | Committed | account ID (16) |

Channel confirmation is SHA-256 of
`Mestor/registration-channel/v1\0 || BoundContext`. Registration uses the
confirmation and retained server connection state. OPAQUE AKE context applies
to the later login exchange. The server checks the channel and grant before
evaluating the OPRF. It generates a random nonzero 16-byte account ID for the OPRF
credential identifier and OPAQUE client identity. This identifier persists
through username changes. The OPAQUE server identity defaults to its static
public key. The client verifies that key against its service pin before
exposing the upload or using the export key. [RFC 9807 registration](https://www.rfc-editor.org/rfc/rfc9807.html#section-5.2).

The pending Finish is valid only on that connection for up to 30 seconds and is
also subject to the normal frame timeout. A different request during the
pending exchange terminates it. A registration error, successful commit, or
receipt response closes the connection. Wire usernames use the strict
lowercase grammar. The qualification harness reserves `admin`,
`administrator`, `mestor`, `root`, `support`, and `system`. SQLite
enforces uniqueness including existing retired names.

## Qualification profile and backup

Credential suite ID 1 selects the pinned `opaque-ke` revision
`027abbc91115baa38b70ad3af7f5a22f072f978b`, Ristretto255 OPRF, and
TripleDH over Ristretto255 with SHA-512. The client uses Argon2id v19 with
19,456 KiB, two iterations, and one lane. This is a test profile awaiting
measurement on the minimum supported physical Android device. Newly
registered passwords use exact UTF-8 bytes with a minimum of 12 Unicode
scalar values and a maximum of 1,024 bytes. The client applies these limits
without trimming, normalization, or composition rules. Login and credential
replacement must preserve byte encoding. The A6 debug login uses one response
shape for existing and missing handles. [Login and session contract](login.md).

The client generates distinct Ed25519 ownership and device seeds locally.
The ownership key signs `Mestor/initial-device/v1\0 || account_id || 1u64be ||
device_public_key`. The server verifies that signature and stores it as the
public identity record. Only the ownership seed goes in the portable backup.
Backup format 1 encodes one version byte followed by two 60-byte
ChaCha20-Poly1305 records. Each record contains a 12-byte nonce, 32 bytes of
ciphertext, and a 16-byte tag. The first wraps a random data key. The second
uses the data key to encrypt the ownership seed. Each nonce is random.

Both records authenticate the same associated data. In order it contains
`Mestor/identity-backup/v1\0`, the 62-byte onion hostname, the big-endian
virtual port (u16), the account ID, the ownership public key, the backup
revision (u64be), and the credential revision (u64be). Both revisions start at
1. HKDF-SHA256 derives the wrapping key from the OPAQUE export key with salt
`Mestor/identity-backup-wrap/v1\0` and that associated data as info. Keeping
the service identity stable across TLS connections allows a later verified
OPAQUE login to unwrap the same backup. Platform-protected device persistence
is part of A6.

## Commit and receipt

The bounded SQLite writer rechecks grant validity and consumes it in the same
immediate transaction that inserts the account, username, OPAQUE credential,
public identity, encrypted backup, first device authorization, and receipt.
Grant failures, name conflicts, and bad enrollment material return
`RegistrationRejected` (20). Resource contention can return `Busy` (19).

The request digest is SHA-256 over the following concatenation in order.

1. `Mestor/registration-commit/v1\0`
2. Scope commitment (32) and grant bytes (32)
3. Canonical username (u8 length and bytes)
4. The exact Finish payload in wire order

After losing a Finish response, the client retains its exact request digest
and queries the receipt on a fresh verified channel for the same service and
OPAQUE pin. The query uses that connection's confirmation. A committed digest
returns the same account ID. A changed payload, unknown receipt, or expired
receipt returns the generic rejection. If a disconnect races the transaction,
the client can repeat the read within a bounded retry window. Receipts last
600 seconds and can outlive the grant. There are at most 256 registration
receipts, with up to 32 expired rows pruned per commit.

## Qualification evidence

The TLS integration tests use both grant routes. They cover grant expiry and
scope, name validation, concurrent same-name and same-grant attempts,
cross-connection replay, device signature validation, eight SQL write
failures, and a deferred foreign-key failure at commit. A client closes before
reading the Finish response and resolves the commit through the receipt API.
The canary test inspects enrollment frames, TLS transport
bytes, captured tracing events, and the SQLite database and WAL. The artifacts
are temporary and contain only synthetic test data. The adapter tests verify
that a subsequent synthetic OPAQUE login recovers the ownership seed and that
service, account, and backup tampering prevents decryption.

The 2026-11-09 password-contract tests enrolled and authenticated with an
exact 1,024-byte UTF-8 password containing leading and trailing spaces,
a decomposed `a` plus combining diaeresis, and an emoji. They rejected
trimmed, composed, and same-length altered variants. Password rotation and
lost-password reset also rejected trimmed or normalized variants. Legacy
login retains its nonempty-password rule rather than applying the new
12-scalar enrollment minimum, while enforcing the same 1,024-byte ceiling.
The focused WSL2 rerun passed 82 tests and denied-warning Clippy; the opt-in
KSF and load fixtures remained ignored. It uses the commands in
`.validation/a5-password-contract/linux.sh`; output is in `qoder-linux.log`
in that directory.

Three release-mode, single-CPU host runs measured 30 Argon2id samples each.
They recorded p50 latencies of 18.529–20.336 ms, p95 latencies of
23.285–26.548 ms, and maximum process RSS of 22,924–23,180 KiB. An ARM64
Android release test executable also linked successfully. These are host
and build observations only: no physical Android timing was collected, so
they do not accept the KSF profile for the minimum device. Raw output is in
`.validation/a5-password-contract/ksf-linux-final.log` and
`ksf-android-final.log`.

An Android Studio API 35 x86-64 emulator also ran the release-optimized
authentication test binary with one guest CPU (`taskset 1`). The same
Argon2id profile ran three times, each with a first sample and 30 measured
samples. The account app was stopped during these runs.

| Run | First (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Peak process RSS (KiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 50.019 | 24.266 | 61.054 | 83.569 | 23,888 |
| 2 | 23.036 | 20.510 | 21.552 | 21.778 | 23,764 |
| 3 | 22.444 | 20.637 | 24.808 | 29.284 | 23,764 |

Build with `cargo ndk -t x86_64 --platform 26 test -p mestor-authentication --release --lib --no-run --offline --locked`.
Push the resulting test executable to the guest and run
`adb shell taskset 1 /data/local/tmp/mestor-studio-ksf-x86 qualification_ksf_measurement --ignored --nocapture --test-threads=1`.
The logs are in `.validation/android-studio-recheck/`. Physical ARM64
latency and peak memory remain open.

| Platform | Result |
| --- | --- |
| Windows | 90 default tests, 101 with registration and native network qualification, and Clippy for both configurations |
| Ubuntu 26.04.1 on WSL2 | 63 default tests, 72 with the registration adapter and service, and Clippy for both configurations |
| Linux release | Default server linked successfully. The release check rejected the qualification feature. |
| Android NDK 27, API 26 | Authentication adapter compile checks passed on `arm64-v8a` and `x86_64`. |

The reviewed dependency boundaries and both focused Linux graph checks passed.
The full workspace retains the three open RSA, `paste`, and `pin-utils`
findings. The new local crate reuses the existing pinned packages.
[Dependency audit ledger](../architecture/dependency-validation.json).

Release-optimized KSF latency and peak-memory measurements on the minimum
phone, protected local key storage, and production dependency and trust
review remain acceptance gates. [Measurement plan](../architecture/dependencies.md).
