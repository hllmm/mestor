# A3 account database — 2026-11-07

The account schema migrates an empty SQLite file at server startup. A dedicated
worker serializes transactions and rejects excess work immediately. The Linux
release executable starts with the schema, exchanges TLS Hello/Ping and publishes
a readable backup while the server is running.

| Storage | Contract |
| --- | --- |
| Accounts and usernames | Stable 16-byte account IDs. Canonical handles match the 3–32 character ASCII wire format. Active handles and retired tombstones share one primary key. Retire a handle before deleting its owner. |
| Credentials, public identities and identity backups | Separate bounded records with suite or format fields. A deferred foreign key requires the encrypted backup to reference the current credential revision at commit. Update both revisions in the same transaction. |
| Device authorizations and sessions | One unrevoked device per account. Device sessions reference its generation. Recovery sessions carry a provisional public device key. The account layer must check current credential revision, authorization, expiry and channel proof on use. |
| CAPTCHA and registration authorizations | Bounded challenge state, attempt count, token hash and expiry. A composite key matches challenge, operation and context. Operator grants have their own source. A4/A5 own solving and atomic grant consumption. |
| Operation receipts | Unique per scope hash and operation ID. Store a request digest and bounded result metadata. A5 and later operations own retry validation and expiry cleanup. |

The migration writes application ID `MSTR` and schema version 1 in the same
transaction as the tables. Startup accepts that version and rejects a nonempty
foreign database or an unsupported version. SQLite validates the storage
relationships. The account layer owns cryptographic verification, generation
advancement, authorization decisions and exact record encoding.

## Worker and crash behavior

The worker owns one SQLite connection. The executable uses 32 waiting slots
plus one running job. The library accepts capacities from 1 through 256.
Admission uses `try_reserve`, and an exhausted queue returns `Busy` immediately.
SQLite has a 250 ms busy timeout for lock contention. A cancelled queued request
is skipped when reached. A running transaction finishes even if the reply is
lost, so later callers need operation receipts before offering safe retries.

The worker opens an immediate transaction, commits on success and rolls back
on error, including failed deferred constraints at commit. Pass bounded,
server-owned SQL closures that leave transaction control to the worker.
Shutdown closes admission and joins the worker after admitted work drains.

The connection enables foreign keys, disables trusted schema, uses WAL with
`synchronous=FULL` and requests an automatic checkpoint at 1,000 pages. FULL
requests a WAL sync at each commit. The checkpoint threshold does not cap disk
use when a reader pins an older snapshot. Tests killed the writing process with
a live transaction and reopened its WAL. They verified that the prior commit
survived and that both uncommitted changes disappeared. Power-cut durability
depends on the filesystem and storage honoring SQLite sync requests.
[SQLite WAL](https://sqlite.org/wal.html) and [synchronous modes](https://sqlite.org/pragma.html#pragma_synchronous).

## Startup and backups

Use an absolute local path under an operator-owned private directory. Prepare
the Linux directory with mode 0700 and run the server with umask 077 as its
unprivileged service user. The database, WAL, shared-memory file and backups all
contain account storage data and belong under the same access policy. Set
`--database` to enable this storage in the TLS shell.

```sh
umask 077
mestor-server --service-trust trust.json --tls-cert-der leaf.der \
  --tls-key-der leaf-key.der --database /srv/mestor/private/accounts.sqlite

mestor-server backup /srv/mestor/private/accounts.sqlite \
  /srv/mestor/private/backups/accounts-001.sqlite
```

The operator command opens the source read-only and pins a committed read snapshot
across the size check and copy. It accepts up to 64 MiB of logical database pages,
copies at most 64 pages per step and checks a five-second copy budget between steps.
Busy or locked results abort. OS I/O can exceed the copy budget within a step or
flush. The command stages the copy in the output directory, closes SQLite, flushes
the file and publishes it without replacing an existing path. Use a fresh name
with no SQLite sidecars. A killed backup can leave a staging file, and the output
directory entry has no separate power-loss sync. [SQLite online backup API](https://sqlite.org/c3ref/backup_finish.html).

Verify the snapshot before restoring. Start from a fresh private filename so
older WAL or rollback-journal files cannot be associated with the copy. Account
restore policy and session invalidation belong to the later account operations.

## Executed checks

- Windows workspace tests passed with 79 default and 84 with the native QA
  feature. Formatting and both Clippy lanes passed.
- Ubuntu 26.04.1 on WSL2 passed 55 selected server, protocol and service-channel
  tests, Clippy and a native release link with Rust 1.98.1 and GCC 15.2.0.
- Ten database tests cover migration, unsupported schemas, canonical name races
  and retirement, device and CAPTCHA references, rollback at eight write points
  and at commit, queue saturation and cancellation, SQLite lock contention,
  process death, live multi-step backup and the size ceiling.
- The Linux release smoke test starts the TLS server with `--database`, checks
  Hello/Ping with its trusted private CA, runs `backup` while the server is live,
  opens the copy with `quick_check=ok`, and verifies clean SIGINT exit.
- The normal Linux server graph audit has zero advisory, license and source errors.
  The full workspace retains three selected advisory errors. The reviewed boundary
  check passes with the existing pinned package versions.

Run `cargo test -p mestor-server --locked --test database` for the focused suite
and `bash tools/validation/linux-server.sh` for native Linux verification. Raw
Windows and smoke logs are under ignored `.validation/a3-database/`. The Linux
build script writes its report under `~/.cache/mestor-validation/`.

Release ELF SHA-256
`321D265F5435FA08C7D005524DBFB6BC881F8824EB83B4436476E39301AFF939`.
Lock SHA-256
`464477B1B8CE9802A123ACBE318B5B7C3620F7CFAC4299C5849029B1C6D0FAFA`.
