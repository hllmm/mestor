# Linux TLS shell deployment and recovery

The default release-profile Linux server can host the TLS shell and
initialize the SQLite schema. For account and messaging service, build the
opt-in release profile and install the drop-in described below. Use the
[private onion test runbook](onion-test-deployment.md) for the separate debug
qualification deployment.

## Install the shell under systemd

Build on the intended Linux distribution with the pinned Rust toolchain,
the workspace lockfile and its C compiler. Retain the prior verified binary
and record the new build's revision and SHA-256 before installation.

```sh
cargo build --release --locked -p mestor-server --bin mestor-server
sha256sum target/release/mestor-server
```

Create a dedicated system account and group named `mestor` with no
interactive shell. Install the binary as root with mode 0755 at
`/usr/local/bin/mestor-server`. Provision `/etc/mestor` as
`root:mestor` with mode 0750. Install the trusted public service record
as `service.json` and its CA-issued Ed25519 leaf as `leaf.der`.
Install the matching `leaf-key.der` as `root:mestor` with mode 0640.
The operator keeps the CA signing key separately offline. The systemd
unit creates `/var/lib/mestor` as the private writable state directory.
Tor uses its distribution's separate service user and the loopback
forwarding configuration from the test runbook.

```sh
sudo install -m 0644 deployment/systemd/mestor.service /etc/systemd/system/mestor.service
sudo install -m 0644 deployment/systemd/journald@mestor.conf /etc/systemd/journald@mestor.conf
sudo systemd-analyze verify /etc/systemd/system/mestor.service
sudo systemctl daemon-reload
sudo systemctl start mestor.service
sudo ss -ltnp '( sport = :9847 )'
sudo journalctl --namespace=mestor -u mestor.service -n 30
```

Require a listener only on `127.0.0.1:9847`, verify the service UID,
then run an authenticated onion Hello/Ping from a trusted client before
enabling the unit for boot. The unit sends SIGINT for the server's
graceful shutdown path. The namespaced journal example uses 32 MiB
of persistent storage and a seven-day retention policy. Keep notice-level
Tor logging and aggregate server status. Omit account identifiers, grants,
capabilities, key material, request bodies, and packet captures from
shared operational reports. [systemd service execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
and [journal configuration](https://www.freedesktop.org/software/systemd/man/255/journald.conf.html).

## Storage budget and backup

Put `/var/lib/mestor` on a dedicated limited filesystem or apply an
enforced project quota to it. Keep backups on separate operator-controlled
storage. Account for the SQLite database, WAL and shared-memory sidecars,
journal, and staging space. Check the backing mount and free space with
`findmnt -T /var/lib/mestor` and `df -h /var/lib/mestor`, and check
quota usage with the backing filesystem's quota tool. Rehearse a limit
on a disposable instance before enforcing it on the service.

The application mailbox byte budget covers queued ciphertext. Size it
separately from filesystem usage, which includes records, indexes, WAL
and allocated free pages. The current snapshot command accepts at most
64 MiB of SQLite pages and has a five-second copy budget. Set the
database usage alert below that limit and leave space for writes and
snapshots. Treat `BackupTooLarge`, `Busy`, or `BackupTimeout` as a
failed backup and retain the last verified snapshot. Monitor the main
database and WAL even after old ciphertext is acknowledged or expires.

The server migrates supported older schemas at startup. Take a verified
pre-upgrade snapshot before starting a newer binary. Use a private
operator-provisioned backup directory on the backup volume, writable
by `mestor`, and choose a fresh absolute path for each snapshot.

```sh
sudo -u mestor /usr/local/bin/mestor-server backup \
  /var/lib/mestor/accounts.sqlite /mnt/mestor-backups/accounts-2026-11-09.sqlite
sudo -u mestor sqlite3 -readonly /mnt/mestor-backups/accounts-2026-11-09.sqlite \
  'PRAGMA integrity_check; PRAGMA foreign_key_check; PRAGMA application_id; PRAGMA user_version;'
```

Require `ok` from the integrity check, zero foreign-key rows, the Mestor
application ID `1297306706`, and the expected schema version. The online
snapshot includes committed WAL data. Record its SHA-256, schema, binary
revision and UTC time. Encrypt and copy the verified snapshot to the
operator's backup location. [SQLite Online Backup API](https://www.sqlite.org/backup.html).

Back up Tor's entire `HiddenServiceDir` separately as an encrypted
operator archive, preserving owner and permissions. Keep the hostname
and v3 Ed25519 key pair together. Store the TLS leaf and key with their
public trust revision. Keep these operator secrets out of source control
and client packages. Restore the onion directory on an isolated test
host, check mode 0700 and the Tor service owner, and confirm the derived
hostname matches the trusted public record before switching the active
host. Run only one active publisher for that onion identity during a
cutover. [Tor onion service setup](https://community.torproject.org/onion-services/setup/).

## Upgrade or restore

1. Verify the new binary hash and rehearse migration on a copy of the
   verified snapshot with the intended binary. Record the schema and
   check integrity before and after startup.
2. Stop the active unit for the upgrade. Retain the previous binary and
   take the final pre-upgrade snapshot with the writer stopped.
3. Install the new binary, start it and check the journal, loopback
   listener, schema and authenticated onion exchange before resuming
   normal access.
4. To restore, stop the unit and preserve the current database, WAL,
   SHM and rollback journal together in a private quarantine directory.
   Stage the verified snapshot in the state directory with owner
   `mestor:mestor` and mode 0600, then rename it into place on the same
   filesystem. Use a matching binary for the snapshot schema and start
   with the restored filename and a fresh sidecar namespace.
5. Verify the state and onion exchange before reopening the service.
   An older account snapshot can restore superseded credentials,
   device grants and queued ciphertext while omitting later changes.
   Reconcile those changes before reopening an account-enabled host.
   Preserve both database sets until the outcome is verified.

## Local rehearsal

Ubuntu WSL2 ran the release shell against a synthetic version-1 database.
Startup migrated it to version 8. A live snapshot captured a committed
WAL update, refused an existing output path, and reopened in a fresh
state directory with the snapshot's account revision intact. Integrity
and foreign-key checks passed. A file-level recovery drill restored the
disposable onion hostname and both keys byte-for-byte. The rehearsal
used local processes. Systemd parsed the unit in user-mode verification
with the locally built executable path substituted. Starting the
installed system unit and a VPS cutover remain open. Raw output is
under `.validation/r5-packages`.

## Release account service

Stage the official `sqlite-amalgamation-3540100.zip` from the
[SQLite download archive](https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip).
On the target Linux distribution, build with the pinned Rust toolchain,
Python 3, a C compiler and `ar`.

```sh
bash tools/validation/build-linux-release-accounts.sh /path/to/sqlite-amalgamation-3540100.zip build
```

The builder verifies the archive SHA3-256 and links SQLite 3.54.1
statically. The release account CLI refuses to run with a linked engine
older than 3.54.0, including for backup and registration grants. Preserve
the verified archive with the build inputs and record the resulting binary
hash. [SQLite advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).

From a private provisioning directory, run `mestor-server init-accounts`
with an absolute path to a new setup file. The command writes the private
record with mode `0600` and prints only the public OPAQUE pin. Supply that
pin in the approved public trust record. Install the private setup file as
`/etc/mestor/opaque.setup` readable only by the `mestor` service account.

Install the [release account drop-in](../../deployment/systemd/mestor.service.d/release-accounts.conf)
under `/etc/systemd/system/mestor.service.d/`. It starts `serve-accounts`
on loopback with the private setup, TLS files and a separate database
path. The server requires a matching OPAQUE pin before it opens the
database. On startup it binds the database to the onion endpoint and
OPAQUE key. An unbound database with existing accounts is rejected.
Back up the release setup and the bound database with the same onion and
TLS material. Use the existing restricted backup and restore procedure.

In WSL2, the SQLite 3.54.1 release build passed 78 tests with one ignored.
It opened a loopback listener, took a live snapshot and preserved the
service binding in the verified snapshot. An executable linked against
SQLite 3.53.2 refused the backup command. Evidence is under
`.validation/r5-release-sqlite/`.

Systemd verified the base unit and drop-in in user mode using the local
release binary path.

### Target ARM64 VPS rehearsal

On 2026-11-10, the cross-built release account server ran on Ubuntu
26.04.1 ARM64 with Tor 0.4.9.16 from the signed Tor Project repository.
Both processes shared a bounded, unprivileged transient systemd unit.
The Windows release client registered and signed into a synthetic
account over the authenticated onion service. A live SQLite snapshot
passed integrity and foreign-key checks and retained the service binding.
The restored database reopened with the same onion identity and trust
record. The Windows release client signed into the restored synthetic
account after an initial transport timeout. The account deletion
control was unavailable to Windows UI automation in this VPS run.
Cleanup released the loopback listener and removed the transient
service state. WireGuard was active during the rehearsal. The
production service installation and cutover remain open.
