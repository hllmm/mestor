# First alpha acceptance matrix

The 2026-11-09 baseline records checks against private qualification
artifacts. Final acceptance remains open. Run the affected checks again
on the release candidate and record its commit, lockfile, package
hash, target, exact command or manual steps, expected and actual
result, and redacted evidence path. Keep the earlier rows for comparison.

## Build identities

| Evidence revision | Workspace Cargo.lock Git blob |
| --- | --- |
| `1433519`, `088a64a` | `3e33c690e11b9eea49e0e4bb0ce8265436142c8f` |
| `8c0cdfc`, `368585e`, `3e6c1a7`, `dcf26b4`, `854c160`, `2d71e72`, `7c821da`, `7ceb616`, `f40a08d`, `08b20f4` | `047d16345d19cdca3834ac2b1cbf84ff885c464e` |
| `7e1efb1`, `c74dbf1` | `047d16345d19cdca3834ac2b1cbf84ff885c464e` |

The private client packages were rebuilt from
`7c821dae41e349263af5f31e57f44a08d8cfdc1a` with Cargo.lock SHA-256
`4381bdfcafa7d72735544a7aeddb9d6c9ff3225390c0af773179987cf01dda81`.
The package manifest and SHA-256 file are under
`.validation/r5-packages/qualification-clean`.

## Acceptance checks

The numbers match the [brief traceability in the roadmap](../superpowers/plans/2026-11-06-mestor-implementation-roadmap.md#requirement-traceability).
Each evidence link includes the associated test or reproduction steps.

| Brief | Revision and lane | Expected check | Observed result and evidence |
| --- | --- | --- | --- |
| 1–4 | `7c821da` automated Ubuntu WSL2; `1433519` Windows manual and Android x86-64 API 37 emulator; `c74dbf1` Android x86-64 API 35 emulator | Require valid single-use registration authorization and unique canonical usernames | Host challenge, allocation, rollback and grant tests exercised. Windows used an operator grant. The API 35 offline qualification APK rendered the rotation puzzle, rejected a wrong answer and issued a grant for the correct answer. Low-resource hardware rendering remains open. [Native accounts](networking/a9-native-accounts.md), [challenge recheck](../protocol/registration-challenge.md#api-35-emulator-recheck) and [abuse checks](r3-abuse.md). |
| 5–7, 9 | `7c821da`, `7ceb616` automated WSL2; `1433519` Windows manual and Android emulator; `dcf26b4` artifact inspection | Correct password signs in, wrong password fails, exact search respects visibility, synthetic password stays out of inspected artifacts | Host login and directory checks exercised. `7ceb616` proved exact 1,024-byte UTF-8 handling across enrollment, login, change and reset. Canary checks covered the named TLS, storage and log artifacts. Full workflow packet attribution remains open. [Password contract](../protocol/registration.md), [native accounts](networking/a9-native-accounts.md) and [R2](r2-network-storage.md). |
| 8, 22 | `368585e`, `7c821da` automated host; `1433519` Windows and Android emulator | Preserve account identity during healthy handoff, fence the old device, detect substituted keys, recover within the lost-device policy | Native account handoff preserved ownership and rejected a corrupt backup. Host messaging fixtures exercised generation fencing and verified contact continuity. Native messaging handoff on installed release candidates remains open. [Native account handoff](networking/a9-native-accounts.md), [messaging handoff](../protocol/messaging-handoff.md) and [lost-device policy](../protocol/messaging-recovery.md). |
| 10–19 | `8c0cdfc` Windows automated live TLS fixture and Android emulator; `7c821da` automated WSL2 | Invite, accept or reject, send encrypted text, retain pending messages across restart, ACK once, and fence revoked routes | Signal, server restart, offline delivery, replay and block fixtures exercised. Android debug reopened its chat store and retained the privacy setting. End-to-end Windows to Android messaging on installed release artifacts remains open. [Native chat](m4-native-chat.md) and [R3](r3-abuse.md). |
| 20–21 | `dcf26b4` Windows and Linux artifact inspection; `08b20f4` Windows workspace rerun | Server artifacts contain ciphertext and exclude synthetic plaintext, private keys and tested bearer values | Captured exact ciphertext and scanned the named database, WAL, logs and protected client artifacts. The Windows recovery fixture passed with the accepted Npcap adapter state. [R2](r2-network-storage.md). |
| 23–24, 30 | `854c160`, `2d71e72`, `7c821da` automated WSL2 | Enforce retention, bounded admission, queues and quotas, and roll back full-disk writes | Quota, expiry, concurrency and `SQLITE_FULL` fixtures exercised. Local load used 25, 50 and 75 accounts. Target VPS load remains open. [Abuse checks](r3-abuse.md) and [R4](r4-resources.md). |
| 25 | `1433519` Windows manual; `7c821da` Windows package verification | Run the installed Windows client with embedded Tor | Earlier private client reached the onion service. The new debug ZIP contains the EXE and matches its manifest. Launch and reconnect checks for that package remain open. [Native accounts](networking/a9-native-accounts.md) and [packaging](../operations/r5-packaging.md). |
| 26 | Deferred | Linux client with embedded Tor | Deferred for the first alpha. Linux server deployment is a separate requirement. |
| 27, 29 | `3e6c1a7` Android x86-64 API 37 emulator; `7c821da` APK verification; Android x86-64 API 35 reconnect follow-up | Run with embedded Tor and recover from suspend, process reclaim and connectivity changes | Private emulator tests exercised Doze, airplane mode, Wi-Fi restoration, and permission granted and denied. The API 35 account app recovered automatically in the same process after the onion host restarted. Physical ARM64 and release APK runtime remain open. [Android lifecycle](r1-android-lifecycle.md), [reconnect evidence](r2-network-storage.md#android-reconnect-after-an-account-request) and [packaging](../operations/r5-packaging.md). |
| 28 | `f40a08d` Windows Npcap and Arti probe; `08b20f4` Windows headless outage recheck; `c74dbf1` Android x86-64 API 35 emulator | Attribute Tor traffic and verify no onion DNS or direct app fallback | Windows outage listeners on the actual service port accepted positive controls on IPv4 and IPv6 and saw zero outage accepts. Android guest DNS/TCP controls passed. Registration, login and exact search showed zero onion DNS questions and zero service-port SYNs; the previously unclassified SYNs resolve to Google platform services and loopback. Bidirectional synthetic text between two Android accounts also showed zero onion DNS questions and zero service-port SYNs in every stage. A third capture of the mutual invitation exchange and acceptance again showed zero onion DNS questions and zero service-port SYNs. A fourth capture of device replacement with recovery-scoped ownership-backup retrieval repeated the zero counts. A fifth run attributed the app UID's public TCP sockets to cached-consensus relays only and found no service-port socket. R2 evidence covers the captured build. A later API 35 UI run exercised native recovery-code reset. [R2](r2-network-storage.md) and [native reset](../protocol/recovery.md#native-account-screens). |
| Deployment and recovery | `7c821da` Windows build and signing-tool rehearsal, WSL2 local operations | Produce approved signed packages and restore a deployed non-root onion service | Debug packages and disposable APK signing verified. SQLite migrated from 1 to 8 and restored a WAL snapshot. Systemd syntax and copied onion key files checked. Release profiles, full notices and live VPS recovery remain open. [Linux operations](../operations/r5-linux-operations.md) and [packaging](../operations/r5-packaging.md). |

## Local release account rehearsal

The 2026-11-10 rehearsal used the release account changes on top of
`eea2310` and an isolated synthetic onion service. The checkout
`Cargo.lock` SHA-256 was
`d637ccc4faf790bd8107e9d02068b125ff678683d676b922b7b056d43a1e736f`.

| Lane | Check | Observed result and local evidence |
| --- | --- | --- |
| Ubuntu WSL2, automated | `cargo test -p mestor-server --release --features release-accounts --locked --bin mestor-server --test registration` | Two provisioning tests and 39 integration tests passed. One integration test was ignored. The binary refused implicit shell startup, and systemd user-mode verification accepted the base unit with the release drop-in. Logs are under `.validation/r5-release-accounts/`. |
| Windows x64, native UI | Build the release client with the synthetic record, wait for service verification, register using a fixture operator grant, sign in and delete the account | Passed after a Tor retry. The client created separate release state. Evidence is `.validation/r5-release-accounts/windows-smoke.json`. |
| Android, package and API 35 x86-64 emulator | Build with `build-android.ps1 -ReleaseAccounts`, inspect both packaged ABIs, sign with a disposable key, install and open the rotation challenge | The unsigned package contained both ABIs and no debug flag or test instrumentation. The emulator verified the onion service and displayed both puzzle images. Evidence is `.validation/r5-release-accounts/android-smoke.json`. |

The rehearsal uses disposable trust and a local test server. Repeat
acceptance on the signed release candidate with approved trust and
record the remaining physical-device and VPS results.

## Baseline commands

On Ubuntu WSL2 x86-64, with the pinned `protoc` environment from the
[build environment](../build/environment.md):

```sh
RUST_TEST_THREADS=1 cargo test --locked --offline \
  -p mestor-authentication -p mestor-contacts -p mestor-messaging -p mestor-protocol \
  -p mestor-service-channel -p mestor-server \
  --features mestor-authentication/device-storage,mestor-server/registration-qualification
cargo clippy --locked --offline --all-targets \
  -p mestor-authentication -p mestor-contacts -p mestor-messaging -p mestor-protocol \
  -p mestor-service-channel -p mestor-server \
  --features mestor-authentication/device-storage,mestor-server/registration-qualification \
  -- -D warnings
bash tools/validation/linux-server.sh
```

The Linux suite passed 132 tests and denied-warning Clippy. The opt-in
load fixture was skipped in this suite and has its own recorded runs.
The separate Linux shell lane passed 72 tests, Clippy, and release linking.

On Windows 11 Pro build 26300 in the x64 MSVC developer shell and
with the pinned JDK and Android SDK:

```powershell
tools/validation/package-qualification.ps1 -TrustRecord '<public QA record.json>' `
    -Output '.validation/r5-packages/qualification-clean'
$env:MESTOR_QA_TRUST_RECORD = (Resolve-Path '<public QA record.json>').Path
cargo test -p mestor-platform-probe --features messaging-qualification --lib --locked --offline
$tools = Join-Path $env:ANDROID_HOME 'build-tools/35.0.0'
& "$tools/aapt.exe" dump badging '.validation/r5-packages/qualification-clean/mestor-android-qualification.apk'
```

Verify the archive member, the APK ABI entries, and both artifact
hashes against `artifacts.json`. The script checks APK alignment and
signature before writing the manifest. The Android package identifies
`org.mestor.probe`, minimum API 26, target API 35, ARM64 and x86-64.
Six Windows library tests passed, including trust rollback, vault lock
and pause/resume state. Local packaging evidence is
`.validation/r5-packages/package-clean.log`. The Windows and Android
static checks are in `.validation/r6-acceptance/windows-lib.log` and
`.validation/r6-acceptance/android-apk.log`. Linux host results are in
`.validation/r6-acceptance/linux.log`.

At `08b20f4`, the Windows workspace rerun passed 168 tests with two
opt-in tests ignored. The accepted Npcap loopback adapter state was
in effect. This also reran the exact UTF-8 and recovery artifact
fixtures. Use the same public QA record in the developer shell.

```powershell
$env:MESTOR_QA_TRUST_RECORD = (Resolve-Path '<public QA record.json>').Path
$env:RUST_TEST_THREADS = '1'
cargo test --workspace --features mestor-platform-probe/messaging-qualification --locked --offline -j 2
```

The workspace log is `.validation/r6-recheck/windows.log`.

The vendored source at `7e1efb1` built the Windows x64 client and
the two Android ABIs using fresh Cargo target directories. Six
Windows library tests passed against the staged source. The Android
signature and alignment passed. The packaging entry point at
`c74dbf1` also produced both debug packages in offline mode.
These checks cover artifact generation. Installation and live
workflows on release candidates remain open.
[Offline commands, artifact hashes and evidence](../operations/r5-packaging.md#offline-rebuild-evidence).

At `7ab2d8f`, the default workspace suite and denied-warning Clippy
passed, and the workspace suite with
`mestor-platform-probe/messaging-qualification` passed. The
account-qualification probe suite passed all 22 tests. These are
QA-branch checks, not release-candidate acceptance.
