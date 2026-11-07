# A2 native application qualification — 2026-11-06

The opt-in debug Slint probe runs Arti and verified TLS inside the native Windows
UI / Android NativeActivity process. This extends the earlier shell-process and
[Linux server](a2-linux-server.md) evidence. Account/message operations remain
unavailable. **A2's last task group remains open.**

## Environment and observations

Windows 11 Pro x64, build 10.0.26300, Rust 1.98.1. Android Pixel_8 x86-64 AVD,
actual API 37, compile/target SDK 35, minimum 26, NDK 27.0.12077973, JDK 17.
Both Android ABIs compile/link; physical ARM64 has not run. The destination is
the unprivileged Ubuntu/WSL2 Linux TLS server through its Linux C Tor sidecar.
The client uses no Tor daemon/Orbot dependency.

| Scenario | Windows native app | Android NativeActivity |
| --- | --- | --- |
| Provisioned onion/CA, Hello and correlated Ping | Pass, 1/1 | Pass, 1/1 |
| Native input changes its label with worker enabled | Observed | Observed |
| Force-stop/relaunch, existing private Tor state/cache | Pass, 1/1 in new process | Pass, 1/1 in new process |
| Wrong CA, same onion/port, trusted QA revision 2 | `certificate-rejected`, zero successes | Same |
| Original revision 1 after accepting 2, data preserved | `setup-failed`, zero Tor instances/attempts | Same, `install -r` |
| Correct CA, trusted revision 3, existing stored state | Pass, 1/1 | Pass, 1/1 |
| HOME/background then foreground | Not applicable | generation 2 → paused 3 → connected 4; same Tor instance, successes 1 → 2 |
| Network loss | Not run in native app | Airplane mode + Wi-Fi/data disabled, no routes; generation 5 fails `connect`, successes stay 2 |
| Network restored then background/foreground | Not run in native app | generation 7 connects, successes 3, Tor instances 1 |
| Background during pending connection, separate revision-3 run | Unverified | offline connecting 3 → paused 4; counters stay 2 attempts/1 success after network returns while paused; foreground 5 succeeds at 3/2 |
| Windows sleep/wake; Android Doze, low-memory, physical ARM64 | Unverified | Unverified |

Counters reset on process restart. [The native ledger](../../build/native-network-validation.json)
records snapshots, source/artifact hashes and check scope. Raw evidence is ignored
under `.validation/a2-native/` and `.validation/a2-native-*.log`.

![Android native probe after verified connection](evidence/a2-native-android.png)

Windows UI automation observed the native screen, connected state, persistence and
`Native input received.` Subsequent inputs reported `window bounds changed; call
get_window_state before using this window`; recovery reported `user input was
detected in this window; call get_window_state before continuing`. Input automation
was stopped. Later Windows cache/CA/revision controls launched owned QA processes
and read their bounded status records. They do not qualify manual Pause/Resume,
Windows power events or graceful close. Owned Windows processes were force-stopped
between runs; Android Activity transitions were real SDK HOME/start events.

## Reproduction

Start the Linux host with the [existing controller/runbook](a2-linux-server.md).
Provision only its public record. In a Windows x64 developer shell:

```powershell
$env:MESTOR_QA_TRUST_RECORD = (Resolve-Path '<trusted-public-record.json>').Path
cargo run -p mestor-platform-probe --features network-qualification --locked
cargo test --workspace --features mestor-platform-probe/network-qualification --locked
cargo clippy --workspace --all-targets --features mestor-platform-probe/network-qualification --locked -- -D warnings
$env:JAVA_HOME = Join-Path $env:ProgramFiles 'Java/jdk-17'
.\tools\validation\build-android.ps1 -NetworkQualification -TrustRecord '<trusted-public-record.json>'
adb -s '<emulator>' install -r apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk
adb -s '<emulator>' shell am force-stop org.mestor.probe
adb -s '<emulator>' shell am start -W -n org.mestor.probe/android.app.NativeActivity
adb -s '<emulator>' shell run-as org.mestor.probe cat files/mestor-network-qa/native-status.json
adb -s '<emulator>' shell input keyevent KEYCODE_HOME
```

Use the same `am start` for Resume. It can return before the first frame; wait for
the current status and inspect the new screen. On a dedicated emulator, record
initial connectivity, enable `cmd connectivity airplane-mode enable`, disable
`svc wifi` / `svc data`, verify `ip route` is empty, then Check onion. Restore the
recorded settings and background/foreground. Do not disrupt host connectivity.

For the wrong-CA control, explicitly build a trusted QA record with the same
onion/port, an unrelated valid CA and a higher revision. Require the typed
`certificate-rejected`; a generic timeout/connect failure is inconclusive. Reinstall
the original lower revision without deleting app data to test pre-Arti rejection.
Restore the correct CA at a still higher trusted revision, update/restart the Linux
server with matching public metadata, and rebuild/reinstall. No network-provided
CA is accepted to repair the control.

The default build without the feature remains the original local probe. The build
script rejects release profile before embedding (negative control exit 101 with
the intended debug-only message); Rust also rejects non-debug-assertion builds.
Test roots/cache persist intentionally. Cleanup restores emulator connectivity,
stops owned processes/emulator and stops the Linux test host.

## Verification and limits

Windows passes **69 default / 73 feature tests**, formatting and denied-warning
Clippy. Four added tests cover latest-intent/cancellation races, terminal Stop/
paused retry, persisted revision downgrade/conflict rejection, and a paused worker's
bounded startup/shutdown with one Tor instance and zero connection attempts. Android feature
Clippy and native builds pass for both ABIs. Final APK debug signature, 16-KiB ZIP
alignment and ELF LOAD-segment alignment pass. These are debug qualification builds.

Cargo.lock changes four local dependency edges; no new version/source is added.
The raw audit retains three selected findings (RSA vulnerability, paste and
pin-utils maintenance), zero license/source errors, and no ignores. The existing
three-target source/feature guard passes. Current audit lock SHA-256:
`8635FA6873897A194D3ADCB1A3B28AA6B69495B0479EF0AF32F179FD521A9E5B`.

The [adapter contract](../../architecture/embedded-tor.md) describes lifecycle and
trust-store limits. Arti Soft dormancy is a resource hint; shared bootstrap/relay
traffic may continue. Cancellation gates application requests, not all packets.
No target traffic/no-bypass capture was performed in this increment.

**A2 remains 3/4 task groups complete:** native Windows loss/power resume, full
target traffic/no-bypass inspection, physical ARM64 and production trust update/
rollback remain unqualified. Android Doze/low-memory/notifications and durable
account/message sync belong to R1/A9/M4. External VPS capacity/hardening, A5,
advisory and distribution holds remain open.

The follow-up Windows run covers manual pause, an onion service outage and recovery
in the same process, normal close, socket sampling and simulated power notifications.
[Windows lifecycle evidence](a2-windows-lifecycle.md).
