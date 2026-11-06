# A2 transport execution evidence — 2026-11-06

Historical first-increment commands/results below used plaintext only inside Tor.
The current client/server require the [TLS service-channel configuration](a2-service-channel.md);
the raw Arti dial API and old three-argument probe command are no longer available.

## Scope

The first `mestor-embedded-tor` increment uses embedded Arti 0.48.0 to reach a real
v3 onion hosted by a local C Tor sidecar and forwarded to the A1 loopback shell.
Clients have no external-Tor dependency. The sidecar and client use separate state
directories. Only synthetic Hello/Ping frames are exchanged; account operations
remain unavailable. The adapter/trust limits are in [the boundary document](../../architecture/embedded-tor.md).

Windows runtime is a native console qualification harness. Android runtime is a
native x86_64 **adb-shell process**, not Slint/NativeActivity, an APK, Android Keystore,
or physical ARM64. Android app sandbox/startup/lifecycle acceptance remains open.
No Linux VPS was provided or used; [the Linux runbook](../../operations/onion-test-deployment.md)
and torrc are reviewable deployment inputs, not executed Linux evidence.

## Tools and host

- Rust 1.98.1; reviewed Arti/client features and Rustls Ring provider unchanged.
- Windows x64 MSVC/LLVM build environment from [the environment ledger](../../build/environment.md).
- C Tor 0.4.9.15 (`4d8efff53a86670b`), official Windows x64 expert bundle 16.0.
- Existing Pixel_8 AVD, x86_64, API 37, boot completed; started headless for this run.
- Android NDK 27.0.12077973, minimum native API 26; native harness linked with 16-KiB
  maximum page size. Both Android target checks pass; ARM64 was not runtime tested.

The sidecar bundle's SHA-256 matches the [official checksum file](https://dist.torproject.org/torbrowser/16.0/sha256sums-signed-build.txt):
`2EE123E9167318A3742778FF704E75F01D4780F05A14522D451FE011011077C4`.
GnuPG returned exit 0 and `GOODSIG`/`VALIDSIG` for signing subkey
`022DA248432D2A0E0F54E65E316C1FACD62D07D9`, primary key
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`, matching the
[Tor Project's documented signing fingerprint](https://support.torproject.org/tor-browser/getting-started/verifying-tor-browser/).
The key was obtained through WKD in an isolated QA keyring. GnuPG also printed an
untrusted-owner warning and an expired historical-key notification; it did not
report an invalid signature. The package is an ignored, test-host-only tool and is
not included in an application distribution. Importing its public key returned a
gpg-agent startup warning; the subsequent detached-signature verification succeeded.

## Executed checks

| Check | Observed result |
| --- | --- |
| Adapter offline tests | 10 pass on Windows: canonical/bounded identities, 56 checksum/version mutations, non-onion rejection, redaction, path policy, persistent marker, ACL rejection/inheritance, shared Arti/attempt ceiling |
| Full workspace tests | 54 tests pass, including the previous 44 protocol/server/crypto/storage fixtures |
| Formatting and Clippy | Pass; all workspace targets, denied Clippy warnings |
| Android arm64 and x64 | `cargo ndk ... check --all-targets --locked --offline` passes |
| Reviewed source/features | Boundary check passes for Windows and both Android targets |
| Raw full-workspace audit | Still fails for the same 3 selected findings; license/source errors 0; no ignores added |
| Focused Linux server graph | Advisory/license/source check passes when both client/probe workspace packages are explicitly excluded; Linux runtime remains untested |
| Sidecar | Bootstrap reached 100%; SOCKS/control/relay listeners disabled in dedicated test configuration |
| Windows cold state | Bootstrap 12,016 ms; two Hello/Ping streams pass; total 59,982 ms |
| Windows process restart/cache reuse | Same private root, two Hello/Ping streams pass; bootstrap 7,319 ms; total 18,350 ms |
| Windows final-code check | Existing private subtree accepted; two streams pass; bootstrap 3,729 ms; total 11,798 ms |
| Windows unhosted synthetic identity | Exit 1 with `Connect` after bootstrap; no successful Hello/Ping; exact transport failure timing is not an identity-MITM proof |
| Windows unavailable loopback backend | Sidecar still running, application shell stopped; bootstrap 3,531 ms; exit 1 with `Connect`; no Hello/Ping fallback |
| Android initial shell run | Bootstrap 9,649 ms; onion connect reached the 60-second deadline and failed; no payload success claimed |
| Android original-cache reopening | Fails `StoragePermissions`; cache lock was 0666 under the shell's permissive mask; no automatic ACL/mode repair or relaxed checker |
| Android fresh private-mask run | `umask 077`; bootstrap 8,405 ms; two Hello/Ping streams pass; total 14,773 ms |
| Android process restart/cache reuse | Same private-mask root; two streams pass; bootstrap 3,425 ms; total 10,557 ms |
| Android unhosted synthetic identity | Same private-mask cache; bootstrap 3,534 ms; exit 1 with `Connect`; no successful Hello/Ping |

The live identity test is limited: the synthetic v3 identity is not hosted by the
test sidecar, so the attempt fails. It is not an adversarial relay/handshake test or
proof of the still-unimplemented OPAQUE/service-key channel binding. Invalid checksum,
encoding, URL/IP/subdomain and size inputs are rejected before any Arti connection.

The Android creation-policy finding is a startup requirement, not a reason to disable
permissions checks. Its first cache remains available under the ignored test device
directory. The successful run uses a separate root; no original data was deleted or
silently chmodded. The library does not change the process-wide umask after threads
start. Verify the real Android app process's policy before native integration is accepted.

## Reproduction

Run the following from the worktree with the documented MSVC/LLVM environment:

```powershell
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo fmt --all --check
./tools/validation/check-dependency-boundaries.ps1
./tools/validation/audit-dependencies.ps1 # expected nonzero: open advisories
cargo build -p mestor-embedded-tor --example onion_probe --locked --offline
cargo run -p mestor-embedded-tor --example onion_probe --locked -- `
    '<absolute-private-root>' '<trusted-v3-onion>' 9847
```

Use the [server/onion setup runbook](../../operations/onion-test-deployment.md).
The Windows test sidecar uses the same three listener-off settings and forwarding
mapping as the Linux sample, with absolute ignored Windows state/service paths and
notice stdout logs. The application shell uses a 15-second frame deadline. During
verification it is run from an ignored executable copy: Windows prevents Cargo
from replacing a running executable in `target/debug`.

Android target checks and the x64 runtime harness:

```powershell
$env:ANDROID_NDK_HOME = "$env:LOCALAPPDATA/Android/Sdk/ndk/27.0.12077973"
$env:NDK_HOME = $env:ANDROID_NDK_HOME
cargo ndk -t arm64-v8a -t x86_64 --platform 26 check `
    -p mestor-embedded-tor --all-targets --locked --offline
$env:RUSTFLAGS = '-C link-arg=-Wl,-z,max-page-size=16384'
cargo ndk -t x86_64 --platform 26 build -p mestor-embedded-tor `
    --example onion_probe --locked --offline
adb -s emulator-5554 shell mkdir -p /data/local/tmp/mestor-a2-20261106
adb -s emulator-5554 shell chmod 700 /data/local/tmp/mestor-a2-20261106
adb -s emulator-5554 push target/x86_64-linux-android/debug/examples/onion_probe `
    /data/local/tmp/mestor-a2-20261106/onion_probe
adb -s emulator-5554 shell chmod 700 /data/local/tmp/mestor-a2-20261106/onion_probe
adb -s emulator-5554 shell 'umask 077; exec /data/local/tmp/mestor-a2-20261106/onion_probe /data/local/tmp/mestor-a2-20261106/tor-private-umask <trusted-v3-onion> 9847'
```

Replace the placeholder with a separately trusted validated v3 address. Do not send
literal angle-bracket placeholders to the Android shell: shell redirection syntax
has meaning. Run a second time with the identical root to test process restart/cache
reuse. Check every native command's exit code. No private service keys, guard files,
unredacted upstream errors or hostname are committed as evidence.

Raw logs live under ignored `.validation/a2-network/`, build/test logs under
`.validation/a2-*.log`, and dependency reports under `.validation/dependencies/`.
The original Android permission failure, both successful target exchanges, and
negative identity result are retained separately. This evidence is observational,
not a latency benchmark or service-level commitment.
The task-started sidecar, application shell and headless AVD were stopped after
qualification; their generated state/cache artifacts were retained.

## Remaining A2 acceptance

- Trusted native service configuration, OPAQUE-key provisioning, reviewed authenticated
  channel binding, key rotation and recovery contract.
- Actual Windows/Android application integration; startup crypto-provider coordination,
  Android private app path/creation mask, bounded established streams and lifecycle work.
- Android unavailable-backend coverage, app suspend/resume, actual network
  loss/recovery, and physical ARM64 runtime.
- Adversarial intended-service tests and explicit application-level no-fallback
  network observations. The adapter currently exposes only its fixed onion destination;
  this is source/API evidence, not a packet-capture result.
- Executed Linux onion deployment, resource measurements and the existing advisory,
  native-notice, corresponding-source and distribution holds.
