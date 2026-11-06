# Mestor native platform probe

Validation date: 2026-11-06. Worktree: `.worktrees/mestor-platform-validation`, branch `mestor-platform-validation`.

The shared Rust/Slint probe builds for Windows x64, Android arm64, and Android x64, including the remediated OPAQUE source pinned to `027abbc91115baa38b70ad3af7f5a22f072f978b`. The debug APK runs on the existing Pixel_8 x64 emulator. It displays a SQLite/Postcard write-close-reopen result and accepts native touch input. Synthetic host-only OPAQUE and Signal tests are separate from the app, which contains no account, authentication, messaging, or live Tor workflow.

## Results

| Check | Actual result |
| --- | --- |
| Windows native window/input/error path | Prior Task 5 evidence retained under `.validation/task5-*`; not rerun as a UI test in this continuation |
| Windows `cargo fmt --all --check` | Pass |
| Windows Clippy, `--all-targets --locked -- -D warnings` | Pass including the Signal SQLite fixtures |
| Windows `cargo test -p mestor-platform-probe --locked` | Pass: 14 integration tests (6 OPAQUE, 7 Signal, 1 persistence); zero unit/doc tests |
| Remediated OPAQUE upstream `--lib` suite | Pass: 84 tests with `--locked --no-default-features --features ristretto255,argon2,std` |
| Signal upstream `--test session` suite | Pass: 28 tests, 2 upstream-ignored slow cases; see [Signal evidence](signal-candidate.md) |
| Android arm64 native build | Pass, NDK 27.0.12077973, minimum API 26 |
| Android x64 native build | Pass with the same configuration |
| Gradle debug APK | Pass, both native ABIs packaged |
| APK manifest | `org.mestor.probe`, version 0.1.0, minSdk 26, target/compileSdk 35, exported NativeActivity |
| APK signature / ZIP alignment | `apksigner verify` and `zipalign -c -P 16 4` pass |
| Native ELF inspection | Correct AArch64 / x86-64 machine types; every LOAD segment has `0x4000` alignment |
| Emulator | Pixel_8 AVD; actual x86_64 ABI, API 37, boot completed |
| Emulator startup | Cold-start NativeActivity returns `Status: ok`; native screen observed |
| Emulator touch input | Button changes the label to `Native input received.` |
| Emulator force-stop/relaunch | Screen returns with `SQLite/Postcard reopen check passed.`; input label resets as expected |
| Synthetic SQLite file | 8,192 bytes before/after restart, matching SHA-256; the probe rewrites its fixed synthetic record each launch |
| Physical arm64 runtime | **Unverified**: no physical device attached |
| Dependency audit | **Open**: selected-target check has one vulnerability and two maintenance findings; full-lockfile check still flags an additional inactive old `crypto-bigint` path. License/source checks have zero errors. |

The current APK is at `apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk` (ignored build output). SHA-256: `F24DDC378F8BE193AF0C7516B91C7E29081C05806CECA685A40F1296187AEA42`. It is a locally debug-signed validation artifact, not a distributable messenger release. Both ABI libraries, APK signature/alignment, and emulator launch were rechecked after the dependency migration; the OPAQUE acceptance flows run only on the Windows host.

That Android artifact/runtime evidence is from commit `873e52d`. The subsequent host-only Signal fixtures do not change runtime library code or normal dependency versions; the APK was not rebuilt for that test-only work. The host binary is now `mestor-platform-probe-ui` to avoid a Windows PDB collision with the native library. Run it with `cargo run -p mestor-platform-probe --locked`.

## Reproduce the Android build

Use PowerShell 7 in an x64 Visual Studio developer environment, with LLVM and `protoc` on PATH. Install the versions listed in [environment.md](environment.md), including `cargo-ndk 4.1.2`, JDK 17, SDK platform/build-tools 35, and NDK 27.0.12077973. From this worktree root:

```powershell
$env:JAVA_HOME = Join-Path $env:ProgramFiles 'Java/jdk-17'
.\tools\validation\build-android.ps1
```

The script validates JDK 17, temporarily selects the pinned NDK in both NDK environment variables, supplies SDK-35 Java stubs, and builds **both** ABI libraries before invoking the checksum-pinned Gradle 8.9 wrapper. It restores the environment even on failure. Native and Gradle failures stop packaging; Gradle also rejects missing ABI libraries. Calling Gradle directly can still package stale existing libraries, so the script is the supported build entry point.

The first native attempt exposed an incorrect planned flag: cargo-ndk 4.1.2 uses `--platform` (uppercase `-P`), while lowercase `-p` selects a Cargo package. The next attempt exposed Slint's use of `ANDROID_PLATFORM=26` to find Java stubs. Providing `ANDROID_JAR` from SDK 35 separates the Java compile SDK from the native minimum API. Neither problem required changing pinned dependencies.

## Runtime evidence

The shared screen adds Slint's `safe-area-insets` to its padding, keeping content clear of Android system bars. An explicit light Android theme keeps system-bar icons readable against the probe's light background. Both were checked on the final emulator screen.

![Final Android probe after touch input](evidence/android-probe-input.png)

Screenshots were captured from the emulator using `adb exec-out screencap -p` and inspected directly. Raw build/launch/ELF/log evidence remains under ignored `.validation/`, including `android-build-final.log`, `android-final-launch.log`, `android-final-restart.log`, `android-final-logcat.txt`, and `android-elf-*.txt`. The captured final process log had no `FATAL EXCEPTION`, Rust panic, or missing native-library error. Synthetic probe data was inspected without copying account secrets or device identifiers into tracked evidence.

The post-migration runs use `.validation/opaque-remediated-*` logs, including the host suite, Android build, ELF inspection, launch/input, and cold restart. Updated screenshots show the rebuilt APK. APK signature, ZIP alignment, ELF architecture/alignment, and the synthetic 8,192-byte SQLite file were rechecked; physical ARM64 and Android OPAQUE execution remain unverified.

The force-stop check confirmed the process disappeared and relaunch created a new process. The [observed restart screen](evidence/android-probe-restart.png) shows the successful reopen label and reset input prompt. Capturing immediately after `am start -W` can still show Android's old task snapshot; evidence was checked again after the new screen rendered. The emulator's `uiautomator` tree did not expose Slint's text/button labels, so screen-reader accessibility remains unverified and requires separate device/TalkBack testing.

Both native libraries require only Android platform libraries: `libandroid`, `libdl`, `liblog`, `libEGL`, `libGLESv2`, `libm`, and `libc`. No separate `libc++_shared.so` is required by these outputs. Compile/link success establishes candidate build compatibility, not retained crypto functionality or a completed adapter. Public dependency re-exports are not runtime OPAQUE, E2EE, or Tor tests.

## Open adoption and next work

See the [dependency ledger](../architecture/dependencies.md) and [machine-readable audit record](../architecture/dependency-validation.json). The private probe now selects the explicitly reviewed remediated OPAQUE revision with `crypto-bigint 0.7.10`; production adoption remains deferred. The inactive SSH optional graph retains the old `crypto-bigint` advisory in the lockfile. Arti's RSA advisory needs a selected-feature call-path disposition; Slint/Arti maintenance findings and native notices/source offers remain open. No advisory was ignored.

Close those adoption decisions, test a real arm64 device, and then expand the account-foundation plan against the selected APIs. Live onion connectivity, authenticated OPAQUE registration/login, protected platform key storage, E2EE session persistence/transactions, lifecycle/notification behavior, and messenger acceptance tests remain future work. The full Subproject 0 exit gate is therefore still open despite the successful platform builds.

## A2 opt-in native network probe — 2026-11-06

The historical artifacts above retain their original scope. The new debug-only
`network-qualification` feature adds native embedded-Arti/TLS Hello/Ping controls,
private public-trust metadata, a revision high-water check and a dedicated worker.
It requires an explicitly trusted public record at build time and is rejected for
release profiles. The normal build remains the original local persistence probe.

On Windows, set `MESTOR_QA_TRUST_RECORD` to an absolute public-record path, then
`cargo run -p mestor-platform-probe --features network-qualification --locked`.
For Android, use `build-android.ps1 -NetworkQualification -TrustRecord '<public-record.json>'`;
the supported wrapper still rebuilds both ABIs before packaging and restores its
environment. It must not be used as an account/release artifact.

The [native execution report](../qa/networking/a2-native-app.md) and
[artifact ledger](native-network-validation.json) record the new builds, CA/revision
controls, cache reuse, Android Activity/network-loss tests and remaining Windows/
physical-device/traffic-inspection gaps. Production accounts, protected secret storage,
E2EE durability, notifications and messenger acceptance remain unqualified.
