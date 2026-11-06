# Mestor build environment

Validation date: 2026-11-06

This records the host prerequisite evidence for platform-validation Task 1 and subsequent changes below. The initial inventory preceded upstream builds and emulator startup.

## PowerShell preflight

`tools/validation/preflight.ps1` was run from the repository root with PowerShell 7.6.9, invoked through its absolute MSIX executable path. The script completed successfully with exit code 0.

A user-approved reliability amendment adds an immediate `$LASTEXITCODE` check after every prescribed native command, including `adb devices -l` before the emulator probe. This is necessary because `$ErrorActionPreference = 'Stop'` does not reliably handle native nonzero exits with PowerShell 7.6.9's default `$PSNativeCommandUseErrorActionPreference = False`. The amended normal preflight was rerun under PowerShell 7.6.9 and exited 0. In a negative runtime verification using only ignored `.validation` artifacts, a temporary PATH mock made `git --version` return 42; the actual preflight exited 1 at that check, reported `git --version failed with exit code 42`, and did not run `rustc`.

| Tool | Observed version |
| --- | --- |
| PowerShell | 7.6.9 |
| Git | 2.52.0.windows.1 |
| Rust compiler | `rustc 1.94.0 (4a4ef493e 2026-03-02)` |
| Cargo | `cargo 1.94.0 (85eff7c80 2026-01-15)` |
| rustup | `rustup 1.29.0 (28d1352db 2026-03-05)` |
| Java runtime | `17.0.12 2024-07-16 LTS`, build `17.0.12+8-LTS-286` |
| Java compiler | `javac 17.0.12` |
| CMake | 4.2.3 |

Installed Rust targets reported by `rustup target list --installed`:

```text
aarch64-linux-android
armv7-linux-androideabi
i686-linux-android
x86_64-linux-android
x86_64-pc-windows-msvc
```

## Android SDK

The SDK root is `%LOCALAPPDATA%\Android\Sdk`.

| Component | Observed result |
| --- | --- |
| Android Debug Bridge | 1.0.41, version `37.0.1-15733141` |
| Android Emulator | 37.2.12.0, build ID `16428233` |
| Installed platforms | `android-33`, `android-35` |
| Installed NDK | `25.0.8775105` |
| AVD definitions | `Pixel_8` |

`adb devices -l` printed only `List of devices attached`, with no device rows. Therefore no physical or emulated device was attached, and the listed `Pixel_8` AVD is not evidence of a booted device. No device serials are recorded here.

## Native build tools

Visual Studio Community 2026 version `18.3.11505.172` provided the x64 MSVC developer environment.

| Tool | Observed version or result |
| --- | --- |
| MSVC C/C++ compiler (`cl`) | 19.50.35724 for x64 |
| MSVC linker (`link`) | 14.50.35724.0 |
| Windows SDK resource compiler (`rc`) | SDK `10.0.26100.0` |
| LLVM Clang (`clang`) | 23.1.5; target `x86_64-pc-windows-msvc` |
| Protocol Buffers compiler (`protoc`) | `libprotoc 36.2` |

The initial developer-environment probe resolved `cl.exe` and the MSVC `link.exe`, but `where.exe clang` and `where.exe protoc` reported that neither tool could be found. The official `LLVM.LLVM` 23.1.5 and `Google.Protobuf` 36.2 WinGet packages were then installed successfully. Both installer hashes were verified by WinGet.

After installation, `where.exe cl`, `where.exe link`, `where.exe clang`, and `where.exe protoc` all resolved in the x64 MSVC developer environment. The MSVC linker appeared before Git's unrelated `link.exe`. Because this session inherited a pre-install PATH, the verification explicitly added `C:\Program Files\LLVM\bin` and the installed WinGet protobuf `bin` directory to PATH. The protobuf package registered its user PATH entry; LLVM's `bin` directory must also be present on PATH when invoking `clang` by name.

## Platform-validation continuation, 2026-11-06

The workspace now pins Rust/Cargo **1.98.1** in `rust-toolchain.toml`, matching the selected libsignal revision. The original 1.94 inventory above describes the initial environment, not the toolchain used for the probe.

| Added or selected component | Version / result |
| --- | --- |
| `cargo-audit` | 0.22.2, installed with `--locked` |
| `cargo-deny` | 0.20.2, installed with `--locked` |
| `cargo-ndk` | 4.1.2, installed with `--locked` |
| Android NDK | 27.0.12077973, installed alongside 25.0.8775105 |
| Android SDK / build tools | Platform 35 / 35.0.0 |
| Gradle / Android Gradle Plugin | 8.9 / 8.7.3 |
| Gradle distribution SHA-256 | `d725d707bfabd4dfdc958c624003b3c80accc03f7037b5122c4b1d0ef15cecab` |
| Java compiler/runtime for Android build | JDK 17.0.12, explicitly selected through `JAVA_HOME` |
| Emulator runtime | Existing Pixel_8 AVD; actual ABI/API and runtime results are recorded in `platform-probe.md` |

The inherited `JAVA_HOME` pointed to Android Studio's JBR 25.0.3 while `java` on PATH reported 17.0.12. Gradle 8.9 failed with the former. Use a JDK 17 developer environment; `build-android.ps1` validates `JAVA_HOME` rather than relying on PATH. No global Java or Android configuration was changed.

For Windows-hosted native compilation, enter the x64 Visual Studio developer environment and include LLVM's `bin` and `protoc` on PATH. `build-android.ps1` temporarily selects the pinned SDK/NDK and API-35 Java stubs, restores its environment changes, and always rebuilds both native ABIs before packaging. It uses `cargo ndk --platform 26`; lowercase `-p` means Cargo package selection in cargo-ndk 4.1.2 and is incorrect for the API level. Slint's Java helper needs `ANDROID_JAR` pointing to SDK 35 even though native code targets minimum API 26.

Initial audit outcome: two vulnerability advisories and two maintenance findings. After the OPAQUE remediation continuation, the selected-target check has one vulnerability and two maintenance findings; the full-lockfile check still reports the inactive old `crypto-bigint` path. See [the dependency review](../architecture/dependencies.md) and [the machine-readable ledger](../architecture/dependency-validation.json) for the exact scope and database revision.

The private probe pins OPAQUE source revision `027abbc91115baa38b70ad3af7f5a22f072f978b`, with Argon2 0.6.0, VOPRF 0.6.0-pre.2, and active `crypto-bigint 0.7.10`. Host-only OPAQUE fixtures use rand 0.10.3 / SHA-2 0.11.1. The remediated upstream library suite passed 84 tests; the workspace then had seven integration tests. The source checkout's existing lockfile was retained, and explicit workspace exclusions keep the ignored upstream checkouts independent. No toolchain, SDK, NDK, or Gradle pin changed during that continuation.

The subsequent Signal validation uses already-locked rand 0.9.5 (alias `rand09`) and async-trait 0.1.92 as development dependencies. It adds seven host tests for a total of 14 passing workspace integration tests; the pinned upstream session integration suite passes 28 tests with 2 upstream-ignored slow cases. Toolchain and runtime library versions are unchanged. The Windows binary is named `mestor-platform-probe-ui` to separate its PDB from the native DLL's PDB. See [Signal evidence](signal-candidate.md) for scope and the confirmed transaction requirement.

## A1 server continuation

`x86_64-unknown-linux-gnu` was added to the pinned Rust 1.98.1 target list. The server/protocol crates pass `cargo check` for that target; no Linux linker/runtime/deployment evidence is claimed. Host workspace formatting, Clippy with denied warnings, and 44 integration tests pass. The server uses Tokio 1.54.1 with I/O, synchronization, signal, and macro features; its `tokio-macros 2.7.2` transitive dependency is now locked. The existing cryptographic dependency versions and Android toolchain are unchanged. See [A1 evidence](a1-server.md) for commands, limits, and audit scope.

## A2 service-channel continuation

The TLS increment passes 67 host tests, formatting/Clippy, Android arm64/x64 checks
and x64 native shell-process TLS-over-onion runtime tests. NDK 27.0.12077973 is set
through both `ANDROID_NDK_HOME` and `NDK_HOME`; no Android APK or JDK route changed.
The Linux server now depends on Ring's native build, so its new `cargo check` attempt
fails for missing `x86_64-linux-gnu-gcc` on this Windows host. The A1 result above
does not establish the TLS server build. A Linux C toolchain/link/runtime and actual
Linux onion deployment remain open. See [TLS execution evidence](../qa/networking/a2-service-channel.md).

## Native Linux/WSL continuation

The existing Ubuntu 26.04.1 WSL2 distribution now has Rust/Cargo 1.98.1,
Clippy/rustfmt and GCC 15.2.0/C development tools. Native GNU/Linux tests (45),
denied-warning Clippy and release linking pass; Windows regression checks pass 69
tests. The Linux release server and verified Linux C Tor sidecar were exercised
through Windows embedded Arti, including typed wrong-CA controls and restarts.
The old Windows cross-compiler failure is historical; the Windows GNU cross compiler
is still absent and is not used by this workflow. [Linux evidence](../qa/networking/a2-linux-server.md)
and [artifact ledger](linux-server-validation.json) record the WSL scope, versions,
hashes and remaining native app/physical-device/VPS qualification. Android checks
still use NDK 27.0.12077973; no APK/NativeActivity result is added here.
