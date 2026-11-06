# Mestor build environment

Validation date: 2026-11-06

This records the host prerequisite evidence for platform-validation Task 1. No emulator was booted and no upstream build or test has been run yet.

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
