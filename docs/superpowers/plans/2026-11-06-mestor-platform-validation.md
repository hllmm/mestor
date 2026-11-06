# Mestor Platform Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Establish a reproducible, audited Windows/Android dependency and native-build path before implementing Mestor's account and encryption protocols.

**Architecture:** A disposable validation package compiles the intended Rust stack, launches a native Slint screen, and checks SQLite/Postcard persistence. Upstream crypto tests and dependency evidence determine whether candidates can be adopted. This package implements no account authentication, E2EE, or production network protocol.

**Tech Stack:** Candidate Rust 1.98.1, Slint 1.18.1, Arti 0.48.0, opaque-ke 4.0.1, libsignal v0.106.2, compatible rusqlite 0.40.2, Tokio, Serde/Postcard, Rustls/ring, cargo-ndk, and an explicit Gradle/NativeActivity wrapper.

---

## Context and boundaries

Repository root: `C:\Users\pc\Desktop\cet`. No Cargo workspace exists at planning time. The [product roadmap](2026-11-06-mestor-implementation-roadmap.md) supplies the later account, messaging, release, provider, and attachment tasks. The [design baseline](../specs/2026-11-06-mestor-design.md) distinguishes confirmed scope from proposed engineering defaults.

At planning time, only documents, ignore rules, and the brainstorming preview existed. Code blocks below describe the original planned commands; actual execution evidence is recorded in [platform-probe.md](../../build/platform-probe.md), [environment.md](../../build/environment.md), and the [dependency ledger](../../architecture/dependencies.md). The probe now explicitly pins remediated OPAQUE source `027abbc91115baa38b70ad3af7f5a22f072f978b`, superseding the rejected v4.0.1 candidate in the original snippets. Its upstream suite passes 84 tests; six new host acceptance tests and the persistence test pass. Windows and both Android native builds pass; the Android x64 emulator runs the probe. Adoption remains open because the target audit still has an RSA advisory and two maintenance findings, while the full lockfile retains an inactive legacy crypto path. Physical arm64 runtime and production account/network integration remain unverified. Treat these evidence categories separately.

Execute the numbered tasks in order using PowerShell 7. Each checkbox is one action; compilation/download/test commands can take longer than the normal two-to-five-minute editing action. Commit only listed files. Never stage `.validation`, local SDK paths, real device identifiers, private keys, or credentials. Root ignore rules already exclude validation/build/native-library outputs and local Android signing files.

**Host E2EE follow-up:** [Signal session validation](../../build/signal-candidate.md) now records seven passing Mestor session/SQLite/failure-characterization tests and an upstream session suite with 28 passes / 2 ignored slow cases. The full workspace passes 14 integration tests. Roadmap P0.3 is complete for this selected host scope; production transactional storage and the overall adoption gate remain open. The host binary is now `mestor-platform-probe-ui` to avoid a PDB collision; the original snippets below are historical.

**Decision handoff:** [ADR 0001](../../architecture/adrs/0001-platform-dependencies.md) now fixes the private implementation baseline and the RSA/maintenance/license decisions for P0.4. It permits crypto-independent A1 work while retaining raw audit failures, A2/A5 integration conditions, physical ARM64 qualification, and incomplete distribution evidence. The new feature/source boundary check is separate from advisory and release acceptance.

## Host observations from 2026-11-06

- Installed Rust/Cargo: 1.94.0; Windows MSVC and Android arm64/armv7/x86/x86-64 targets are registered.
- Git and CMake are available. Java reports 17.0.12; a usable JDK compiler, MSVC C++/Windows SDK, Clang, and `protoc` still need verification.
- Android SDK platforms 33/35 and NDK 25.0.8775105 are present. These observations do not establish compatibility with the candidate stack.
- A `Pixel_8` AVD exists; no Android device was attached during inspection. No emulator or phone runtime test has been executed.
- libsignal v0.106.2 pins Rust 1.98.1; do not assume the installed Rust satisfies it.

## Candidate ledger and immediate adoption gates

| Candidate | Source fact and gate |
| --- | --- |
| `libsignal` v0.106.2 | AGPL-3.0; third-party usage unsupported; APIs change. Tagged toolchain is 1.98.1. Confirm source distribution/license route, reproducible protocol builds, and persistence APIs before adopting. |
| `opaque-ke` 4.0.1 | RFC-9807-aligned candidate with Argon2/export keys. Its exact graph needs a disposition for [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html); upstream main describes a remediation migration. Do not equate a stable tag or a cipher-suite label with a resolved advisory. |
| `arti-client` 0.48.0 | Candidate non-native-TLS features: `tokio`, `rustls`, `onion-service-client`, `compression`, `static-sqlite`, with defaults disabled. Rustls requires an installed crypto provider before Arti constructs its runtime. Confirm resolved features and native dependencies on each target. |
| `rusqlite` 0.40.2 | Arti's `tor-dirmgr` permits `>=0.36.0,<0.41.0`; direct 0.41.1 would conflict through native SQLite's `links` constraint. Use a compatible pin, then confirm one native SQLite package in the selected graph. |
| Slint 1.18.1 | Windows native backend and Android activity API 0.6. Android backend uses Skia and has API-26 minimum. License selection and accessibility need explicit review; do not promise a software-only Android renderer. |
| Rustls 0.23.46 | Use an explicitly selected ring provider. Transitive provider features can coexist, but provider installation and target native dependencies must be verified rather than inferred. |
| Android tools | Probe route: cargo-ndk 4.1.2 + a Gradle 8.9 / AGP 8.7.3 NativeActivity wrapper, API 35, minimum API 26. This is a private sideload probe, not a Play Store policy claim. Re-evaluate packaging versions for release. |

Supporting dependency versions queried from crates.io on 2026-11-06: Tokio 1.54.1, Serde 1.0.229, Postcard 1.1.3, tracing 0.1.44, tempfile 3.27.0, cargo-audit 0.22.2, cargo-deny 0.20.2. These are candidate pins until the resolved graph, licenses, and target builds pass.

## File map for this subproject

| File | Responsibility |
| --- | --- |
| `tools/validation/preflight.ps1` | Verify named host tools/SDK and record nonsecret tool evidence |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Minimal validation workspace and exact resolved graph |
| `crates/platform-probe/Cargo.toml` | Candidate dependency/target features; library plus Windows binary |
| `crates/platform-probe/src/lib.rs` | Native screen and synthetic SQLite/Postcard probe; Android entry point |
| `crates/platform-probe/src/main.rs` | Windows probe entry point |
| `crates/platform-probe/tests/persistence.rs` | Reopen/round-trip behavior check |
| `apps/android/android/settings.gradle.kts` | Explicit Android packaging repositories/name |
| `apps/android/android/build.gradle.kts` | Native-library APK packaging, SDK versions, pinned plugin |
| `apps/android/android/src/main/AndroidManifest.xml` | NativeActivity, native library name, application permissions |
| `apps/android/android/gradle/wrapper/`, `gradlew`, `gradlew.bat` | Generated, checksum-pinned official Gradle wrapper |
| `docs/build/environment.md`, `docs/build/platform-probe.md` | Reproduction commands and actual target results |
| `docs/architecture/dependencies.md` | Adoption/rejection decisions with sources, exact commits, and advisory/license dispositions |
| `.validation/` | Ignored upstream checkouts, raw build/audit/device evidence, synthetic runtime files |

## Task 1 — Verify the host without installing application dependencies

**Files:** Create `tools/validation/preflight.ps1`, `docs/build/environment.md`.

- [ ] **Step 1: Create the complete preflight script.**

```powershell
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$evidenceDir = Join-Path $repoRoot '.validation'
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
$sdkRoot = Join-Path $env:LOCALAPPDATA 'Android/Sdk'
$adbExe = Join-Path $sdkRoot 'platform-tools/adb.exe'
$emulatorExe = Join-Path $sdkRoot 'emulator/emulator.exe'
foreach ($tool in @('git', 'rustc', 'cargo', 'rustup', 'java', 'javac', 'cmake')) {
    Get-Command $tool -ErrorAction Stop | Select-Object Name, Source
}
git --version
rustc --version
cargo --version
rustup target list --installed
java -version
javac -version
cmake --version
if (-not (Test-Path -LiteralPath $adbExe)) { throw 'Android Platform Tools missing' }
if (-not (Test-Path -LiteralPath $emulatorExe)) { throw 'Android Emulator missing' }
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'platforms') | Select-Object Name
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'ndk') | Select-Object Name
& $adbExe devices -l
& $emulatorExe -list-avds
if ($LASTEXITCODE -ne 0) { throw 'Android environment probe failed' }
```

- [ ] **Step 2: Run from the repository root:** `pwsh -File tools/validation/preflight.ps1`. Expected: named tool versions, SDK/NDK directories, and AVD list, or a concrete missing prerequisite. A listed AVD is not a booted device. Record tool versions in `docs/build/environment.md`; omit real device serials.
- [ ] **Step 3: Verify native compiler prerequisites.** In the MSVC developer environment, run `where.exe cl`, `where.exe link`, `where.exe clang`, and `where.exe protoc`. Expected: usable compiler/linker/Clang/protobuf tools. If absent, install the official MSVC C++/Windows SDK, LLVM, or protobuf build tools required by the selected upstream source; record the installed exact versions. Do not substitute a Node/Python server to bypass native builds.
- [ ] **Step 4: Commit the preflight/evidence documentation:** `git add tools/validation/preflight.ps1 docs/build/environment.md`, then `git commit -m "docs: record Mestor platform prerequisites"`.

## Task 2 — Acquire immutable upstream candidates and inspect adoption risks

**Files:** Create `docs/architecture/dependencies.md`; ignored checkouts under `.validation/upstream/`.

- [ ] **Step 1: Fetch tagged sources using these commands.** Run each command once in a clean validation directory; if it exists, verify its origin/HEAD instead of overwriting it.

```powershell
New-Item -ItemType Directory -Force -Path .validation/upstream | Out-Null
git clone --depth 1 --branch v4.0.1 https://github.com/meta/opaque-ke.git .validation/upstream/opaque-ke
git clone --depth 1 --branch v0.106.2 https://github.com/signalapp/libsignal.git .validation/upstream/libsignal
git -C .validation/upstream/opaque-ke rev-parse HEAD
git -C .validation/upstream/libsignal rev-parse HEAD
Get-Content -LiteralPath .validation/upstream/libsignal/rust-toolchain
```

Expected: exact commits and libsignal's `1.98.1` toolchain. Record commits and official license/support URLs in the dependency ledger, not just tag names.

- [ ] **Step 2: Read the versioned OPAQUE/export-key, authentication binding, and advisory documentation.** Record the selected suite/features, Argon2 parameter measurement plan, relevant dependency path, and remediation decision. If stable 4.0.1 cannot meet the security requirement, keep its adoption blocked and evaluate a reviewed fixed release/revision or another established PAKE. Do not hide the advisory with a blanket ignore or invent a password protocol.
- [ ] **Step 3: Record the proposed source-distribution/license route.** Check libsignal, Slint's selected license, direct/transitive dependencies, native code, and packaging tools. The probe is private validation; successful tests do not authorize an incompatible release or imply upstream third-party support.
- [ ] **Step 4: Install the upstream-compatible Rust toolchain and target components.**

```powershell
rustup toolchain install 1.98.1 --profile minimal --component rustfmt --component clippy
rustup target add --toolchain 1.98.1 x86_64-pc-windows-msvc aarch64-linux-android x86_64-linux-android
rustc +1.98.1 --version
```

Expected: successful toolchain/target installation and exact version. If the upstream pin is unavailable, report that concrete blocker; do not silently lower the version or change a crypto source revision.

- [ ] **Step 5: Commit the dependency ledger:** `git add docs/architecture/dependencies.md`, then `git commit -m "docs: pin Mestor dependency validation candidates"`.

## Task 3 — Execute upstream cryptographic tests on Windows

**Files:** Modify `docs/architecture/dependencies.md`; raw results stay in `.validation/`.

- [ ] **Step 1: Run the OPAQUE library tests on the exact candidate source.**

```powershell
cargo +1.98.1 generate-lockfile --manifest-path .validation/upstream/opaque-ke/Cargo.toml
cargo +1.98.1 test --manifest-path .validation/upstream/opaque-ke/Cargo.toml --features argon2 --lib --locked
```

Expected: nonzero test count and passing selected library tests, or a reproducible failure. Record the actual count. Separately inspect upstream vectors/tests for correct/wrong passwords, registration/login export-key equality for the same envelope, and context/identity mismatch. If coverage is absent, add a focused adapter test in the account-subproject plan before accepting that property; do not invent an upstream test name or treat zero filtered tests as evidence.

- [ ] **Step 2: Run the E2EE candidate's protocol tests.**

```powershell
cargo +1.98.1 test --manifest-path .validation/upstream/libsignal/Cargo.toml -p libsignal-protocol --lib --locked
```

Expected: actual protocol tests execute and pass. Inspect the selected revision's persisted-session and out-of-order/prekey test coverage and store API transaction semantics. The later adapter must prove it can commit session changes together with the application outbox/inbox. A passing upstream suite alone does not establish this integration.

- [ ] **Step 3: Record command, commit, lockfile digest, toolchain, test counts, and actual results.** Separate upstream test findings from application acceptance. Do not persist test passwords/private test-state dumps in committed evidence.
- [ ] **Step 4: Commit the findings:** `git add docs/architecture/dependencies.md`, then `git commit -m "docs: record upstream authentication and E2EE test evidence"`.

## Task 4 — Define the minimal validation workspace and a failing persistence check

**Files:** Create `Cargo.toml`, `rust-toolchain.toml`, `crates/platform-probe/Cargo.toml`, `crates/platform-probe/tests/persistence.rs`.

- [ ] **Step 1: Create root `Cargo.toml`.**

```toml
[workspace]
members = ["crates/platform-probe"]
resolver = "3"
```

Create `rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.98.1"
components = ["rustfmt", "clippy"]
targets = ["x86_64-pc-windows-msvc", "aarch64-linux-android", "x86_64-linux-android"]
```

- [ ] **Step 2: Create the complete package manifest.** These are validation candidates; do not promote an unresolved cryptographic candidate to production merely because this package builds.

```toml
[package]
name = "mestor-platform-probe"
version = "0.1.0"
edition = "2024"
rust-version = "1.98.1"
publish = false
license = "AGPL-3.0-only"

[lib]
crate-type = ["rlib", "cdylib"]

[[bin]]
name = "mestor-platform-probe"
path = "src/main.rs"

[dependencies]
arti-client = { version = "=0.48.0", default-features = false, features = ["tokio", "rustls", "onion-service-client", "compression", "static-sqlite"] }
opaque-ke = { version = "=4.0.1", features = ["argon2"] }
libsignal-protocol = { git = "https://github.com/signalapp/libsignal.git", tag = "v0.106.2" }
tokio = { version = "=1.54.1", features = ["rt", "net", "time"] }
rusqlite = { version = "=0.40.2", features = ["bundled"] }
serde = { version = "=1.0.229", features = ["derive"] }
postcard = { version = "=1.1.3", features = ["alloc"] }
tracing = "=0.1.44"
rustls = { version = "=0.23.46", default-features = false, features = ["std", "ring", "tls12"] }

[target.'cfg(not(target_os = "android"))'.dependencies]
slint = { version = "=1.18.1", default-features = false, features = ["std", "compat-1-2", "backend-winit", "renderer-software", "accessibility"] }

[target.'cfg(target_os = "android")'.dependencies]
slint = { version = "=1.18.1", default-features = false, features = ["std", "compat-1-2", "backend-android-activity-06", "accessibility"] }

[dev-dependencies]
tempfile = "=3.27.0"
```

The library's declared AGPL route is a proposal for this validation package and must agree with Task 2's actual license decision before distribution. The root lockfile records the Git dependency's immutable commit.

- [ ] **Step 3: Create the persistence test before its implementation.**

```rust
use mestor_platform_probe::storage_probe;

#[test]
fn sqlite_postcard_record_survives_connection_reopen() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let record = storage_probe(&dir.path().join("probe.sqlite"))
        .expect("SQLite write, close, reopen, read, and Postcard decode");
    assert_eq!(record.revision, 1);
    assert_eq!(record.payload, b"mestor-platform-check");
}
```

- [ ] **Step 4: Run:** `cargo test -p mestor-platform-probe --test persistence`. Expected at this point: failure because the package source/API has not yet been added. If dependency resolution fails first, fix/report that independent graph problem before claiming the test reached its intended failure. Do not hide native SQLite version conflicts by duplicating database runtimes.

## Task 5 — Add the complete native/persistence probe and pass its host check

**Files:** Create `crates/platform-probe/src/lib.rs`, `crates/platform-probe/src/main.rs`; create/update `Cargo.lock`.

- [ ] **Step 1: Add the complete library source.**

```rust
use std::path::{Path, PathBuf};
use slint::ComponentHandle;

pub use arti_client as tor_candidate;
pub use libsignal_protocol as e2ee_candidate;
pub use opaque_ke as password_candidate;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ProbeRecord {
    pub revision: u32,
    pub payload: Vec<u8>,
}

pub fn storage_probe(path: &Path) -> Result<ProbeRecord, Box<dyn std::error::Error>> {
    let record = ProbeRecord {
        revision: 1,
        payload: b"mestor-platform-check".to_vec(),
    };
    let encoded = postcard::to_allocvec(&record)?;
    {
        let db = rusqlite::Connection::open(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS probe (id INTEGER PRIMARY KEY, value BLOB NOT NULL);",
        )?;
        db.execute(
            "INSERT INTO probe(id, value) VALUES (1, ?1) \
             ON CONFLICT(id) DO UPDATE SET value = excluded.value",
            rusqlite::params![encoded],
        )?;
    }
    let reopened = rusqlite::Connection::open(path)?;
    let stored: Vec<u8> = reopened.query_row(
        "SELECT value FROM probe WHERE id = 1",
        [],
        |row| row.get(0),
    )?;
    Ok(postcard::from_bytes(&stored)?)
}

slint::slint! {
    import { Button, VerticalBox } from "std-widgets.slint";
    export component ProbeWindow inherits Window {
        title: "Mestor platform validation";
        width: 400px;
        height: 300px;
        in property <string> status: "Checking local persistence...";
        in-out property <string> input-status: "Press the button to check native input.";
        VerticalBox {
            padding: 24px;
            spacing: 16px;
            Text { text: "Mestor"; font-size: 28px; }
            Text { text: root.status; wrap: word-wrap; }
            Button {
                text: "Check input";
                clicked => { root.input-status = "Native input received."; }
            }
            Text { text: root.input-status; wrap: word-wrap; }
            Text { text: "Build probe only. No accounts or messages."; wrap: word-wrap; }
        }
    }
}

pub fn run_probe(storage_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("Rustls provider already installed"))?;
    let window = ProbeWindow::new()?;
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let status = match storage_probe(&storage_path) {
            Ok(_) => "SQLite/Postcard reopen check passed.".to_owned(),
            Err(error) => format!("Persistence check failed: {error}"),
        };
        let _ = weak.upgrade_in_event_loop(move |window| window.set_status(status.into()));
    });
    window.run()?;
    Ok(())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let Some(data_path) = app.internal_data_path() else {
        eprintln!("Mestor probe: private application data path unavailable");
        return;
    };
    if let Err(error) = slint::android::init(app) {
        eprintln!("Mestor probe: Android UI initialization failed: {error}");
        return;
    }
    if let Err(error) = run_probe(data_path.join("probe.sqlite")) {
        eprintln!("Mestor probe failed: {error}");
    }
}
```

This synthetic storage fixture contains no secrets. Production session/history storage, its encryption, and atomic ratchet transactions belong to the later account/messaging plans. Public dependency re-exports exercise compilation; they are not runtime OPAQUE/E2EE tests.

- [ ] **Step 2: Add the complete Windows binary source.**

```rust
#[cfg(not(target_os = "android"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::temp_dir().join("mestor-platform-probe");
    std::fs::create_dir_all(&directory)?;
    mestor_platform_probe::run_probe(directory.join("probe.sqlite"))
}

#[cfg(target_os = "android")]
fn main() {}
```

- [ ] **Step 3: Resolve and run the host test:** `cargo test -p mestor-platform-probe --test persistence`. Expected: the named test runs once and passes. Commit the generated lockfile only after inspecting the resolved candidates/source commits; investigate any API/toolchain/native dependency error rather than weakening the test.
- [ ] **Step 4: Run:** `cargo run -p mestor-platform-probe --locked`. Expected observation: native Windows window, successful persistence status, and button updates the input label. Close/relaunch and record actual behavior. No Tor, account, or encrypted-message success is implied.
- [ ] **Step 5: Run formatting/lints:** `cargo fmt --all`, `cargo clippy -p mestor-platform-probe --all-targets --locked -- -D warnings`, and `cargo test -p mestor-platform-probe --locked`. Expected: successful exits and the named persistence test, with actual counts recorded.
- [ ] **Step 6: Commit only workspace/probe files:** `git add Cargo.toml Cargo.lock rust-toolchain.toml crates/platform-probe`, then `git commit -m "build: prove Mestor Windows dependency and native UI path"`.

## Task 6 — Audit the exact target graphs and native library choices

**Files:** Modify `docs/architecture/dependencies.md`; raw reports under `.validation/`.

- [ ] **Step 1: Install pinned audit tools and collect the graph.**

```powershell
cargo install cargo-audit --version 0.22.2 --locked
cargo install cargo-deny --version 0.20.2 --locked
cargo metadata --format-version 1 --locked | Set-Content -LiteralPath .validation/metadata.json
cargo tree --locked --target x86_64-pc-windows-msvc -e features | Set-Content -LiteralPath .validation/features-windows.txt
cargo tree --locked --target aarch64-linux-android -e features | Set-Content -LiteralPath .validation/features-android-arm64.txt
cargo tree --locked --target x86_64-linux-android -e features | Set-Content -LiteralPath .validation/features-android-x64.txt
cargo audit --json | Set-Content -LiteralPath .validation/audit.json
```

Expected: graph/feature/audit evidence. A nonzero audit result is a finding that must be resolved/dispositioned, not a passing result. Record tool versions and advisory database timestamp/revision.

- [ ] **Step 2: Extract the actual package license/source ledger.**

```powershell
$metadata = Get-Content -LiteralPath .validation/metadata.json -Raw | ConvertFrom-Json
$metadata.packages |
    Select-Object name, version, license, source, repository |
    Sort-Object name, version |
    Export-Csv -LiteralPath .validation/package-licenses.csv -NoTypeInformation
cargo tree --locked -i rusqlite
cargo tree --locked -i libsqlite3-sys
cargo tree --locked -i rustls
```

Expected: reviewed SPDX expressions/source origins, compatible SQLite graph, and the intended Rustls version/provider path. Inspect target feature reports for `openssl-sys`, native TLS, duplicate SQLite native packages, unexpected networking, and provider changes. A missing `cargo tree -i` package is evidence about that graph, not a reason to add it.

- [ ] **Step 3: Close the OPAQUE advisory and license decisions in the ledger.** Use the actual selected suite/features/code paths and upstream remediation information. If no acceptable candidate is available, mark only that lane blocked, document alternatives with primary sources, and do not begin production password/backup integration. Never advertise this as an audited secure messenger.
- [ ] **Step 4: Commit the reviewed ledger:** `git add docs/architecture/dependencies.md`, then `git commit -m "docs: resolve Mestor dependency graph and adoption gates"`.

## Task 7 — Package the same native library as an Android probe

**Files:** Create the Android settings/build/manifest files and official wrapper described below. No application Java/Kotlin code is required by this probe.

- [ ] **Step 1: Install/verify the Android build inputs.** Verify a JDK 17 compiler. Use the documented AGP-8.7 NDK baseline side by side with the existing installation; record all actual versions in `docs/build/environment.md`. Execute this block in the same shell used for the later packaging commands:

```powershell
$sdkRoot = Join-Path $env:LOCALAPPDATA 'Android/Sdk'
$managers = @(Get-ChildItem -LiteralPath (Join-Path $sdkRoot 'cmdline-tools') -Recurse -Filter sdkmanager.bat -File |
    Sort-Object FullName -Descending)
if ($managers.Count -eq 0) { throw 'Install Android SDK command-line tools first' }
$sdkManager = $managers[0].FullName
& $sdkManager --install 'platforms;android-35' 'build-tools;35.0.0' 'ndk;27.0.12077973'
if ($LASTEXITCODE -ne 0) { throw 'Android SDK/NDK installation failed' }
$env:ANDROID_HOME = $sdkRoot
$env:ANDROID_NDK_HOME = Join-Path $sdkRoot 'ndk/27.0.12077973'
$env:NDK_HOME = $env:ANDROID_NDK_HOME
$env:ANDROID_JAR = Join-Path $sdkRoot 'platforms/android-35/android.jar'
$env:JAVA_HOME = Join-Path $env:ProgramFiles 'Java/jdk-17'
if (-not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME 'bin/javac.exe'))) { throw 'Install/select JDK 17 first' }
if (-not (Test-Path -LiteralPath $env:ANDROID_NDK_HOME)) { throw 'Pinned NDK missing' }
cargo install cargo-ndk --version 4.1.2 --locked
if ($LASTEXITCODE -ne 0) { throw 'cargo-ndk installation failed' }
```

NDK 27.0.12077973 is a probe candidate, not an assertion of compatibility with every selected native dependency. If a dependency requires another NDK, record its exact documented requirement and install it side by side before changing this pin.
- [ ] **Step 2: Create `apps/android/android/settings.gradle.kts`.**

```kotlin
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "mestor-platform-probe"
```

- [ ] **Step 3: Create `apps/android/android/build.gradle.kts`.** Native compilation is an explicit prior command, not an assumed Gradle plugin integration.

```kotlin
plugins {
    id("com.android.application") version "8.7.3"
}

android {
    namespace = "org.mestor.probe"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = "org.mestor.probe"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }
}
```

- [ ] **Step 4: Create `apps/android/android/src/main/AndroidManifest.xml`.**

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:label="Mestor probe"
        android:hasCode="false"
        android:allowBackup="false">
        <activity
            android:name="android.app.NativeActivity"
            android:exported="true"
            android:configChanges="orientation|screenSize|keyboardHidden"
            android:windowSoftInputMode="adjustResize">
            <meta-data android:name="android.app.lib_name" android:value="mestor_platform_probe" />
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
```

- [ ] **Step 5: Bootstrap Gradle 8.9 from the official checksum-verified distribution.** Run from the repository root; keep the extracted tool outside tracked application files.

```powershell
$ErrorActionPreference = 'Stop'
$toolDir = Join-Path (Get-Location) '.validation/tools'
New-Item -ItemType Directory -Force -Path $toolDir | Out-Null
$zip = Join-Path $toolDir 'gradle-8.9-bin.zip'
$distribution = 'https://services.gradle.org/distributions/gradle-8.9-bin.zip'
$expected = ([string](Invoke-RestMethod -Uri ($distribution + '.sha256'))).Trim().Split(' ')[0]
if ($expected -notmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid Gradle checksum response' }
Invoke-WebRequest -Uri $distribution -OutFile $zip
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'Gradle checksum mismatch' }
Expand-Archive -LiteralPath $zip -DestinationPath $toolDir -Force
$gradle = Join-Path $toolDir 'gradle-8.9/bin/gradle.bat'
& $gradle -p apps/android/android wrapper --gradle-version 8.9 --distribution-type bin --gradle-distribution-sha256-sum $expected
if ($LASTEXITCODE -ne 0) { throw 'Gradle wrapper generation failed' }
```

Expected: official wrapper files and `distributionSha256Sum` in wrapper properties. Record the checksum. Wrapper creation/download does not compile the APK.

- [ ] **Step 6: Compile native Android libraries with the selected side-by-side NDK.** Use the machine-local SDK/NDK environment established in Step 1. Apply explicit 16-KiB page-size alignment for this NDK-27 probe and validate the actual output. Restore the prior compiler flags afterward.

```powershell
$previousRustFlags = $env:RUSTFLAGS
try {
    $env:RUSTFLAGS = (@($previousRustFlags, '-C link-arg=-Wl,-z,max-page-size=16384') -join ' ').Trim()
    cargo ndk -t arm64-v8a -t x86_64 --platform 26 -o apps/android/android/src/main/jniLibs build -p mestor-platform-probe --lib --locked
    if ($LASTEXITCODE -ne 0) { throw 'Android native-library build failed' }
} finally {
    $env:RUSTFLAGS = $previousRustFlags
}
```

Expected: `libmestor_platform_probe.so` in both ABI directories, or a specific target/compiler/Skia/crypto dependency failure. Inspect native dependencies with that NDK's `llvm-readelf --dynamic`; record ABI, minimum API, linked libraries, and page alignment. Do not claim success based on a Windows build.

- [ ] **Step 7: Package the APK:** `apps/android/android/gradlew.bat -p apps/android/android assembleDebug`. Expected: debug APK under `apps/android/android/build/outputs/apk/debug/` containing both selected native libraries and the correct NativeActivity manifest. A later production build task must wire native compilation into packaging so a stale library cannot be silently shipped.
- [ ] **Step 8: Commit only wrapper/configuration:** `git add apps/android/android/settings.gradle.kts apps/android/android/build.gradle.kts apps/android/android/src/main/AndroidManifest.xml apps/android/android/gradle/wrapper apps/android/android/gradlew apps/android/android/gradlew.bat`, then `git commit -m "build: add explicit native Android validation packaging"`. Ignore `jniLibs`, build directories, local.properties, and signing material.

## Task 8 — Observe Android runtime behavior and close platform adoption

**Files:** Create `docs/build/platform-probe.md`; update dependency/environment ledgers.

- [ ] **Step 1: Start the existing AVD without a visible helper console.**

```powershell
$sdk = Join-Path $env:LOCALAPPDATA 'Android/Sdk'
$emulator = Join-Path $sdk 'emulator/emulator.exe'
Start-Process -FilePath $emulator -ArgumentList @('-avd', 'Pixel_8') -WindowStyle Hidden
```

Wait for the actual device to appear in `adb devices`; identify the emulator explicitly. Query `getprop ro.product.cpu.abi` and `getprop ro.build.version.sdk` for that serial. Use the matching built ABI. Do not assume the AVD name identifies its CPU architecture.

- [ ] **Step 2: Install/start the built APK with an explicitly selected serial.** This complete command block selects a single online emulator and refuses ambiguous device state.

```powershell
$adb = Join-Path $env:LOCALAPPDATA 'Android/Sdk/platform-tools/adb.exe'
$devices = & $adb devices
$emulators = @($devices | Where-Object { $_ -match '^emulator-[0-9]+\s+device\s*$' } |
    ForEach-Object { ($_ -split '\s+')[0] })
if ($emulators.Count -ne 1) { throw 'Select exactly one online test emulator' }
$serial = $emulators[0]
& $adb -s $serial shell getprop ro.product.cpu.abi
& $adb -s $serial shell getprop ro.build.version.sdk
$apks = @(Get-ChildItem -LiteralPath apps/android/android/build/outputs/apk/debug -Filter '*-debug.apk' -File)
if ($apks.Count -ne 1) { throw 'Expected exactly one debug APK' }
& $adb -s $serial install -r $apks[0].FullName
if ($LASTEXITCODE -ne 0) { throw 'APK installation failed' }
& $adb -s $serial shell am start -n org.mestor.probe/android.app.NativeActivity
if ($LASTEXITCODE -ne 0) { throw 'NativeActivity launch failed' }
```

Expected observation: real native screen, successful local persistence label, working touch button, and no startup crash. Save a screenshot/log excerpt without sensitive identifiers. Repeat startup after process force-stop; the SQLite reopen check must still pass.

- [ ] **Step 3: Repeat on a real arm64 phone when available.** Record OS/API/ABI and observed result separately from emulator results. If hardware is unavailable, leave this criterion explicitly unverified and carry it as an alpha release requirement; do not rename an emulator pass to a physical-device pass.
- [ ] **Step 4: Close the dependency ADR.** Record actual commands/versions/commits, graph and advisory disposition, selected licenses, target compilation/startup results, and rejected options. State which properties remain untested: embedded live onion connection, OPAQUE app integration, E2EE adapter transactions, platform secret protection, notification/lifecycle behavior, and messenger acceptance. Those are mandatory in later subprojects, not properties of this screen.
- [ ] **Step 5: Commit the evidence:** `git add docs/build/environment.md docs/build/platform-probe.md docs/architecture/dependencies.md`, then `git commit -m "docs: record Mestor cross-target validation evidence"`.

## Self-review and handoff checklist

- [ ] Candidate manifests resolve without native SQLite conflicts and lock immutable Git commits.
- [ ] Every adopted cryptographic dependency has an explicit advisory/license/support disposition; unresolved candidates remain blocked from production integration.
- [ ] Windows native screen and named storage test have actual results.
- [ ] Android APK compilation and native runtime observations are reported separately; real-device status is explicit.
- [ ] No fake crypto, direct-network fallback, account functionality, or messaging completeness is attributed to the probe.
- [ ] Produce the account-foundation code-level plan using the selected APIs, identity/transport contracts, and A1–A9 requirements from the roadmap. It must include real onion interoperability early and the precise OPAQUE, backup, generation, and transactional tests before production account implementation starts.

## Primary sources

- [libsignal tagged toolchain](https://github.com/signalapp/libsignal/blob/v0.106.2/rust-toolchain), [support/license](https://github.com/signalapp/libsignal), [protocol manifest](https://github.com/signalapp/libsignal/blob/v0.106.2/rust/protocol/Cargo.toml).
- [opaque-ke 4.0.1 API](https://docs.rs/opaque-ke/4.0.1/opaque_ke/), [tagged manifest](https://github.com/meta/opaque-ke/blob/v4.0.1/Cargo.toml), [upstream migration notes](https://github.com/meta/opaque-ke#rustcrypto-api-migration), [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).
- [Arti client API](https://docs.rs/arti-client/0.48.0/arti_client/), [published client source](https://static.crates.io/crates/arti-client/arti-client-0.48.0.crate), [runtime source](https://static.crates.io/crates/tor-rtcompat/tor-rtcompat-0.48.0.crate), [directory-manager source](https://static.crates.io/crates/tor-dirmgr/tor-dirmgr-0.48.0.crate).
- [Tagged Slint feature manifest](https://github.com/slint-ui/slint/blob/v1.18.1/api/rs/slint/Cargo.toml), [Android API guidance](https://github.com/slint-ui/slint/blob/v1.18.1/api/rs/slint/android.rs), [license](https://github.com/slint-ui/slint/blob/v1.18.1/LICENSE.md).
- [android-activity packaging guidance](https://github.com/rust-mobile/android-activity), [cargo-ndk](https://github.com/bbqsrc/cargo-ndk), [AGP 8.7 compatibility](https://developer.android.com/build/releases/agp-8-7-0-release-notes), [Gradle wrapper checksums](https://docs.gradle.org/current/userguide/gradle_wrapper.html#sec:verification).

These instructions are a plan. Execute and verify them before marking any corresponding checkbox complete.
