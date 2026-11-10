# Private qualification packages

The current account and messaging applications build with the debug-only
`messaging-qualification` feature. Use these packages with synthetic
accounts and the explicitly trusted private QA service record. The
record is public configuration embedded in both clients.

The release profiles reject the qualification features. Production
dependency and trust approval, corresponding source, complete notices
and target acceptance are release gates.

## Release account build

The shared brand source is
[mestor-logo.svg](../../crates/platform-probe/ui/mestor-logo.svg).
After editing the vector, run
`python3 tools/validation/render-brand-assets.py` with `rsvg-convert`
available. Commit the regenerated Windows ICO and Android drawables
alongside the vector.

The opt-in `release-accounts` feature enables the account and messaging
client in the Windows and Android release profiles. Obtain a reviewed
public service trust record and its independently recorded SHA-256.
Both client builders check the exact bytes against that digest before
embedding the record. Windows uses `mestor-account-release` for state.
Android uses `org.mestor.app`, builds an unsigned APK, and stages its
native libraries in a directory keyed by the reviewed digest.

```powershell
$env:MESTOR_RELEASE_TRUST_RECORD = '<absolute path to reviewed public service record>'
$env:MESTOR_RELEASE_TRUST_SHA256 = '<reviewed SHA-256>'
cargo build -p mestor-platform-probe --bin mestor-platform-probe-ui `
    --release --features release-accounts --locked
tools/validation/build-android.ps1 -ReleaseAccounts `
    -TrustRecord $env:MESTOR_RELEASE_TRUST_RECORD -TrustSha256 $env:MESTOR_RELEASE_TRUST_SHA256
```

Use `-Offline -SkiaArchiveDirectory <verified-directory>` for Android
when the SDK, Gradle cache and pinned Skia archives are already staged.
The default Android Studio session exposes the two qualification variants.
The release invocation selects the separate release variant and trusts
only native libraries staged for the explicit digest.

For Linux provisioning and the service drop-in, see
[release account service](r5-linux-operations.md#release-account-service).

The 2026-11-10 RustSec lockfile audit reports three vulnerabilities.
The Windows and Android client builds still contain `rsa 0.9.10` and
the SQLite engine bundled by `libsqlite3-sys 0.38.2`. Arti 0.48's SSH
key dependency requires RSA 0.9 and its directory manager requires
rusqlite below 0.41. The fixed versions fall outside those ranges.
[RSA advisory](https://rustsec.org/advisories/RUSTSEC-2023-0071.html),
[SQLite advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).
The Linux release account build uses the existing Rust bindings with a
verified, statically linked SQLite 3.54.1 engine. The older binding
package still appears in the lockfile audit.
[Linux build procedure](r5-linux-operations.md#release-account-service).

The lockfile also contains `crypto-bigint 0.5.5`. It is absent from the
Linux server and Windows and Android client release graphs checked here.
[Bigint advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).

## Private optimized alpha candidate

The `alpha-candidate` Cargo profile optimizes the account and messaging
qualification code while retaining debug assertions and the explicit QA
trust requirement. The candidate uses its own Windows state directory
`mestor-account-candidate` and Android app ID `org.mestor.probe.candidate`.
Android signs the candidate with the local debug signer. The package
manifest identifies the candidate as private and records its profile,
revision, lockfile, trust record and artifact hashes.

```powershell
tools/validation/package-qualification.ps1 -OptimizedCandidate `
    -TrustRecord '<trusted public QA record>' -Output '<fresh output directory>'
```

The same `-Offline` and `-SkiaArchiveDirectory` parameters apply. Android
Studio exposes `alphaCandidate` and `debug` as separate variants. The
build helper stages native libraries under `build/jniLibs/alphaCandidate`
or `build/jniLibs/debug`, and each variant checks its own two ABIs. The
production `release` variant uses a separate explicit invocation.
[Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)
and [Android build variants](https://developer.android.com/build/build-variants).

Build the matching private Linux account server with
`cargo build -p mestor-server --features registration-qualification --profile alpha-candidate --locked`.
It uses the existing private account setup commands and needs a matching
QA trust record. Keep this server and its credentials in the isolated
qualification environment.

The offline run from `166f394` built the Windows x64 client, Android
ARM64 and x86-64 client libraries, and Linux x64 test server. The packaged
Windows executable matched the binary that verified the onion service
using the separate candidate state directory. The candidate APK passed
signer, application ID, 16 KiB alignment and ABI checks. On the API 35
x86-64 emulator it installed alongside the debug app, verified the
optimized onion server and rendered both CAPTCHA images. The debug APK
also rebuilt with its existing app ID. The production Gradle task was
unavailable and the standard Rust release build rejected the synthetic
registration feature.

The optimized server passed 39 account integration tests with one
opt-in load test ignored. The load test then ran separately in WSL on
one logical CPU with two concurrent users and completed all 25 synthetic
accounts over local TLS in 7.0 seconds. This is local workload evidence.
The package hashes and logs are under `.validation/r5-private-candidate/`.
[Dependency adoption and distribution record](../architecture/dependencies.md).

## Build and verify

Check out the intended revision with a clean working tree. Use the
pinned Rust and Windows toolchain, JDK 17, Android SDK 35,
Build Tools 35.0.0, NDK 27.0.12077973 and cargo-ndk 4.1.2. The
checked-in Gradle wrapper pins Gradle 8.9 and its distribution hash.
Enter the x64 MSVC developer shell and put LLVM and `protoc` on PATH.
[Pinned build environment](../build/environment.md).

```powershell
tools/validation/package-qualification.ps1 -TrustRecord '<public QA record.json>' `
    -Output '.validation/r5-packages/qualification'
```

The build creates a Windows ZIP, a debug APK containing ARM64 and
x86-64 native libraries, `SHA256SUMS` and `artifacts.json`. The
manifest identifies the commit, workspace lockfile and public trust
record by hash. It describes the files produced by that invocation.
An output directory is complete when both packages and their manifests
are present. Check each package SHA-256 against the manifest obtained
through the trusted operator channel.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\mestor-windows-qualification.zip', '.\mestor-android-qualification.apk'
```

On the Windows qualification host, the Gradle daemon's loopback
connection failed. The pinned Gradle 8.9 build completed in the client
JVM with these process-local settings in a fresh PowerShell session.
[Gradle daemon behavior](https://docs.gradle.org/current/userguide/gradle_daemon.html).

```powershell
$env:JAVA_OPTS = '-Xmx1g'
$env:GRADLE_OPTS = '-Dorg.gradle.jvmargs= -Dorg.gradle.internal.instrumentation.agent=false'
```

### Use prepared offline inputs

Install the pinned toolchain and populate the required Gradle cache on
the build machine first. Place the two verified Skia archives in the
`0.153.3` subdirectory under the supplied archive directory, using the
original filenames from the upstream release. The offline build checks
both SHA-256 values against the checked-in manifest before rebuilding.
[Android Skia inputs](android-native-provenance.md).

```powershell
tools/validation/package-qualification.ps1 -TrustRecord '<public QA record.json>' `
    -Output '.validation/r5-packages/qualification-offline' `
    -Offline -SkiaArchiveDirectory '<prepared Skia archive directory>'
```

The switch uses Cargo and Gradle offline mode. The build passes a local
Skia archive template to the native build script. Retain the verified
archive files and prepare Cargo sources through the existing cache or
the vendored source staging procedure. [Offline source staging](distribution.md#offline-source-staging-rehearsal).

### Offline rebuild evidence

The exported source tree at `7e1efb1` built the Windows x64
qualification executable and both Android qualification libraries
with a fresh Cargo target directory per platform and an empty Cargo
home backed by the vendored source configuration. Android's Skia
logs show local archive loads for both ABIs. Offline Gradle assembled
the debug APK, which passed signature and 16 KiB alignment checks.
The Windows ZIP contains the x64 executable.

| Vendored source build artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Windows qualification ZIP | 23,183,580 | `0d5e9409ac8fcafc7140689eb038cb041ec28dca1786719d366965e9b196de11` |
| Android qualification APK | 142,822,836 | `f29d2c4b9bbe17071c5eeba4d510045c059ed78693fd72dcfff263481393e375` |

The packaging entry point at `c74dbf1` also completed with
`-Offline`. The initial incremental Gradle run retained a large
ZIP gap. Forcing Gradle task execution reduced the APK from
219,621,064 to 142,650,804 bytes. Every ZIP member's payload
matched byte-for-byte. The offline manifest is in
`.validation/r5-packages/qualification-offline-verified`.
The vendored-build artifacts and logs are under
`.validation/r5-windows-offline` and `.validation/r5-android-offline`.
The hashes identify each run. The vendored tree and the checkout
used different build paths.

## Install for private QA

On Windows x64, extract the verified ZIP into a fresh user-owned
directory, for example under `%LOCALAPPDATA%\Programs`, and run
`mestor-platform-probe-ui.exe` as the current user. The executable can
also run from an unpacked working folder. Device state stays under
`%LOCALAPPDATA%\mestor-account-qa` and uses the current user's DPAPI.
Close the executable before updating its folder. Keep the same
Windows user and trusted service when testing an update.

On an authorized Android test device or emulator, install the
verified debug APK and open Mestor probe.

```powershell
adb devices -l
adb -s '<test-device-serial>' install -r '.\mestor-android-qualification.apk'
```

The qualification application ID is `org.mestor.probe` and requires
API 26 or later. Android checks the existing signing identity for
an update. Use the same debug signer for an in-place QA update.
Use a separate test device or profile when the signer differs so the
existing protected state remains available.

## Android release signing procedure

Build the unsigned release APK from the pinned release revision and
approved production trust record. Confirm the
release application ID, version, native ABIs and trusted configuration
before signing. Use an operator-managed release key stored outside the
checkout, supplied to the signing tool on the signing host.

```powershell
$tools = Join-Path $env:ANDROID_HOME 'build-tools/35.0.0'
& "$tools/zipalign.exe" -P 16 4 '.\mestor-release-unsigned.apk' '.\mestor-release-aligned.apk'
& "$tools/apksigner.bat" sign --ks '<operator release keystore>' --ks-key-alias '<alias>' `
    --out '.\mestor-release.apk' '.\mestor-release-aligned.apk'
& "$tools/apksigner.bat" verify --verbose --print-certs '.\mestor-release.apk'
& "$tools/zipalign.exe" -c -P 16 4 '.\mestor-release.apk'
Get-FileHash -Algorithm SHA256 -LiteralPath '.\mestor-release.apk'
```

Stop if any command fails. Enter signing passwords through the signing
tool's prompt. Compare the verified signer certificate fingerprint with
the operator's pinned release fingerprint. Record that fingerprint
alongside the signed APK hash. The signed APK is the final byte
sequence for distribution. [Android APK signing](https://developer.android.com/tools/apksigner)
and [16 KiB alignment](https://developer.android.com/tools/zipalign).

Before the build variants were separated, a fresh Gradle project assembled the
unsigned release APK with the existing qualification native libraries.
The first offline run lacked `lint-gradle 31.7.3`. After it was fetched,
`assembleRelease --offline --rerun-tasks` passed. Both packaged native
libraries matched the debug qualification APK byte-for-byte.

The unsigned APK was aligned and signed with a disposable key outside
the checkout. Signature and 16 KiB alignment checks passed, and the
APK signer fingerprint matched the exported test certificate. The key
and signed rehearsal copy were removed. The application still needs a
production account/messaging build and release signing. The unsigned
rehearsal and logs are in `.validation/r5-release-assembly-rehearsal`.

## License and source inventory

Run `tools/validation/collect-distribution-inventory.ps1` against the
same checkout. It generates the package inventory, collected license
texts and preliminary third-party notices keyed by the lockfile hash.
The current run listed 649 packages and 101 without local top-level
texts. The follow-up retrieved upstream license-text candidates for
98 of those packages. [Source and notice preparation](distribution.md).
Complete the remaining package texts and nested notices, review the
exact Android Skia binaries and native notices, and assemble the
corresponding source bundle before external distribution.
[Tracked dependency decisions](../architecture/dependencies.md).

The offline source rehearsal passed 24 protocol tests and built the
Windows release TLS shell from the vendored tree.
[Reproduction and remaining source checks](distribution.md#offline-source-staging-rehearsal).

The [Linux TLS shell runbook](r5-linux-operations.md) covers non-root
systemd installation, storage, backups and rollback.
