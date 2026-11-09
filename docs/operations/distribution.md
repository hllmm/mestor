# Mestor source and notice preparation

The project follows its declared AGPL-3.0-only route; the root [LICENSE](../../LICENSE) is the verbatim AGPLv3 text. Slint uses the reviewed GPL-3.0-only option. The dependency policy permits the other declared SPDX expressions recorded by Cargo; this does not select a commercial or royalty-free Slint license.

## Produce a reviewable inventory

From the worktree root in PowerShell 7:

```powershell
.\tools\validation\collect-distribution-inventory.ps1
```

The command first checks the reviewed package feature sets and source hashes. It then collects normal/build packages selected for Windows x64 and Android arm64/x64, copies available top-level license/notice files and immediate REUSE `LICENSES` texts, and writes:

```text
.validation/distribution/<Cargo.lock SHA-256>/inventory.json
.validation/distribution/<Cargo.lock SHA-256>/THIRD_PARTY_NOTICES.md
.validation/distribution/<Cargo.lock SHA-256>/licenses/
```

Git workspace license texts are collected from their pinned checkout root; local package text comes from this repository's root. The manifest records package/version/source/declared SPDX expression, applicable targets, and SHA-256 for each copied file. It deliberately reports missing texts and the unresolved native-asset review. No generated output is automatically committed, published, or labeled a complete release notice.

At review time the inventory has 639 packages, 991 copied texts, and 101 packages requiring missing-text resolution. The filename/REUSE collector does not recursively prove every source/asset notice requirement. The tracked [adoption record](../architecture/dependency-adoption.json) records the artifact hash and exact scope.

## Registry source follow-up

The 649-package inventory found 101 registry packages without top-level
texts in the published crate. For these rows, `registryVcsCandidate`
records the Git commit, repository-relative crate path and dirty marker
reported by Cargo's packaged metadata when available. The candidate
narrows the search. Verify it against the upstream repository and the
published crate before using its notices. [Cargo packaging metadata](https://doc.rust-lang.org/cargo/commands/cargo-package.html#cargo-vcs-info-json-format).

For 45 Arti packages, each published `Cargo.toml.orig` matched the
manifest blob at commit `7c038125baef924a4bf287429c192c5af606f79c`.
For 16 windows-rs packages, the manifests matched the five upstream
commits declared by the crates. Both groups declare `MIT OR Apache-2.0`.
The review retrieved the two root license texts from each verified
commit with `git archive`. Local per-package matches and the six
root-text archives are in `.validation/r5-license-sources`.
[Arti source at the pinned commit](https://gitlab.torproject.org/tpo/core/arti/-/tree/7c038125baef924a4bf287429c192c5af606f79c)
and [windows-rs upstream](https://github.com/microsoft/windows-rs).

The follow-up archived candidate texts for 37 more packages across
24 exact upstream revisions. The two older gl-rs packages omit the
repository-relative path in Cargo metadata. Their original manifests
matched at `gl_generator/Cargo.toml` and `khronos_api/Cargo.toml` at
their respective declared commits. The `skia-bindings` metadata marks
its worktree dirty. Its original manifest and 53 other tracked
package files matched the declared commit byte-for-byte. The
published crate also contains the generated `bindings_docs.rs`.
The per-package decisions, archive hashes and remaining exceptions
are under `.validation/r5-license-sources/remaining/notice-review-final.json`.

The review has upstream license-text candidates for **98 of 101**
gaps. The local crate collector still reports its 101 omissions.
Three package-specific cases remain:

- `hpke-rs 0.7.0` and `hpke-rs-crypto 0.7.0` declare MPL-2.0 and
  their original manifests match the exact libcrux commit. The
  applicable MPL notice was absent from those subtrees. The local
  review includes Mozilla's canonical text. The libcrux root's
  Apache/MIT texts do not resolve the HPKE attribution.
  [Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/).
- `void 1.0.2` predates Cargo VCS metadata. Five published files
  matched the upstream version tag at
  `ab2f4dbb7c95c144ccba2fa8afd11e155aa91133`, which declares MIT.
  The matching tree contains no full MIT notice with attribution.
  [Upstream tag](https://github.com/reem/rust-void/tree/1.0.2).

Nested notices and native coverage still need review before assembling
the final notice bundle. [Android native provenance](android-native-provenance.md).

## Offline source staging rehearsal

On Windows x64, a `git archive` of `7e1efb1` supplied the project
source tree. The staged `Cargo.lock` matched the tracked Git blob
after applying the checkout's line-ending rules. The build used
Rust 1.98.1 in the x64 MSVC developer shell.

From the extracted tree, vendor the pinned workspace dependencies and
use Cargo's generated source configuration. Use a separate empty
Cargo home for the verification commands.

```powershell
New-Item -ItemType Directory -Force .cargo | Out-Null
cargo vendor --locked --offline --versioned-dirs vendor > .cargo/config.toml
$previousCargo = $env:CARGO_HOME
$env:CARGO_HOME = (New-Item -ItemType Directory '<fresh Cargo home>').FullName
try {
    cargo metadata --locked --offline --format-version 1 > offline-metadata.json
    cargo test -p mestor-protocol --locked --offline
    cargo build -p mestor-server --release --locked --offline
    & target/release/mestor-server.exe --help
} finally {
    $env:CARGO_HOME = $previousCargo
}
```

The staging run copied 924 dependency directories and resolved
933 packages including the nine workspace members. The offline
protocol suite passed 24 tests. The Windows release server shell
linked and returned its CLI help. The staging tree and logs are
under `.validation/r5-source-stage`.

The same staged tree then built the Windows x64 and both Android
debug qualification clients from fresh Cargo target directories.
The Android build used the preinstalled NDK, the verified local
Skia archives and a prepared Gradle cache. Cargo and Gradle ran
in offline mode. Both output archives passed package checks.
[Offline client rebuild evidence](r5-packaging.md#offline-rebuild-evidence).

The native Skia source rebuild, a self-contained toolchain and cache
bundle, and the final distribution archive remain separate checks.

## Required before an alpha binary is distributed

1. Resolve each missing text from the exact published crate or immutable upstream commit; retain the applicable copyright notices and the chosen SPDX license text. Do not substitute an unrelated package's copyright notice merely because the SPDX identifier matches.
2. Build a corresponding-source archive containing Mestor, the exact selected dependency sources (including pinned Git revisions), patches, Cargo.lock/toolchain, Slint sources for the selected route, Android/Windows build scripts, and necessary native build inputs. Verify an offline rebuild route; `cargo vendor` by itself is not evidence that prebuilt Skia sources/assets or all native inputs are included.
3. Identify the Skia binary's exact source/build configuration and all incorporated third-party notices/assets. The wrapper's MIT metadata and the standalone `LICENSE_SKIA` file do not establish that inventory. Preserve Ring's ISC/Apache/BoringSSL and nested once_cell notices, SQLite native provenance, and any font/ICU/image-codec notices in the actual artifact.
4. Supply matching source and applicable license/notice material through the distribution route required by the selected licenses, including the AGPL network-source obligations where applicable. Do not claim that an unpublished repository, an untested URL, or a list of crate names satisfies the source delivery requirement.
5. Re-run the raw advisory/license/source checks on the actual release graph and review the open findings. Verify the source/notice artifact hashes alongside the release binary. Record physical device and product acceptance results separately.

No release archive, source hosting endpoint, source offer, signed installer, or publication is produced here. The collector is preparation for that release task, and a successful collection or feature-boundary check is not release approval. The outstanding items above are explicit release holds in [ADR 0001](../architecture/adrs/0001-platform-dependencies.md).
