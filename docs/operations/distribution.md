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

## Required before an alpha binary is distributed

1. Resolve each missing text from the exact published crate or immutable upstream commit; retain the applicable copyright notices and the chosen SPDX license text. Do not substitute an unrelated package's copyright notice merely because the SPDX identifier matches.
2. Build a corresponding-source archive containing Mestor, the exact selected dependency sources (including pinned Git revisions), patches, Cargo.lock/toolchain, Slint sources for the selected route, Android/Windows build scripts, and necessary native build inputs. Verify an offline rebuild route; `cargo vendor` by itself is not evidence that prebuilt Skia sources/assets or all native inputs are included.
3. Identify the Skia binary's exact source/build configuration and all incorporated third-party notices/assets. The wrapper's MIT metadata and the standalone `LICENSE_SKIA` file do not establish that inventory. Preserve Ring's ISC/Apache/BoringSSL and nested once_cell notices, SQLite native provenance, and any font/ICU/image-codec notices in the actual artifact.
4. Supply matching source and applicable license/notice material through the distribution route required by the selected licenses, including the AGPL network-source obligations where applicable. Do not claim that an unpublished repository, an untested URL, or a list of crate names satisfies the source delivery requirement.
5. Re-run the raw advisory/license/source checks on the actual release graph and review the open findings. Verify the source/notice artifact hashes alongside the release binary. Record physical device and product acceptance results separately.

No release archive, source hosting endpoint, source offer, signed installer, or publication is produced here. The collector is preparation for that release task, and a successful collection or feature-boundary check is not release approval. The outstanding items above are explicit release holds in [ADR 0001](../architecture/adrs/0001-platform-dependencies.md).
