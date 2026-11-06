# Mestor dependency validation ledger

Validation date: 2026-11-06

This records source acquisition, upstream cryptographic tests, and the Task 6 locked-graph audit for the private Mestor platform-validation probe. Tasks are recorded separately below. The probe is not an account or messenger implementation; distribution and production adoption gates remain open.

## Adoption summary

| Candidate | Disposition |
| --- | --- |
| Arti 0.48.0 | **PRIVATE IMPLEMENTATION SELECTED** under the reviewed client feature/source boundaries in [ADR 0001](adrs/0001-platform-dependencies.md). RSA helpers remain compiled; actual A2 integration and release dispositions are still required. |
| `opaque-ke` v4.0.1 | **BLOCKED**: its normal dependency graph resolves to a `crypto-bigint` release affected by RUSTSEC-2026-0387. Do not integrate, ship, or suppress the advisory. |
| `opaque-ke` commit `027abbc91115baa38b70ad3af7f5a22f072f978b` | **PRIVATE PROBE CANDIDATE SELECTED**: pinned and tested through the remediation continuation below. Its selected graph uses `crypto-bigint 0.7.10`. This remains unreleased source with pre-release `voprf`; production adoption is deferred. |
| libsignal v0.106.2 | **PRIVATE IMPLEMENTATION SELECTED**: host unit/session/SQLite tests pass; AGPL-3.0-only and unsupported third-party use remain explicit. Production transactional storage and distribution gates are open. |
| Slint 1.18.1 | **PRIVATE IMPLEMENTATION SELECTED, GPL ROUTE**: use GPL-3.0-only with the declared AGPL project route. No commercial or royalty-free rights are assumed. Native notices/source delivery remain release holds. |

OPAQUE v4.0.1 remains rejected. The remediated revision is selected only for the private platform probe after source review, pinning, tests, and exact-graph audit. Production adoption still requires the application trust contract, supported-device KSF measurements, and remaining gates below. Mestor must not invent a password protocol or add a blanket advisory ignore.

## Immutable sources, licenses, and support

On resumption, the existing `.validation/upstream/opaque-ke`, `libsignal`, and `opaque-ke-fixed-review` checkouts were retained, not overwritten or recloned. `git remote -v` confirmed `https://github.com/meta/opaque-ke.git` for both OPAQUE checkouts and `https://github.com/signalapp/libsignal.git` for libsignal. Each `HEAD` matched the commit recorded below; the requested v4.0.1/v0.106.2 local tags resolved to those same commits, and all three upstream tracked working trees were clean. Repository ignore rules exclude `.validation/`.

### OPAQUE

- Requested candidate: `opaque-ke` **v4.0.1**, commit **`75fe4cdddb7946440054da0c8e7cdd73828af3f9`**.
  - [Source at immutable commit](https://github.com/meta/opaque-ke/tree/75fe4cdddb7946440054da0c8e7cdd73828af3f9)
  - [Versioned API documentation](https://docs.rs/opaque-ke/4.0.1/opaque_ke/)
  - Official license choice: [MIT](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/LICENSE-MIT) OR [Apache-2.0](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/LICENSE-APACHE). Use and preserve the Apache-2.0 notice for the proposed package unless the exact-graph review selects and documents otherwise.
  - Official project/support channel: [repository issues](https://github.com/meta/opaque-ke/issues). No Mestor-specific support commitment was identified.
  - The README's NCC Group audit covered v0.5.0, with fixes incorporated in v1.2.0; it is not evidence that v4.0.1 or the remediation revision is free of vulnerabilities.
- Remediation review: **commit `027abbc91115baa38b70ad3af7f5a22f072f978b`**, on `main` when acquired.
  - [Source at immutable commit](https://github.com/meta/opaque-ke/tree/027abbc91115baa38b70ad3af7f5a22f072f978b)
  - The pinned [Unreleased changelog](https://github.com/meta/opaque-ke/blob/027abbc91115baa38b70ad3af7f5a22f072f978b/CHANGELOG.md) credits [upstream PR #428](https://github.com/meta/opaque-ke/pull/428) and #427 for the migration. The local commit is dated 2026-11-05 and describes migration follow-ups, including removal of the advisory ignore; it is not itself a release tag.
  - This is not the v4.1.0-pre.2 tag. That tag resolves to `bc588b149eccec77914e38dd29a6a17b47018bfa` and still declares `elliptic-curve` 0.13, so it is not a remediation for this advisory path.

### libsignal

- Candidate: **v0.106.2**, commit **`850942581c06fa65c0323fd52029afa02fa1a1ba`**.
  - [Source at immutable commit](https://github.com/signalapp/libsignal/tree/850942581c06fa65c0323fd52029afa02fa1a1ba)
  - [AGPL-3.0-only license](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/LICENSE) and [workspace license declaration](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/Cargo.toml)
  - [Official support/build statement](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/README.md#overview): “Use outside of Signal is unsupported.” Its Maven and npm publication instructions explicitly describe packages as being for Signal's own use; their availability is not third-party support.
  - [Upstream third-party acknowledgment process](https://github.com/signalapp/libsignal/tree/850942581c06fa65c0323fd52029afa02fa1a1ba/acknowledgments) and [project issues](https://github.com/signalapp/libsignal/issues).
- The checkout's `rust-toolchain` contains exactly `1.98.1`. The workspace manifest's minimum is Rust 1.93.1.

### Slint

- Candidate: **1.18.1**, lightweight tag v1.18.1 at commit **`372cf0ee5577c3dfec309a45e7b778ba4e81b734`**. The commit was resolved with `git ls-remote`; no Slint checkout was needed for this source-level review.
  - [Source and versioned licensing](https://github.com/slint-ui/slint/tree/372cf0ee5577c3dfec309a45e7b778ba4e81b734)
  - [Official license selection](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/LICENSE.md): `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`.
  - [Official project/support site](https://slint.dev/) and [repository issues](https://github.com/slint-ui/slint/issues).
- Select **GPL-3.0-only**. Do not rely on the royalty-free route's separate restrictions or claim a commercial license. Slint's manifest declares Rust 1.92, which is compatible with the validation toolchain.

## OPAQUE integration constraints

These constraints apply to the **remediated** private probe candidate; they do not approve v4.0.1 or establish a production authentication adapter. Historical v4.0.1 API references below are supplemented by the executed migration review at the end of this ledger.

### Selected suite and features

- OPRF: `opaque_ke::Ristretto255`.
- Key exchange: `opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>`.
- KSF: the same-crate `opaque_ke::argon2::Argon2<'static>`, explicitly instantiated as Argon2id, version 0x13, with measured parameters. Do not use `ksf::Identity` outside test vectors.
- Cargo selection: `default-features = false` with `ristretto255`, `argon2`, and `std`. Leave `serde`, `curve25519`, `ecdsa`, `ed25519`, and, where present, `kem` disabled. Use the crate's explicit `serialize`/`deserialize` APIs rather than enabling serde by default.
- Align the direct `sha2`, `rand`, buffer, and Argon2 APIs with the chosen OPAQUE revision. v4.0.1 and the remediation revision use different RustCrypto/rand generations; compatibility must not be patched ad hoc.

Versioned evidence: [suite example and warning against Identity](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/lib.rs#L18-L47), [feature declarations](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/Cargo.toml#L15-L63), and [Argon2 KSF implementation](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/ksf.rs#L37-L47).

### Export-key and authentication binding

- Authenticate the **intended service before registration** over a server-authenticated channel with confidentiality and integrity, as required by [RFC 9807 section 3.2](https://www.rfc-editor.org/rfc/rfc9807.html#section-3.2). OPAQUE registration does not bootstrap trust in an arbitrary endpoint. [Section 6](https://www.rfc-editor.org/rfc/rfc9807.html#section-6) also forbids using a login `export_key` before authenticating the AKE peer. A returned key is not, by itself, evidence of the intended service's identity.
- The `export_key` is returned at client registration finish and client login finish, distinct from the per-login `session_key`. Registration/login equality is for the **same enrollment/envelope**, same password, cipher suite, server/account OPRF context, and KSF algorithm/parameters, with consistent authenticated identities. It is not equality across independent registrations: envelope creation samples a fresh nonce included in export-key derivation. The export key retains password-equivalent secrecy and must never be sent to the server or logged. Task 3's upstream coverage and remaining adapter obligations are recorded below; it does not validate Mestor's use of this key.
- Use the export key only after the applicable peer-authentication checks, through a separately specified, versioned KDF with domain-separated `info` for Mestor's data-encryption key. Use a reviewed AEAD with fresh nonces, and zeroize secret intermediates. Do not reuse the OPAQUE session key as the storage key.
- Supply canonical, stable client/server `Identifiers` at client registration finish, server login start, and client login finish. Supply the agreed application/protocol `context` at server login start and client login finish. In v4.0.1 the public `ServerLogin::finish(self, message, parameters: ServerLoginParameters)` also accepts identifiers/context. **For the selected TripleDH, finish verifies the expected MAC saved in KE2 state; its identifiers/context arguments are not used to recompute the transcript.** Binding occurs at start/client finish, not through a new finish-time context check. Retain the correct per-attempt state and consistent parameters; require transcript/identity mismatch to fail closed, but do not claim that changing only finish-time context is detected.
- Ensure the credential identifier used for server registration start identifies the same database record used for the final registration upload and later login. Protect registration uploads and persisted password records as password-hash-equivalent sensitive data.
- Compare registration and login `server_s_pk` values against the expected server identity established through the authenticated registration route. The upstream consistency check is useful but does not authenticate initial enrollment or establish trust in a key obtained from the same unauthenticated endpoint. Protect the persisted server private key and OPRF seed; do not serialize them into client artifacts or validation evidence.
- **Application channel binding remains unsettled:** the trusted service-identity source, canonical identity/context encodings, binding of the transport endpoint to the OPAQUE server key, and key-rotation/recovery rules need a reviewed application contract before account integration. The source/API review here does not implement or validate that contract, and a context label alone is not transport authentication.

Versioned evidence: [export-key documentation](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/lib.rs#L623-L645), [server consistency check](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/lib.rs#L540-L620), [custom identifiers and context](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/lib.rs#L709-L960), [nonce/export-key/AAD derivation](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/envelope.rs#L109-L245), [server finish API](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/opaque.rs#L796-L817), and [TripleDH transcript, state, and MAC verification](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/key_exchange/tripledh.rs#L163-L341). Recheck these APIs when approving a remediated revision.

### Argon2 parameter measurement plan

1. Obtain Argon2 through `opaque_ke::argon2` so there is exactly one intended Argon2 API/version in the OPAQUE path. Construct `Params::new(m_cost_kib, t_cost, p_cost, None)` explicitly and select `Algorithm::Argon2id` and `Version::V0x13`; do not rely on unstated defaults.
2. Benchmark the actual `Ksf::hash` path used by registration finish and login finish, plus end-to-end client operations. Use release optimizations and the final target feature set, fixed test input, warmups, repeated samples, and peak-memory observation. Record median and p95 latency rather than a single best run.
3. Measure on the Windows x86_64 host and the lowest supported Android ARM64 device class. Use the x86_64 Android emulator for functional coverage only, not as evidence of ARM64 device performance. Do not record device serials, user passwords, or other local device data.
4. Start with a reviewed candidate grid of 19,456, 32,768, and 65,536 KiB memory; 2, 3, and 4 iterations; and one lane, adding lanes only when supported-device measurements justify them. Before the benchmark, set explicit latency and peak-memory budgets. Select the strongest candidate whose p95 latency and memory fit those budgets; if none fits, keep adoption blocked rather than silently weakening the KSF.
5. Store a KSF algorithm/version/parameter identifier with each registration record, use identical parameters for registration and login, and test wrong-password and parameter-mismatch failure. Changing KSF parameters changes the export key, so migration requires an explicit old-key recovery/re-encryption design and compatibility tests.
6. Re-run the measurements for the final remediated OPAQUE/Argon2 revision and on release package binaries. The v4.0.1 documentation's example parameters are illustrative, not an approved Mestor setting.

## RUSTSEC-2026-0387 assessment

### Primary-source facts

- [RustSec advisory RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html), published 2026-10-23, classifies a `crypto-bigint` crypto failure and declares **patched versions `>=0.7.6`**.
- Operations intended to be constant-time can execute secret-dependent branches depending on compiler and target CPU. Affected areas include subtraction, zero counting, division, Montgomery multiplication, `UintRef` equality, and inversion. Timing or microarchitectural observation can leak secret arithmetic information; practical exploitability depends on the downstream algorithm and observation conditions.
- The advisory links [upstream PR #1365](https://github.com/RustCrypto/crypto-bigint/pull/1365) and identifies v0.7.6 as the remediation. Its Resolution section reports updated `ctutils`, removal of the identified branches, and BINSEC/`cargo checkct` regression coverage. No patched 0.5 release is identified by the advisory.

### Actual v4.0.1 path and reachability

The v4.0.1 manifest has a non-optional `elliptic-curve = "0.13"` dependency and `voprf = "0.5"`. A normal-dependency inverse-tree probe on 2026-11-06 with `default-features = false` and `ristretto255,argon2,std` resolved:

```text
opaque-ke v4.0.1 -> elliptic-curve v0.13.8 -> crypto-bigint v0.5.5
opaque-ke v4.0.1 -> voprf v0.5.0 -> elliptic-curve v0.13.8 -> crypto-bigint v0.5.5
```

The versioned source's generic NIST-curve implementation imports `NonZeroScalar`, `SecretKey`, scalar arithmetic, and point operations from `elliptic_curve`. Selecting Ristretto255 avoids intentionally selecting that NIST implementation, but both normal dependency edges remain. This source review did not prove that every affected operation is unreachable on every compiler/CPU, and no timing exploitability test was performed. Therefore Ristretto selection is **not** a basis for an advisory ignore or a claim that v4.0.1 is unaffected.

### Remediation decision

- Keep v4.0.1 adoption **blocked**. Do not add RUSTSEC-2026-0387 to an ignore list, hide it behind a successful test, or force an API-incompatible `crypto-bigint` override into the 0.13 stack.
- Reviewed remediation candidate: commit `027abbc91115baa38b70ad3af7f5a22f072f978b`, containing the upstream migration credited to PR #428 and follow-ups. Its changelog explicitly describes removal of `crypto-bigint` 0.5; its manifest uses `elliptic-curve` 0.14.3 and `voprf` 0.6.0-pre.2; its `deny.toml` does not ignore RUSTSEC-2026-0387.
- The equivalent selected-feature probe at that commit resolved `crypto-bigint` **0.7.10** and `ctutils` **0.4.8**, which satisfy this advisory's patched constraint at review time. These are observed resolutions, not new Mestor pins or a completed transitive audit.
- The remediation revision is still marked `4.1.0-pre.2` in its manifest with an Unreleased changelog. It has breaking buffer/rand/API changes and a pre-release `voprf`. Upstream compatibility/CI statements were reviewed as claims, not reproduced locally.
- Before any adoption, explicitly approve and pin the exact remediated commit or a later stable fixed release; run the planned upstream and Mestor tests with Rust 1.98.1; verify protocol vectors, stored-record and export-key compatibility; and lock/audit the exact graph in Task 6. If that candidate is not approved, evaluate another established, maintained RFC 9807 implementation under the same requirements. Do not design a new PAKE.

## License, native-code, and packaging review

### Distribution decision

- Mestor-owned validation-package code is proposed as **AGPL-3.0-only**. This agrees with libsignal's license and is the package decision to carry into release review; it does not relicense third-party components.
- Slint's **GPL-3.0-only** option is the selected route. The [GNU license FAQ](https://www.gnu.org/licenses/gpl-faq.html#AGPLGPL) and [AGPL section 13](https://www.gnu.org/licenses/agpl-3.0.html) explicitly permit GPLv3/AGPLv3 linking or combination. Preserve each component's own license, copyright, and applicable terms rather than claiming that Slint or libsignal has been relicensed.
- `opaque-ke` remains under the selected permissive Apache-2.0 terms. Direct and transitive license compatibility must still be checked against the exact Mestor graph and target packages in Task 6.
- This private source probe does not authorize binary/source release or imply support from Meta, Signal, Slint, RustCrypto, or any transitive maintainer.

### Source-review findings, not a resolved-graph audit

- `opaque-ke` v4.0.1 is Rust `no_std` code and denies unsafe code outside tests. The selected features introduce RustCrypto, `voprf`, and Argon2 dependencies. The normal OPAQUE advisory path is recorded above; all other exact versions and licenses remain for Task 6.
- libsignal's Rust protocol crate directly uses `libsignal-core`, `signal-crypto`, `libcrux-ml-kem`, `spqr`, `prost`, RustCrypto primitives, and other workspace/crates.io dependencies. The workspace also declares git dependencies on Signal's `boring` fork at `signal-v5.3.0` and `SparsePostQuantumRatchet` at `v1.6.0`. Their exact commits and inclusion in each Mestor target must be locked and checked later.
- Native code cannot be dismissed as “Rust-only.” libsignal's workspace/acknowledgments include `boring-sys`/BoringSSL and `ring`; JNI produces a `cdylib`, and Node packages native `.node` prebuilds. Whether BoringSSL, ring, media, networking, and bridge code is present in Mestor's minimal target graph must be established rather than assumed. Platform notices must include every actually shipped native component.
- libsignal's [protocol build script](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/build.rs) invokes `prost-build`/`protoc`. Its general documented prerequisites include Clang, libclang, CMake, Make, protoc, Python 3.11+, and git; this task does not establish every prerequisite's necessity or availability for the eventual minimal graph.
- **Separate upstream binding builds from Mestor's route.** libsignal's [Java/Android instructions](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/README.md#javaandroid) specify JDK 21 for its Java/JNI/JAR/AAR build. Its Node binding uses Node/npm, Python build orchestration, and Neon; neither binding path is selected here. Mestor's approved plan instead links the Rust `libsignal-protocol` crate into the Slint NativeActivity `cdylib`, compiles via cargo-ndk, and packages with **Mestor's Gradle 8.9 / AGP 8.7.3 wrapper and JDK 17**. [AGP 8.7's compatibility table](https://developer.android.com/build/releases/past-releases/agp-8-7-0-release-notes#compatibility) specifies JDK 17 and Gradle 8.9. No reviewed source establishes a JDK 21 requirement for that route; JDK 17 is not an identified blocker. Actual native/packaging compatibility remains untested. If the Java/AAR route is later selected, revisit JDK 21 and upstream's exclusions for desktop libraries in `libsignal-client`; those are not requirements of the current Rust-only libsignal integration.
- libsignal v0.106.2 pins `cargo-about` 0.8.2 for acknowledgments. Its `about.toml` accepts AGPL/MIT/Apache/BSD/ISC/MPL/Zlib and other listed licenses, contains explicit clarifications for BoringSSL/libcrux and other crates, and enables a ring workaround. Reuse these as evidence inputs, not as Mestor's completed notice file; inspect platform output for synthesized or missing licenses.
- **Slint features are target-specific.** Windows uses `default-features = false`, `backend-winit`, and `renderer-software` (plus the planned `std`, `compat-1-2`, and `accessibility`); Qt and Skia are not selected for Windows. Android instead uses `backend-android-activity-06`, which selects android-activity 0.6's **NativeActivity** path. The Android backend has a non-optional `i-slint-renderer-skia` dependency, and the selector explicitly rejects other renderers. Android is **not software-only or Skia-free**; retain **minimum API 26** in the planned wrapper/cargo-ndk invocation. Skia's native code, licenses/notices, build inputs, and packaged libraries are therefore mandatory Android review items, not optional extras to defer indefinitely. Final target graphs and builds must verify the actual native API/linkage requirements.
- Slint's Android backend also builds its own Java helper and DEX, despite Mestor not using libsignal's Java binding. Its versioned build script targets Java 8 bytecode and warns about JDK 21 with older SDK build tools; the NativeActivity route is not a claim that no JDK/Android Java tooling is needed. Keep the planned JDK 17 and SDK build-tools baseline, subject to later build verification.

Versioned packaging evidence: [libsignal protocol manifest](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/Cargo.toml), [acknowledgment policy](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/acknowledgments/about.toml), Slint 1.18.1's [feature manifest](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/api/rs/slint/Cargo.toml), [Android backend manifest](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/internal/backends/android-activity/Cargo.toml), [renderer selection](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/internal/backends/selector/api.rs), and [Java/DEX build script](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/internal/backends/android-activity/build.rs). Slint source was read from its published 1.18.1 crate archives; their VCS metadata identifies the commit above. The Mestor API-26/JDK-17/Gradle route is recorded in the [approved platform plan](../superpowers/plans/2026-11-06-mestor-platform-validation.md#task-7--package-the-same-native-library-as-an-android-probe), not a completed Android build.

### Proposed corresponding-source route before any distribution

1. Keep the probe private until security adoption, package licensing, and target graph gates pass. Successful tests alone do not open these gates.
2. Have release/legal review confirm AGPL-3.0-only for Mestor-owned code and the selected Slint GPL-3.0-only route for the actual combined artifacts, including any network-interaction behavior.
3. Publish or otherwise validly convey the complete corresponding source for every distributed object artifact: Mestor source, exact lockfiles and commits, build/packaging scripts, local patches, and required Rust/git/native third-party source. A vendored, reproducible source archive is preferred; links to upstream homepages alone are not the corresponding-source offer.
4. Include the applicable AGPL/GPL/Apache/MIT/BSD/other license texts and copyright notices, generated per target from the exact graph. Preserve upstream acknowledgment inputs and add all native/renderer/packaging notices. Never include secrets, signing keys, user data, device serials, or local `.validation` checkouts in a release archive.
5. For object-code distribution, satisfy the applicable corresponding-source mechanism. If modified AGPL-covered software interacts with users remotely over a network, provide those users an opportunity to receive its corresponding source under section 13. Document the durable source location/offer in the artifact and about UI.
6. Rebuild from the proposed source package in a clean environment and verify that the source and binaries match the reviewed commits before release.

## Toolchain verification

The prior installation was retained. Fresh read-only checks through PowerShell 7.6.9 confirmed the exact toolchain, rustfmt, Clippy, and all three required targets; no installation, toolchain downgrade, or default-toolchain change was needed:

```text
rustc +1.98.1 --version --verbose
rustup component list --toolchain 1.98.1 --installed
rustup target list --toolchain 1.98.1 --installed
cargo +1.98.1 fmt --version
cargo +1.98.1 clippy --version
```

Observed versions:

```text
rustc 1.98.1 (48a229cea 2026-09-01)
rustfmt 1.9.0-stable (48a229ceae 2026-09-01)
clippy 0.1.98 (48a229ceae 2026-09-01)
```

`rustc +1.98.1 --version --verbose` reported commit `48a229ceaefd4985c50990b14116b6d856af0985`, host `x86_64-pc-windows-msvc`, and LLVM 22.1.8. `rustup target list --toolchain 1.98.1 --installed` reported exactly:

```text
aarch64-linux-android
x86_64-linux-android
x86_64-pc-windows-msvc
```

The installed component list contains `cargo`, `rustc`, `rustfmt`, and `clippy` for `x86_64-pc-windows-msvc`, plus `rust-std` for each target above. Target installation is not evidence of successful compilation or execution on those targets.

## Task 3 — Windows upstream cryptographic test evidence

### Execution environment and exact commands

Executed on 2026-11-06 in the existing `mestor-platform-validation` worktree, starting at Mestor commit `11dffebde7ae464184e16dc443d449c7c0d59f14`. The host/target was **`x86_64-pc-windows-msvc`**; these were native Windows debug-profile tests, not Android tests or release benchmarks. Tool versions were freshly checked:

- PowerShell 7.6.9, launched through the installed PowerShell 7 executable with `-NoLogo -NoProfile`.
- `rustc 1.98.1 (48a229cea 2026-09-01)`, full commit `48a229ceaefd4985c50990b14116b6d856af0985`, bundled LLVM 22.1.8.
- `cargo 1.98.1 (797e8a9bc 2026-08-05)`.
- Visual Studio 2026 x64 developer environment, MSVC tools directory `14.50.35717` (compiler/linker versions in [host prerequisite evidence](../build/environment.md#native-build-tools)); external Clang 23.1.5 and `libprotoc 36.2`.

Before invoking Cargo, the process imported the installed developer shell and prepended the installed LLVM/protobuf binary directories to PATH. No persistent PATH, Rust default, Git configuration, source pin, or upstream tracked file was changed. Equivalent process-local setup, followed by the commands below from the Mestor worktree root:

```powershell
$ErrorActionPreference = 'Stop'
& "$env:ProgramFiles/Microsoft Visual Studio/18/Community/Common7/Tools/Launch-VsDevShell.ps1" -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
$env:PATH = "$env:ProgramFiles/LLVM/bin;$env:LOCALAPPDATA/Microsoft/WinGet/Packages/Google.Protobuf_Microsoft.Winget.Source_8wekyb3d8bbwe/bin;" + $env:PATH
```

`Get-Command cl.exe,link.exe,clang.exe,protoc.exe,cargo.exe` confirmed the expected executables; MSVC's linker preceded Git's unrelated `link.exe`. These are tool-availability checks, not a claim that every available native tool was exercised by this selected graph.

Exact Cargo commands executed, in order:

```powershell
cargo +1.98.1 generate-lockfile --manifest-path .validation/upstream/opaque-ke/Cargo.toml
cargo +1.98.1 test --manifest-path .validation/upstream/opaque-ke/Cargo.toml --features argon2 --lib --locked
cargo +1.98.1 test --manifest-path .validation/upstream/libsignal/Cargo.toml -p libsignal-protocol --lib --locked
```

Each command's stdout/stderr was captured with `Tee-Object` into ignored `.validation/task3-opaque-lock.log`, `.validation/task3-opaque-tests.log`, and `.validation/task3-libsignal-tests.log` respectively. `$LASTEXITCODE` was captured immediately after each native-command pipeline; **all three exited 0**. No filters, skipped tests, source patches, advisory suppressions, or lockfile workarounds were added. The prescribed OPAQUE lock generation resolved 202 packages using its Rust-1.85 compatibility policy; the compiler actually used was explicitly Rust 1.98.1.

| Candidate and immutable source commit | Executed library tests | Result | Cargo build / test-harness time |
| --- | --- | --- | --- |
| OPAQUE v4.0.1 — `75fe4cdddb7946440054da0c8e7cdd73828af3f9` | **84 passed**, 0 failed, 0 ignored, 0 measured, 0 filtered out | PASS, exit 0 | 34.09 s / 12.27 s |
| libsignal v0.106.2 — `850942581c06fa65c0323fd52029afa02fa1a1ba` (`libsignal-protocol` package version 0.1.0) | **75 passed**, 0 failed, 0 ignored, 0 measured, 0 filtered out | PASS, exit 0 | 1 m 16 s / 0.29 s |

Lockfile **SHA256 over the actual file bytes** (`Get-FileHash -Algorithm SHA256`):

| Ignored checkout lockfile | SHA256 |
| --- | --- |
| `.validation/upstream/opaque-ke/Cargo.lock` | `9042f7bd8dfc638a03b89ae3e326ef52e0278d03a1ea3ad144e0496c6ef9dfea` |
| `.validation/upstream/libsignal/Cargo.lock` | `bc4a9327e5c03299a2be276ba0b7b381d72a12328a16226f21f0d38528c1c722` |

The OPAQUE digest matched immediately after lock generation and after tests. The libsignal digest matched before/after tests, and `git diff --exit-code HEAD -- Cargo.lock` succeeded: its upstream lock was **not regenerated or edited**. Both requested tags/HEADs still matched their pins and both upstream tracked trees remained clean. The remediation-review checkout remained clean at `027abbc91115baa38b70ad3af7f5a22f072f978b`; it was not substituted or tested here.

OPAQUE emitted one upstream `dead_code` warning: `PreHash` is never constructed (`src/key_exchange/sigma_i/shared.rs:25`); no warning was suppressed. libsignal emitted no compiler warning in this run. There was no build/test blocker. **Task 3 result: DONE_WITH_CONCERNS** because passing library tests do not close the adoption or adapter-coverage gates. In particular, OPAQUE's compiled graph included `crypto-bigint 0.5.5`, and v4.0.1 remains **BLOCKED for production by RUSTSEC-2026-0387**, regardless of all 84 tests passing.

### OPAQUE source coverage and adapter gaps

All source references in this subsection are to v4.0.1 commit `75fe4cdddb7946440054da0c8e7cdd73828af3f9`, not the remediation checkout.

- [`tests::full_test::test_complete_flow_success` and `test_complete_flow_fail`](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/tests/full_test.rs#L1132-L1225) enroll once and use that password file for login. Success requires matching client/server session keys and **registration/login export-key equality for that same envelope**. A different login password must return `ProtocolError::InvalidLoginError`. These are real upstream test names, not Mestor tests.
- [`tests::test_opaque_vectors::tests`](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/tests/test_opaque_vectors.rs#L183-L310) dispatches the RFC 9807 vectors, including two real and one fake vector each for Ristretto255/SHA-512 and P256/SHA-256 under this feature selection. Registration-upload and KE3 helpers compare the export key against the vector's expected value; identifiers/context are supplied consistently. The library test harness counts this dispatcher as **one test**, not one test per vector/assertion. The Curve25519 variant is feature-gated and not selected by this command.
- The [full-flow suite declarations](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/tests/full_test.rs#L53-L63) and RFC vector suites use **`ksf::Identity`**, not Argon2. `--features argon2` compiles the [Argon2 KSF implementation](https://github.com/meta/opaque-ke/blob/75fe4cdddb7946440054da0c8e7cdd73828af3f9/src/ksf.rs#L37-L47), but does not establish an Argon2-backed end-to-end flow, production parameters, or performance. The exact prescribed command retains default `ristretto255,serde`; it is not the future minimal-feature configuration specified above. `--lib` excludes doctests, examples, and `tests/migration.rs`/`tests/remote_key.rs` integration tests.
- Inspection of `src/tests`, inline unit tests, and vector parameter use found consistent context/identity inputs, **not a dedicated negative context/client-identity/server-identity mismatch test**. Treat mismatch rejection as an unverified adapter requirement, not an invented upstream test or a passing assertion. Preserve the TripleDH finish-time caveat above: changing only the server-finish parameters does not recompute its saved transcript MAC.
- Before accepting a remediated candidate in the account subproject, add focused adapter tests for correct/wrong passwords with the explicitly selected Argon2id parameters; same-enrollment export-key recovery after record reload/repeated login; independently randomized enrollment behavior; mismatched KSF parameters, credential record, context, and each canonical identity; trusted registration endpoint/server-key checks; and refusal to use the export key before peer authentication. These are future acceptance requirements, **not tests implemented or executed in Task 3**. Do not log passwords, export keys, or private records.

### libsignal source coverage and transaction boundary

All source references in this subsection are to v0.106.2 commit `850942581c06fa65c0323fd52029afa02fa1a1ba`.

- The selected library includes [`session_management::tests::fresh_losing_initiation_records_receive` and `rejected_losing_initiation_preserves_receive_history`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/session_management/tests.rs#L175-L310), with six and two parameterized cases respectively. They cover crossed prekey initiations, active/archived session handling, authentication failure/replay rejection, and equality of serialized session state before/after rejection. They use `InMemSignalProtocolStore`; serialization comparison is **not disk persistence or restart/crash testing**.
- Broader source coverage exists in [`rust/protocol/tests/session.rs`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/tests/session.rs): `test_basic_prekey`, `test_optional_one_time_prekey`, `test_repeat_bundle_message`, `test_basic_session`, and `prekey_message_failed_decryption_does_not_update_stores`. Its `run_session_interaction` helper shuffles two batches of 50 messages, and `run_interaction` delays queued messages until after later messages/replies. **These integration tests/helpers are source-reviewed only: the prescribed `--lib` command does not execute them.** Cross-version tests are also outside this run.
- [`ClientSessionStore`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/test-support/src/client_stores.rs#L6-L60) models serialized session save/reload using a shared in-memory byte map, deserializing a fresh record on load. Its client-identity integration tests are likewise excluded by `--lib`. The normal [`InMemSessionStore`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/storage/inmem.rs#L311-L327) clones records into/out of a `HashMap`. Neither establishes durable Mestor storage.
- [`SessionStore`, identity/prekey stores, and `ProtocolStore`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/storage/traits.rs#L43-L186) expose separate async callbacks; `ProtocolStore` only combines traits. There is **no begin/commit/rollback or atomic multi-store/outbox/inbox contract**. [`message_encrypt`](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/session_management.rs#L169-L182) saves identity then session before returning ciphertext. On new-prekey receive, [after AEAD success](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/session_management.rs#L435-L486), the Kyber/base-key replay gate runs first, followed by identity/session writes and one-time EC prekey removal. The latter three writes are all attempted and then the first failure is returned; upstream supplies no rollback. A caller error can therefore follow partial store mutation unless the adapter provides a transaction.
- The later adapter must commit **session changes plus outgoing ciphertext/outbox atomically**, and **session changes plus authenticated incoming message/inbox/deduplication atomically**, including identity updates, prekey consumption, and replay markers in the same receive transaction. It must prove durable reload, delayed/out-of-order messages after reload, duplicate/replay behavior, callback-failure rollback, crash boundaries, and concurrent access serialization. Never send ciphertext or acknowledge/deliver a receive before the corresponding durable commit. None of this application integration is established by upstream unit-test success.

## Evidence boundary and next gates

- Local source and resolution evidence is under ignored `.validation/upstream/`; it is not release content and must not be committed.
- `cargo tree` was used only to answer the two advisory-path questions above. Prior review-time lock resolutions in the ignored checkouts were reused on resumption with `cargo +1.98.1 tree --manifest-path <existing-checkout>/Cargo.toml --locked --offline --no-default-features --features ristretto255,argon2,std -e normal -i crypto-bigint`, and with `-i ctutils` for the remediation checkout. All three queries succeeded without changing the locks or downloading/installing dependencies. This was not a build, test, `cargo audit`, exhaustive feature/target matrix, native-binary inventory, or full license audit.
- At the end of Task 3, only the two pinned upstream library suites recorded above had run. Broader upstream integration/feature coverage and all Mestor adapter acceptance remain outstanding. Subsequent probe and audit work is recorded in the continuation below and in `docs/build/platform-probe.md`.
- OPAQUE adoption stays blocked until the remediated revision is explicitly approved through those gates. libsignal/Slint adoption and all external distribution stay conditional on the same exact-graph and source-offer review.

## Task 6 — Locked graph audit, 2026-11-06

Reproduce with `tools/validation/audit-dependencies.ps1` from this worktree. It captures stdout, stderr, and exit codes under ignored `.validation/dependencies/`, checks the lockfile hash, and fails when advisory findings remain. `deny.toml` selects Windows x64 and Android arm64/x64, permits the recorded AGPL/GPL licensing route, restricts Git sources to the two Signal repositories, and contains no advisory ignores. These settings are for validation, not release approval.

The tracked [machine-readable ledger](dependency-validation.json) records immutable Git sources, report hashes, versions, and results. Cargo 1.98.1 read the existing lockfile without changing SHA-256 `3D77257BB4BC57D5E04A561606841F39FBF7600861C99A66F18D4FFFE8E64AB4`. The full metadata inventory contains 920 packages, including optional and other-platform entries. Actual per-target `cargo tree` inventories contain 597 unique package lines on Windows, 603 on Android arm64, and 604 on Android x64, including build/dev dependencies. Cargo metadata can overapproximate activated optional features; native-path conclusions below use the target trees rather than metadata nodes alone.

### Executed checks

- `cargo-audit 0.22.2`, advisory DB commit `309392b18f6b17022f82c701f300433126901068`, database updated 2026-11-06 at 18:34:32 +03:00: **exit 1**, two vulnerabilities and two unmaintained-package warnings.
- `cargo-deny 0.20.2 check advisories licenses sources`: **exit 1**. Four advisory errors remain; license checks reported zero errors across 641 checked packages and source checks reported zero errors. Package-license metadata checks do not provide native-library notices or corresponding source.
- Target feature trees and inverse queries completed. `openssl-sys` and `native-tls` queries returned 101 because the packages are absent; their diagnostics are retained, not counted as failed builds or installed to satisfy a query.

### Findings and adoption disposition

| Finding | Locked path | Disposition |
| --- | --- | --- |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html), `crypto-bigint 0.5.5` | `opaque-ke 4.0.1` / `voprf 0.5.0` → `elliptic-curve 0.13.8` | **Production OPAQUE blocked.** The patched line is >=0.7.6; changing the transitive pin cannot satisfy the old API. Retain the separate remediated-source review; no local crypto patch or ignore. |
| [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), `rsa 0.9.10` | Arti via `tor-llcrypto` and `ssh-key-fork-arti` | **Open production transport gate.** No patched version is listed. The inspected Tor wrapper documents public-key verification for clients but also exposes private-key/signing methods. A complete selected-feature call-path review is still required; package presence alone neither proves exploitability nor justifies suppression. |
| [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html), `paste 1.0.15` | Arti paths including `slotmap-careful` and Unix `pwd-grp` | **Open maintenance finding.** Upgrade upstream dependency paths or record a narrowly scoped adoption decision before production. This is an unmaintained notice, not a reported cryptographic vulnerability. |
| [RUSTSEC-2026-0441](https://rustsec.org/advisories/RUSTSEC-2026-0441.html), `pin-utils 0.1.1` | `spin_on` via Slint macros and Android Skia | **Open maintenance finding.** Track upstream replacement; do not silently fork or blanket-ignore. |

### Native graph and licensing route

- One SQLite FFI package resolves: `libsqlite3-sys 0.38.2`, through the shared `rusqlite 0.40.2` used by both the probe and `tor-dirmgr`. The bundled SQLite feature is active. No duplicate SQLite native package was found.
- One Rustls version resolves: `0.23.46`, with `ring`, `std`, `tls12`, and logging. `tor-rtcompat 0.48.0` uses Tokio/Rustls. Neither OpenSSL/native-TLS packages nor the AWS-LC provider occur in the selected target package inventories. `run_probe` explicitly installs the Ring provider; this is not evidence of an established live Tor connection.
- Windows uses Slint's software renderer and has no selected Skia path. Android selects `i-slint-renderer-skia 1.18.1` → `skia-safe` / `skia-bindings 0.153.3`. Its prebuilt/native artifacts need their own notices and source inventory; their MIT Rust wrapper metadata is insufficient.
- `libsignal-protocol`, `libsignal-core`, `libsignal-debug`, and `signal-crypto` retain commit `850942581c06fa65c0323fd52029afa02fa1a1ba`. Their `spqr 1.6.0` dependency is pinned in the lockfile to `06959b4708f9b7b1e94d0f8cc835f3958c077e94`. Both Git repositories are explicitly allowed; unexpected Git/registry sources fail the source check.
- Select AGPL-3.0-only for Mestor/Signal packages, GPL-3.0-only for Slint, and a permitted SPDX branch for other packages as checked by `deny.toml`. Preserve MPL file notices/source where applicable, Ring's ISC/Apache/BoringSSL notices, bundled SQLite provenance, and the exact Skia third-party inventory. A complete corresponding-source bundle, native notices, and license texts are still required before external distribution. No binaries are published by this task.

**Task 6 result: audit executed with open findings; adoption gate remains blocked.** Windows/Android build results can advance independently as private probe evidence. Production password/backup integration and release claims must wait for the unresolved adoption and runtime gates.

## OPAQUE remediation continuation — 2026-11-06

The previous Task 6 snapshot above describes commit `58e8069`. The current [machine-readable ledger](dependency-validation.json), schema 2, distinguishes selected-target findings from full-lockfile findings after this migration.

### Source and graph decision

The official release list and `git ls-remote` were checked again. The remediation commit `027abbc91115baa38b70ad3af7f5a22f072f978b` remains upstream HEAD; the v4.1.0-pre.2 **tag** still resolves to `bc588b149eccec77914e38dd29a6a17b47018bfa` and does not contain this migration. The package still identifies itself as `4.1.0-pre.2`, so the full Git revision in the manifest and lockfile is authoritative. No newer stable remediation was found.

The platform probe now explicitly pins that Git revision with `default-features = false` and only `ristretto255,argon2,std`. Its normal path is:

```text
opaque-ke @ 027abbc9
  -> elliptic-curve 0.14.3 -> crypto-bigint 0.7.10 / ctutils 0.4.8
  -> voprf 0.6.0-pre.2 -> elliptic-curve 0.14.3
  -> argon2 0.6.0
```

The upstream [migration changelog](https://github.com/meta/opaque-ke/blob/027abbc91115baa38b70ad3af7f5a22f072f978b/CHANGELOG.md) and manifests were inspected, including the RNG, SHA/digest, buffer, and Argon2 changes. The fixture uses `rand 0.10.3`, `sha2 0.11.1`, Ristretto255/SHA-512/TripleDH, and explicit Argon2id v0x13 with 19,456 KiB, two iterations, one lane. Those are **functional-test parameters**, not measured production defaults. Serde, other curve/signature suites, and KEM remain disabled in this candidate. No PAKE or cryptographic primitive was implemented locally.

`deny.toml` now allows the official Meta OPAQUE Git source, with an immutable manifest `rev`; no advisory ignores were added. The lockfile change was limited to the candidate migration and its required graph changes. Signal/Slint/Arti pins were retained. The resulting lock SHA-256 is `B6F97812AABCC6CE8417E01B89E010CCE146B7054FF0CD7FC0BD307BB5A9A25B`.

### Executed acceptance evidence

- The existing remediation checkout remained at the expected commit with a clean tracked tree. Explicit workspace exclusions let the independent upstream package run without modifying its sources or lockfile. `cargo +1.98.1 test --manifest-path .validation/upstream/opaque-ke-fixed-review/Cargo.toml --locked --no-default-features --features ristretto255,argon2,std --lib` passed **84 tests**, including the RFC 9807 vector dispatcher and `ksf::tests::argon2_matches_0_5_3_output`. The test phase took 13.38 seconds; this is not a KSF benchmark.
- `crates/platform-probe/tests/opaque_candidate.rs` adds **six host acceptance tests**. They exercise registration and login through serialized wire messages and saved client/server handshake state, a synthetic password-record file reload and repeated login, matching client/server session keys, recovery of the same enrollment export key, wrong-password rejection, separate context/client-identity/server-identity mismatches, changed KSF parameters/credential identifier, and rejection of an unexpected pinned server key. Independently randomized registrations use the **same server setup, identities, password, credential ID, and KSF** and must yield different export keys. No keys are printed by assertions.
- The trusted server key in these fixtures is local synthetic test data. The helper returns an export key only after client AKE verification, pin checking, and server verification of the client's final message. This is not a network trust bootstrap, a service-key rotation policy, or a production authentication adapter.
- Both native Android ABI builds and Gradle APK packaging pass with the new locked candidate. Windows formatting, Clippy, and full probe tests are recorded in the updated [platform report](../build/platform-probe.md). Host acceptance tests were not executed as Android crypto tests; Android startup only exercises the existing storage/UI probe.

The remediated API retains `Identifiers`, client finish KSF/context parameters, and server login start/finish parameters. Inspection of `src/key_exchange/tripledh.rs::finish_ke` confirms it still checks the MAC saved in KE2 state without recomputing context/identity from finish-time arguments. The binding caveat in the historical API review remains applicable.

### Audit result and remaining gates

The revised audit script queries every locked `crypto-bigint` version explicitly. This avoids an ambiguous package selector concealing an old or new path.

| Check | Result |
| --- | --- |
| Selected Windows / Android arm64 / Android x64 package trees | Only `crypto-bigint 0.7.10` is active; 597 / 603 / 604 unique package lines respectively |
| Target-filtered cargo-deny | **Exit 1**, three open findings: RSA vulnerability, `paste` maintenance, `pin-utils` maintenance; zero license/source errors |
| Full-lockfile cargo-audit | **Exit 1**, still reports both vulnerability IDs and the maintenance warnings |
| Old `crypto-bigint 0.5.5` | Retained as an inactive optional dependency through `ssh-key-fork-arti 0.6.7` → P-256/P-384/P-521 0.13 → `elliptic-curve 0.13.8`; inverse selected-tree query prints nothing |

The old optional graph was verified through Cargo metadata and the SSH package's optional curve declarations. It was not manually deleted from `Cargo.lock`, suppressed, or described as fixed globally. Enabling SSH ECDSA or otherwise changing features/targets requires a fresh audit; the raw audit gate remains red.

RSA remains open: the inspected `tor-llcrypto` wrapper exposes private-key generation/signing, and `tor-key-forge/src/ssh.rs` accepts/imports RSA keypairs. Its presence cannot be dismissed based solely on the public verification use case or an outdated module comment. A complete selected-feature call-path disposition and the two maintenance decisions remain future work.

**Decision:** select the remediated revision for private probe validation only; reject the old OPAQUE candidate. Production authentication/backup adoption remains deferred because the revision is unreleased, VOPRF is pre-release, physical ARM64 KSF measurements and application trust/rotation contracts are missing, and audit/distribution gates remain open. Passing functional tests does not establish constant-time behavior on supported CPUs or replace external cryptographic review.

## Signal session and storage characterization — 2026-11-06

The pinned libsignal revision is unchanged. The upstream `--test session` integration suite has now executed: **28 pass, 2 upstream-ignored slow cases, 0 fail**. The earlier Task 3 statements about integration tests being source-reviewed only describe that earlier `--lib` run. Seven new Mestor host fixtures add bidirectional prekey/ratchet messages, transport deserialization, real SQLite session close/reopen, delayed/out-of-order delivery, replay/tampering rejection, identity-pin rejection, and injected store failures. All seven pass; the full workspace has 14 passing integration tests.

The receive-failure fixture confirms a production integration constraint: when SQLite refuses the new session write, libsignal returns a callback error and stores no session **but still consumes the one-time EC prekey**. This is evidence of partial upstream callback mutation, not successful application rollback. A production adapter must provide the multi-store/session/inbox/outbox transaction boundary already required by the roadmap. No production storage adapter or application messaging capability was added.

See [executed Signal evidence](../build/signal-candidate.md) for exact test names, source anchors, the two ignored tests, logs, and limits. Only synthetic session blobs are persisted in these fixtures; identities/prekeys remain in memory, and no protected storage or full-process restart is established. `async-trait 0.1.92` and aliased `rand 0.9.5` were added as direct **development** dependencies already present in the lockfile. No package versions or production features were upgraded. The refreshed lock SHA-256 is `B4CA5675E3B04637B2F992F158772225186A3003AA42B62267FFC89DD96A06D0`; current audit results remain three selected-target findings and two full-lockfile vulnerability IDs, with no ignores.

**P0.3 host validation is complete; adoption remains conditional.** These results do not close the RSA/maintenance findings, real ARM64 verification, cryptographic review, licensing/native source-offer obligations, or application transactional-storage gates.

## P0.4 implementation decisions — 2026-11-06

[ADR 0001](adrs/0001-platform-dependencies.md) records the bounded RSA source review, the two maintenance decisions, the selected dependency/license routes, and the release holds. It adopts the official pinned dependencies for private implementation while preserving the failing raw audits and the A2/A5 integration requirements. No advisory is described as globally fixed or ignored.

The client handshake's identified RSA operation is public signature verification. Private signing/key-import helpers are also compiled, including `tor-netdoc/encode`; the inspected client startup/channel/circuit/onion-client paths did not identify a private-operation caller. `tor-proto/relay` is disabled. This review is scoped to the recorded source hashes and feature sets, not a complete call-graph proof or permission to expose generic key-manager/relay APIs. Actual A2 wiring must be reviewed again.

`tools/validation/check-dependency-boundaries.ps1` reproduces the feature/source boundary for 13 packages and 19 source files. The fresh three-target run passes; a captured Windows report with `relay` added to `tor-proto` fails as expected. `collect-distribution-inventory.ps1` produced 639 normal/build package entries and 991 license texts, with 101 missing local top-level/REUSE texts explicitly reported. The root `LICENSE` supplies the already-declared AGPLv3 text without changes. Native/nested notices and complete corresponding source are still required before distribution.

The tracked [adoption record](dependency-adoption.json) records the policy/inventory hashes and decisions. The raw [audit record](dependency-validation.json) remains separate and red. P0.4's engineering decision record is complete for starting crypto-independent A1 work; overall release readiness, physical ARM64 evidence, and production authentication/transport adoption are not complete.

## A1 graph extension — 2026-11-06

A1 adds the local dependency-free `mestor-protocol` crate and `mestor-server`, whose only dependencies are that protocol crate, Tokio 1.54.1, and tracing 0.1.44. Tokio I/O/sync/signal/macros are enabled; `tokio-macros 2.7.2` is the only new registry package. Existing dependency versions are retained. The workspace boundary check passes and the whole-workspace audit still has the three known selected-target findings, with zero license/source errors and no ignores. The refreshed schema-3 [ledger](dependency-validation.json) records the new lockfile and distinguishes the focused Linux server graph.

For the Linux server/protocol graph, `cargo deny --locked --format json --target x86_64-unknown-linux-gnu --exclude mestor-platform-probe check advisories licenses sources` exits 0: zero errors, with warnings only for unused workspace allow-list entries. This scopes the audit to the independent server shell; it does not waive or hide findings in the full workspace audit. The Linux server/protocol check passes; Linux linking/runtime and Tor/account integration remain unverified. The P0.4 distribution inventory is an earlier baseline snapshot and must be regenerated before distribution. Full execution evidence is in [A1 server validation](../build/a1-server.md).

## A2 transport increment — 2026-11-06

The local `mestor-embedded-tor` package reuses the reviewed Arti feature set and
already-locked dependencies, with no third-party version upgrades or new registry
packages. Direct `tor-hscrypto` access is limited to v3 identity/public-key parsing;
`tor-rtcompat` supplies the reviewed runtime; Windows storage uses the already-locked
windows-sys 0.61.2 security APIs. The wrapper exposes no generic Arti/key-manager/RSA
operations. See the [actual application entry-path and storage review](embedded-tor.md).
This bounded integration review does not establish a complete private-RSA call graph
or close the upstream vulnerability.

The full audit was rerun with lock SHA-256
`9C509DF814FA5DAF33396746321D5C61FB9517F274AAF1CABF90D1031C6FC165`.
The schema-4 [ledger](dependency-validation.json) records 927 metadata packages and
the same three selected advisory errors, zero license/source errors, and matching
three-target source/feature boundaries. Existing advisory IDs and the inactive old
crypto-bigint lockfile path remain unchanged. The P0.4 adoption/inventory file is
still its historical snapshot, not current distribution evidence.

Because the workspace now contains a real client package, the focused Linux server
check must exclude **both** `mestor-platform-probe` and `mestor-embedded-tor`:
`cargo deny --locked --format json --target x86_64-unknown-linux-gnu --exclude mestor-platform-probe --exclude mestor-embedded-tor check advisories licenses sources`.
It exits 0 with the same unused-allowance warnings. The full workspace audit remains
red and separate. Real Windows and Android x64 shell-process onion exchanges pass;
production native lifecycle, channel binding, Linux deployment, physical ARM64,
resource measurements and distribution holds remain open. See [network evidence](../qa/networking/a2-transport.md).

## A2 authenticated-channel increment — 2026-11-06

The new local `mestor-service-channel` adds `tokio-rustls 0.26.4` (default features
disabled, Ring selected) as the only new registry package; existing dependency
versions remain pinned. Rustls configurations explicitly use Ring, TLS 1.3, private
service roots, exact SAN/ALPN, and no resumption/early data. Ed25519 is the initial
server signing-key profile. The normal Linux server graph contains no Arti/RustCrypto
RSA path; its focused audit excludes development dependencies and both client/probe
workspace packages. Synthetic OPAQUE remains a service-channel dev dependency.

The full audit was rerun with lock SHA-256
`46A85073B12AD18EE75CDDE1BEF5225EAFB8466A3C90FDCF08C630A41352B973`:
929 metadata packages, the same three selected advisory errors, and zero license/source
errors. Existing source/feature checks pass. The current [ledger](dependency-validation.json)
records the focused server **graph audit**, not a successful Linux compile: Ring's
native build could not find the GNU Linux cross compiler on this Windows host.
Earlier A1 Linux checks and P0.4 distribution inventories remain historical scopes.

[ADR 0002](adrs/0002-authenticated-service-channel.md) and the
[channel contract](../protocol/service-channel.md) record service trust and binding
choices. Ten new channel tests include real TLS/OPAQUE synthetic interoperability;
the workspace passes 67 tests. Real Windows and Android x64 shell-process TLS/onion
exchanges and wrong-CA failures pass. No real account endpoint or production OPAQUE
adoption is enabled; [execution evidence](../qa/networking/a2-service-channel.md)
retains the Linux-toolchain, native lifecycle, physical-device and release holds.

## Native Linux server qualification — 2026-11-06

The missing Windows GNU cross compiler is now avoided by building and running
directly on the existing Ubuntu 26.04.1/WSL2 environment. Rust 1.98.1/GCC 15.2.0
pass 45 selected-package tests, Clippy and release linking. A Linux onion sidecar
and Linux release server pass Windows embedded-Arti/TLS controls and controlled
restarts. The source/feature boundary and both Android checks pass. No Cargo version,
feature or lockfile change was made; the previously recorded raw findings remain.

[The artifact ledger](../build/linux-server-validation.json) and
[Linux execution report](../qa/networking/a2-linux-server.md) extend the current
audit ledger with native build/runtime scope. The verified Linux expert bundle is
a QA hosting tool, not an application distribution. Local WSL qualification and an
idle/light RSS observation do not establish external VPS capacity, native app lifecycle,
physical ARM64 support or complete source/notice/distribution compliance.

## Debug native network qualification — 2026-11-06

The opt-in platform-probe feature references the existing local embedded-tor,
service-channel and protocol crates plus already-pinned serde_json. Cargo.lock adds
only these four dependency edges, with no new package version/source. Default target
package/feature reports remain byte-identical. The refreshed audit ledger uses lock
SHA-256 `8635FA6873897A194D3ADCB1A3B28AA6B69495B0479EF0AF32F179FD521A9E5B`,
929 metadata packages, the same three selected advisory errors and zero license/source
errors. The three-target reviewed source/feature guard passes; no advisory ignore
was introduced. The P0.4 distribution inventory remains a historical snapshot.

The feature is debug-only and embeds only an operator-provisioned public QA record.
[Native app evidence](../qa/networking/a2-native-app.md) now covers Windows and Android
x64 startup/cache/CA/revision controls and Android emulator lifecycle/network faults.
The private-app probe does not enable OPAQUE accounts, close production adoption,
qualify physical ARM64, supply full traffic inspection or satisfy distribution holds.
