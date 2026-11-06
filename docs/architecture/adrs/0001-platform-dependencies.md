# ADR 0001: Dependency choices for private implementation

Date: 2026-11-06. Status: **accepted for private implementation; external distribution and production authentication remain gated**.

## Decision and scope

Use Rust 1.98.1, Slint 1.18.1, Arti 0.48.0 with the reviewed client feature set, libsignal v0.106.2 at `850942581c06fa65c0323fd52029afa02fa1a1ba`, and OPAQUE at `027abbc91115baa38b70ad3af7f5a22f072f978b`. The source/lock ledger and platform reports record the exact features, licenses, tests, native toolchain, and remaining target work.

These choices settle the dependency baseline needed to implement A1's bounded framing and server shell. They do not authorize shipping the probe, processing real account credentials, or treating the raw advisory gates as passing. A5's production OPAQUE integration still requires the service trust contract, supported-device KSF measurements, and a fresh revision/advisory review. A3/M3 must supply the transaction boundary demonstrated by the Signal failure tests.

| Component / finding | Decision | Revisit condition |
| --- | --- | --- |
| Arti / RSA | Retain the official client dependency for private implementation under the reviewed feature/source boundaries below; no local cryptographic patch | Before A2 live Tor acceptance, any feature/source change, or any RSA private-key use |
| `paste 1.0.15` | Retain pinned transitive build dependency for this baseline; track upstream migration rather than adding a local fork | Next Arti/Slint upgrade and before alpha distribution |
| `pin-utils 0.1.1` | Retain pinned transitive dependency through `spin_on`; current use was reviewed below | Any new consumer/projection macro/WGPU feature, next Slint upgrade, and before alpha distribution |
| OPAQUE v4.0.1 | Rejected; its selected graph used the affected old bigint path | Do not restore it |
| Remediated OPAQUE source | Selected for synthetic/private implementation validation; unreleased source and pre-release VOPRF are explicit risks | Before production account/backup use; recheck stable upstream alternatives and target measurements |
| libsignal | Adopt the pinned Rust API for implementation; third-party use is unsupported upstream and AGPL applies | Revision/API changes, transactional adapter acceptance, and distribution review |
| Slint | Adopt GPL-3.0-only branch for the existing AGPL project route | Native asset inventory, source bundle, or distribution model changes |

The repository maintainer owns these follow-ups. No advisory ID was added to an ignore list; `cargo audit` and target-filtered `cargo deny` remain failing with their raw findings preserved.

## RSA exposure review

[RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) concerns private-key timing leakage; no patched version is listed. Moving blindly to another affected RSA version or enabling an unrelated TLS provider does not remediate it.

The inspected published Arti packages identify upstream source commit `7c038125baef924a4bf287429c192c5af606f79c`. The review used their installed source and actual per-target `cargo tree --format '{p}|{f}' -e normal,build` reports, rather than Cargo metadata's broader optional-feature view.

- The [client channel handshake](https://docs.rs/crate/tor-proto/0.48.0/source/src/channel/handshake.rs) extracts the relay's **public** RSA key and decodes/verifies its RSA-to-Ed25519 cross-certificate. The [RSA wrapper](https://docs.rs/crate/tor-llcrypto/0.48.0/source/src/pk/rsa.rs) uses the public `verify` API for that operation.
- Private helpers are also compiled: `tor-llcrypto::rsa::KeyPair` can generate/import/sign; `tor-key-forge`/`tor-keymgr` accept RSA private-key types; `tor-cert` exposes `EncodedRsaCrosscert::encode_and_sign`; and `tor-netdoc` exposes router/authority document signing. `tor-netdoc/encode` is **enabled**. Their presence was not dismissed based on an outdated module comment.
- Searches of the selected Tor package sources found the cross-certificate signing caller in relay test support, with `tor-proto::relay` gated by the **disabled** `relay` feature. Router/authority signing callers found in the reviewed packages are encoding helpers/examples/tests. No RSA signing/decryption caller was identified in the reviewed `arti-client`, `tor-hsclient`, `tor-chanmgr`, or `tor-circmgr` source paths. This is bounded source review, not a mechanically complete call-graph or constant-time proof.
- `tor-llcrypto/hsv3-service` is active through shared dependencies even though `arti-client/onion-service-service` and relay roles are not. Feature names in lower-level packages must not be treated as proof that an application service role is active or absent.

**Required application boundary:** A2 must wrap the Tor client in a client-only transport API with fixed service configuration and private persistent state. Do not expose generic RSA key import/generation/signing, relay/authority configuration, or key-manager RPC through user/network commands. Test this actual integration before closing the production RSA disposition. The current probe does not establish live onion runtime behavior.

`check-dependency-boundaries.ps1` checks the exact reviewed feature sets for 13 packages on all applicable targets and hashes 19 reviewed source files. A captured report with `tor-proto/relay` added was rejected in a negative check. Any change requires review; a passing boundary check **does not mean the advisory is fixed or that runtime reachability has been proved**.

The existing `audit-dependencies.ps1` now runs this boundary check and records its result alongside the raw audit reports. A changed boundary does not suppress subsequent advisory collection; the overall command fails for either boundary drift or open raw findings.

## Maintenance findings

[`paste`](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) is an archived proc-macro dependency used while compiling Arti paths, including `slotmap-careful`; Unix-only `pwd-grp` is present in the wider lock graph. This is a maintenance notice, not a report that the macro has a known runtime vulnerability. Its build-time execution and generated code still require source provenance and upgrade review. Retain the pinned upstream graph rather than silently substituting a differently named macro crate.

[`pin-utils`](https://rustsec.org/advisories/RUSTSEC-2026-0441.html) is archived. In the reviewed selected graph its consumer is `spin_on 0.1.1`, which uses `pin_mut!` for a local owned future; no projection macro use was found there. `slint-macros` invokes it while compiling UI definitions. Skia's WGPU 29/30 surface modules also call it, but those renderer features are disabled in the reviewed Android feature set. `spin_on` remains a selected dependency. This bounded usage review does not justify future projection/renderer consumers without re-review.

Both notices remain visible in raw audits. Prefer maintained upstream dependency changes; if either becomes a release blocker with no acceptable upstream route, reject or replace the parent library through a new decision rather than blanket-ignoring findings.

## Licensing and release boundary

The existing AGPL-3.0-only package route is now accompanied by the unmodified root [LICENSE](../../../LICENSE), copied from the pinned upstream AGPL license text. Slint's [published license choice](https://github.com/slint-ui/slint/blob/372cf0ee5577c3dfec309a45e7b778ba4e81b734/LICENSE.md) permits selecting GPLv3; no commercial or royalty-free rights are assumed here. Package metadata/license-policy checks pass, but they do not establish complete native notices or corresponding source.

The collector produced an inventory of **639 selected normal/build packages**, **991 copied license texts**, and **101 packages without local top-level/REUSE texts**. Missing text is a collection gap, not a declaration that those packages have no license. The generated manifest and Markdown index are under `.validation/distribution/<lock-sha>/`; [distribution.md](../../operations/distribution.md) gives the reproduction command and remaining work.

Skia's available 29-line `LICENSE_SKIA` covers Skia itself, not a verified complete third-party inventory. Ring's top-level license also refers to nested once_cell texts; bundled SQLite has separate native provenance. Those and the missing package texts must be resolved against immutable upstream sources before distribution. No binary/source release bundle is approved by this ADR.

## Plan consequence

P0.4's **engineering decisions are recorded**; the source/feature boundary and disclosure tooling make them reviewable. A1's crypto-independent protocol/server-shell work may proceed. P0's full exit and the release gates remain open for the unverified physical ARM64 work, actual transport/account integration dispositions, and complete distribution evidence. P0.4 completion must not be represented as a clean security audit or alpha release readiness.

The subsequent A2 integration's bounded role/source review and live onion evidence
are recorded in [the adapter boundary](../embedded-tor.md). [ADR 0002](0002-authenticated-service-channel.md)
selects application TLS 1.3/private-CA trust and channel binding for private
implementation. The TLS server signs with Ed25519 through Ring, not the affected
RustCrypto RSA crate. These increments do not close raw findings, prove exhaustive
private-operation unreachability, or adopt production OPAQUE/account use.
