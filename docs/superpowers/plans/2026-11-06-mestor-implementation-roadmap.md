# Mestor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a working Windows and Android private alpha of Mestor with password accounts, accessible CAPTCHA-protected registration, embedded Tor, verified contacts, E2EE text, and durable offline delivery.

**Architecture:** Two native Slint applications share a Rust client core and embedded Arti transport. A single Linux Rust process hosts separate identity/authentication, exact-directory, CAPTCHA, invitation, and mailbox modules backed by SQLite. Account identity, device authorization, authentication, and E2EE session state have explicit boundaries.

**Tech Stack:** Rust, Slint, Tokio, Arti, SQLite/rusqlite, Serde/Postcard, tracing, a verified RFC 9807 OPAQUE implementation, an established Signal-style E2EE implementation, Windows device protection, and Android Keystore/lifecycle bindings.

---

## How to execute this plan

This is the product-level implementation roadmap. The linked [platform-validation plan](2026-11-06-mestor-platform-validation.md) is the first executable subproject. Subsequent subprojects below have concrete file ownership, task order, failure tests, and completion gates. Expand each into a code-level plan after its entry gate fixes the selected dependency APIs; do not fabricate crypto adapter implementations against an unvalidated library.

The [design baseline](../specs/2026-11-06-mestor-design.md) records confirmed choices and engineering defaults separately. The full original brief remains the requirements source; the Windows/Android/private-alpha/one-device decisions narrow its first release. No source code, APK, server binary, benchmark, or runtime acceptance evidence is delivered by this planning task.

## Scope and proposed defaults

| Item | First alpha | Expansion |
| --- | --- | --- |
| Client platforms | Windows x86-64; Android arm64; Android x86-64 test build | Linux client; other ABIs after measurement |
| Users | Small private test group; configurable enrollment cap, initially 25 | Public enrollment after separate operational review |
| Devices | One authorized device generation per account | Explicitly authorized simultaneous devices |
| Communication | Exact discovery, invitations, one-to-one text, offline queue | Encrypted attachments, independent providers |
| Server | One Rust process, SQLite, Linux VPS | Separate directory/mailbox deployment using the same contracts |
| CAPTCHA | One spatial challenge family plus an accessible verification route | Additional puzzle families after evidence of benefit |
| Recovery | Account identity recovery, safe device handoff, explicit lost-device handling | Additional recovery methods after a separate design |
| Excluded | iOS, calls, groups, public channels, browser UI, cloud auth/CAPTCHA | No implied commitment |

The 25-user cap is a bounded alpha configuration, not a capacity benchmark. The source brief's 1-vCPU/approximately-1-GB VPS is a measurement target, not a throughput promise. Android notification delivery is subject to OS scheduling; reconnect-on-resume is mandatory. If participant networks block ordinary Tor, bundle and test an appropriate bridge/transport path before including those participants; never use a direct application-network fallback.

## File and ownership map

All paths are relative to the repository root. Avoid making every logical module its own crate initially.

| Path | Responsibility |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` | Workspace, reviewed dependency versions/features, common toolchain |
| `crates/protocol/src/{frame,account,session,directory,invitation,mailbox,error}.rs` | Versioned bounded messages and stable public contracts; no storage/network implementation |
| `crates/authentication/src/{opaque,session,binding}.rs` | Thin maintained-library integration, authenticated context, session/device proof |
| `crates/identity/src/{account,device,backup,recovery}.rs` | Ownership identity, device authorization, client-encrypted backup format and wrappers |
| `crates/captcha/src/{challenge,geometry,verify,limits}.rs` | Bounded challenge generation and authoritative verification |
| `crates/embedded-tor/src/{client,config,reconnect}.rs` | Arti initialization, onion-only application connections, persistent Tor state |
| `crates/server/src/{main,config,dispatch,limits}.rs` | One production server entry point and bounded request dispatch |
| `crates/server/src/accounts/` | Atomic registration, credentials, backup revisions, rename, deletion, device replacement |
| `crates/server/src/directory/` | Exact canonical lookup and discovery settings |
| `crates/server/src/invitations/` | Bounded invitation storage/authorization; no ordinary chat submission permission |
| `crates/server/src/mailbox/` | Ciphertext queue, capabilities, idempotency, quotas, expiry, ACK |
| `crates/server/src/db/` | Bounded SQLite worker, migrations, transactions, crash/fault hooks |
| `crates/contacts/src/{state,requests,verification}.rs` | Persistent contact state and pinned identity policy |
| `crates/messaging/src/{crypto_adapter,send,receive,receipts,session_reset}.rs` | Established E2EE adapter and reliable message state transitions |
| `crates/client-storage/src/{db,secrets,session_store,outbox,inbox,history}.rs` | Protected client data and atomic crypto/queue persistence |
| `crates/client-core/src/{account,contacts,chat,sync,settings}/` | Shared use cases, bounded background tasks, and UI commands/events |
| `crates/native-ui/ui/{app,account,captcha,home,chat,settings}.slint` | Shared native screens and responsive behavior |
| `crates/native-ui/src/{lib,models,controller}.rs` | UI event-loop adapter; no crypto or blocking I/O in callbacks |
| `apps/windows/src/{main,secure_store}.rs` | Windows startup, platform secret protection, packaging integration |
| `apps/android/src/{lib,lifecycle,secure_store,notifications}.rs` | Native activity, lifecycle and minimal Keystore/notification bindings |
| `apps/android/android/` | Manifest, pinned Android packaging/build wrapper, signing configuration references |
| `migrations/server/`, `migrations/client/` | Separately versioned server and client schemas |
| `tests/system/src/{registration,recovery,contacts,offline,revocation,networking}.rs` | Headless integration scenarios with deterministic clocks/fault injection |
| `tests/fixtures/` | Public synthetic inputs and interoperability vectors; no real secrets |
| `tools/validation/`, `tools/qa/` | Reproducible build, network, device, and resource-check commands |
| `deployment/{systemd,tor,config}/` | Non-root Linux service, onion hosting, quotas, recovery instructions |
| `docs/{architecture,protocol,security,build,operations,qa}/` | Trust boundaries, wire/state formats, recovery guarantees, executed evidence |
| `benchmarks/` | Repeatable client/server load and resource workloads |

Create folders only when a task first uses them. The `mestor-platform-probe` validation package is not a production application or a security implementation.

## Cross-component contracts to settle before account code

1. **Identity:** a random stable account ID; a stable account ownership key; a separately authorized active-device key/generation; and E2EE library-specific identity/session material. A username is never a key or a credential identifier.
2. **Trust:** pinned directory onion identity, protocol version, authenticated registration/login, and identity records signed/bound with vetted primitives. Pick and document the channel-binding construction; do not improvise a PAKE or use unauthenticated registration to bootstrap trust.
3. **Persistence:** all state changes caused by one accepted operation have one transaction boundary. SQLite work runs outside Tokio network tasks. Operation IDs are scoped and bound to request digests; same ID/different content is a conflict.
4. **Device fencing:** every authorized operation checks the current generation at its authorization/commit boundary, including operations on old open streams. Replacement atomically increments the generation and revokes old sessions/capabilities.
5. **Crypto/queue atomicity:** persisting a changed ratchet and its exact outgoing ciphertext/outbox entry is one local transaction. Receiving persists ratchet, protected history, dedup marker, and pending ACK before acknowledging.
6. **Capabilities:** invitation submission, accepted-contact submission, owner fetch, and owner ACK have distinct scopes. A mailbox provider never receives an account password, OPAQUE export key, or private messaging keys.
7. **Recovery:** identity backup is not a current-ratchet backup. Healthy-device handoff and lost-device recovery have separate protocols and tests. An account credential proof is restricted until the backup is successfully restored and replacement is explicitly committed.
8. **Resource bounds:** frame length, field length, challenge work, login concurrency, queues, skipped keys, pagination, mailbox size, and cleanup batches are all bounded before allocation. No public username listing or unrestricted prefix search exists.

## Subproject 0 — Platform and dependency proof

**Entry:** current empty project and design baseline. **Executable plan:** [platform validation](2026-11-06-mestor-platform-validation.md).

**Execution update, 2026-11-06:** Windows and both Android native probe builds pass, including the pinned remediated OPAQUE candidate. Its upstream suite passes 84 tests. The workspace now passes 14 integration tests: 6 OPAQUE, 7 Signal session/SQLite/failure-characterization tests, and 1 persistence test. The upstream Signal session suite passes 28 tests with 2 upstream-ignored slow cases. **P0.3 is complete for the selected host validation scope.** The Signal fixture demonstrates partial prekey consumption on a failed session write, so a production transactional adapter remains mandatory. The x64 Android emulator passes startup, touch input, and force-stop/relaunch checks. Selected-target audit findings remain one vulnerability and two maintenance findings; the full lockfile flags an inactive legacy crypto path. Physical arm64 runtime, production adoption, and distribution notices remain open. See [platform evidence](../../build/platform-probe.md), [Signal evidence](../../build/signal-candidate.md), and the [dependency ledger](../../architecture/dependencies.md). The Subproject 0 exit gate is not yet complete.

- [x] **P0.1 — Record tools and upstream evidence.** Create `docs/build/environment.md`, `docs/architecture/dependencies.md`, and a machine-readable version/commit ledger. Inspect the exact transitive graph, licenses, target support, advisories, and library maintenance. Record rejected options and why. Evidence and remaining release holds are recorded in the dependency ledger and [ADR 0001](../../architecture/adrs/0001-platform-dependencies.md).
- [x] **P0.2 — Prove native builds.** Build and launch the same small Slint screen on Windows and Android; compile/link Arti, OPAQUE, and the E2EE candidate in both target artifacts. A cross-compile alone is not a device runtime test. Windows and Android x64 emulator observations are recorded; physical ARM64 remains an explicit alpha qualification requirement.
- [x] **P0.3 — Run upstream crypto tests.** Exercise selected upstream OPAQUE/E2EE tests and vectors on the host. Demonstrate serialized-session round-trip and selected E2EE state behavior before fixing application key formats in the next subproject. Completed with the host results and explicit limits recorded in [Signal evidence](../../build/signal-candidate.md); this does not complete the production storage adapter.
- [x] **P0.4 — Close adoption decisions.** Record exact source revisions, enabled features, toolchain, distribution/license route, audit results, Android build route, and remaining runtime tests. If a library fails, evaluate another established implementation; never substitute placeholder encryption. [ADR 0001](../../architecture/adrs/0001-platform-dependencies.md) selects the pinned baseline for private implementation with source/feature checks; raw audit findings, production integration, and distribution holds remain explicit.

**Exit:** reproducible native screen on each target; adopted or explicitly rejected library candidates; a committed lockfile and dependency ADR; no unresolved blocker hidden behind a successful compile. Real onion transport and account interoperability are mandatory in Subproject 1.

**Engineering handoff:** the P0 evidence and private-implementation decisions now permit **A1 protocol framing/server-shell work**. The full product/release gate remains open. Physical ARM64 work may be carried into alpha qualification as allowed by the platform plan; A2's actual Tor integration and A5's production OPAQUE trust/parameter adoption must satisfy the explicit ADR holds before those flows are accepted. Passing feature checks or recording a disposition does not make the raw advisory audit pass.

## Subproject 1 — Tor-connected account foundation

**Entry:** P0 adoption decisions. **Output:** users register, log in, restore account ownership, replace devices, and find exact usernames using native applications through a real onion service.

### A1 — Protocol framing and server shell

- [x] Create `crates/protocol/src/frame.rs`, `error.rs`, and the account/session message types. Define explicit protocol versions, maximum frame length, per-message limits, request IDs, and typed error codes. Unknown major versions fail; unknown/unexpected state transitions fail without allocating large buffers.
- [x] Create the server dispatcher, configuration parser, bounded connection/task queues, shutdown path, and metadata-minimizing tracing policy. Secrets and ciphertext payloads are excluded from logs.
- [x] Add `crates/protocol/tests/framing.rs` with zero/oversized/truncated frames, invalid tags, excess nesting/field sizes, unsupported versions, and reordered handshake steps. Add fixtures to make client/server compatibility changes reviewable.
- [x] Verify: malformed requests return bounded typed failures; no panic or unbounded task spawn; old/new compatible fixtures round-trip. Commit the framing contract before consumers are implemented.

**A1 evidence, 2026-11-06:** protocol contract committed as `ee6bd52` before the server consumer. The workspace passes 44 tests (16 protocol, 14 server, 14 prior fixtures), formatting, and denied-warning Clippy. Real Windows loopback tests cover capacity, deadlines, malformed input, sequencing, logging canaries, and shutdown. Server/protocol Linux `cargo check` and the focused Linux server dependency check pass; Linux linking/runtime are not claimed. Account envelopes are draft bounded PAKE containers and all account operations remain unavailable. See [wire contract](../../protocol/framing.md) and [A1 execution report](../../build/a1-server.md). **Next: A2.**

### A2 — Embedded Tor and authenticated service connection

- [x] Implement `crates/embedded-tor` using one reusable Arti instance and private persistent state/cache directories. Only validated `.onion` application destinations reach this adapter. Test transports are test-only and unavailable in release configuration.
- [x] Add trusted-service configuration and the authenticated channel-binding construction selected by the dependency ADR. OPAQUE registration and export-key use must happen only after intended-service authentication. [ADR 0002](../../architecture/adrs/0002-authenticated-service-channel.md) and the [channel contract](../../protocol/service-channel.md) select TLS 1.3/private service CA/exact SAN and one-use RFC 9266 binding for private implementation; production account integration remains gated in A5.
- [x] Create `deployment/tor/torrc`, loopback-only server binding, and a manual Linux onion test deployment. A C Tor sidecar is acceptable for server hosting; clients must not require an external Tor installation. Qualified locally on Ubuntu/WSL2; external VPS operations remain separate.
- [ ] Test Windows and Android bootstrap, correct onion connection, wrong-service identity, network loss, cache reuse, suspend/resume, and explicit no-clearnet fallback. Store target/device/command/result under `docs/qa/networking/`.

**A2 transport increment, 2026-11-06:** the reusable client-only Arti adapter, bounded validated v3 destination configuration, private persistent directories, Windows ACL checks, and operator Hello/Ping harness are implemented. Real Windows and Android x64 **shell-process** onion exchanges pass; the initial Android timeout and permissive-shell cache-reopen rejection are retained in the [network evidence](../../qa/networking/a2-transport.md). A Linux torrc and [manual runbook](../../operations/onion-test-deployment.md) are checked in; no Linux host deployment is claimed. See the [adapter boundary](../../architecture/embedded-tor.md).

**A2 authenticated-channel increment, 2026-11-06:** trusted public-record loading, TLS-only server startup, matched onion/TLS destination, private-CA/SAN verification, bounded handshakes and one-use exporter contexts are implemented. The 67 host tests include real in-memory TLS/OPAQUE registration/login, cross-connection binding rejection, unexpected OPAQUE pin, certificate/ALPN/version failures and server admission/shutdown. Windows and Android x64 shell-process TLS-over-onion exchanges pass, and both reject a wrong CA. Both Android compile checks and source/feature checks pass. The new TLS Linux server check is blocked by missing GNU C cross-compilation for Ring; earlier A1 Rust-only evidence does not establish the new build. [Execution report](../../qa/networking/a2-service-channel.md). **A2 remains open:** Linux deployment/toolchain, native trusted provisioning/anti-rollback/startup/umask, app lifecycle/network-fault qualification and physical ARM64 runtime. Production OPAQUE/account operations remain unavailable pending A5.

**A2 Linux update, 2026-11-06:** native Ubuntu 26.04.1/WSL2 Rust/GCC checks pass 45 selected-package tests, Clippy and release linking. Linux C Tor forwards to the unprivileged Linux TLS server; Windows embedded Arti positive/typed wrong-CA controls and controlled server/host restarts pass. Regression fixes bring Windows to 69 tests; Android arm64/x64 checks and existing source/features pass. [Linux evidence](../../qa/networking/a2-linux-server.md). **A2 is 3/4 task groups complete.** Remaining: actual native app provisioning/lifecycle/network-loss and physical-device qualification. External VPS hardening/capacity, A5 and release holds remain open.

**A2 native app update, 2026-11-06:** opt-in debug Slint/NativeActivity qualification now embeds explicitly trusted public service metadata, checks a persistent revision high-water mark before Arti creation, and keeps one Tor worker across lifecycle generations. Windows native startup/cache reuse, typed wrong-CA rejection, downgrade rejection and higher-revision recovery pass. Android x64 additionally passes real Activity pause/resume, pending-request cancellation, network loss/recovery and cold-process cache reuse; its actual 0077 creation mask/private files are verified. Both Android ABI builds and feature Clippy pass; host checks pass 69 default / 73 feature tests. [Native evidence and limits](../../qa/networking/a2-native-app.md). **A2 remains 3/4:** Windows native loss/power resume, complete traffic/no-bypass inspection, physical ARM64 and production trust-update/rollback qualification remain open. The debug revision guard is not platform-backed rollback protection; no account endpoint or release gate is enabled.

**A2 Windows lifecycle update, 2026-11-07.** The native debug probe receives Windows suspend and automatic resume notifications. Callback tests cover cancellation and preservation of manual pause. Live Windows checks pass pause, ignored retry while paused, onion service outage, recovery on one Tor instance and normal close. The outage sample covers 142 process socket snapshots and zero loopback fallback accepts after two positive listener checks. Host checks pass 69 default and 74 feature tests. Both Android feature Clippy targets pass. **A2 remains 3/4.** Actual Windows S3 and adapter loss, full target traffic/DNS coverage, physical ARM64 and production trust-update/rollback qualification remain open. The 2026-11-09 recheck verified Windows headless transport before and after an outage with zero accepts on both application-port loopback listeners during the outage. [Windows lifecycle evidence](../../qa/networking/a2-windows-lifecycle.md) and [outage recheck](../../qa/r2-network-storage.md#windows-transport-recheck-with-the-accepted-adapter-state).

**A2 Android API 35 recheck, 2026-11-09.** The account app reported the service offline on a challenge request while the isolated onion host was stopped. Both guest DNS/TCP controls passed, with zero observed onion DNS questions or service-port SYNs in the outage window. The capture later hit its cap and reported aggregate drops. [Android outage evidence](../../qa/r2-network-storage.md#android-onion-host-outage).

**A2 Android reconnect follow-up.** An offline account operation now schedules a verified connection check. A second API 35 run observed no onion DNS questions or service-port SYNs in a drop-free outage capture. The same app process verified the onion service automatically 168 seconds after host startup and rendered a fresh challenge on request. Physical ARM64 and remaining target scenarios keep A2 at 3/4. [Reconnect evidence](../../qa/r2-network-storage.md#android-reconnect-after-an-account-request).

### A3 — SQLite schema and bounded database access

- [x] Add `migrations/server/0001_accounts.sql` for accounts, canonical/retired usernames, OPAQUE credentials, public identity records, encrypted identity backups, device authorizations, sessions, CAPTCHA challenges/authorizations, and operation receipts. Use uniqueness constraints, foreign keys, revision columns, and indexed expiry.
- [x] Add a bounded database worker and explicit transaction helpers in `crates/server/src/db/`. Configure SQLite WAL/busy handling, bounded backups, and durable-commit settings; document the actual crash guarantees selected.
- [x] Test migration from an empty database, foreign-key violations, concurrent same-username inserts, bounded worker saturation, rollback after each injected SQL failure, and reopening after process termination.

**A3 evidence, 2026-11-07.** The version-1 schema, bounded writer and operator backup command pass ten database tests on Windows and native Ubuntu/WSL2. Windows passes 79 default and 84 feature tests. Linux passes 55 selected tests, Clippy, release link and a live TLS shell startup/backup smoke test. Account operation handlers begin in A4/A5. A2 hardware and traffic qualification remains open in parallel. [Storage and execution evidence](../../build/a3-database.md).

### A4 — Spatial CAPTCHA and accessible registration route

- [x] Implement one procedural rotation challenge with bounded geometry and render-on-demand interaction. Start with keyboard/touch controls and quantized target tolerances; server state remains authoritative and CSPRNG-generated.
- [x] Default to 120-second expiry, three attempts, and fixed challenge/geometry/concurrency ceilings. Store authorization tokens hashed, bind them to one registration operation/context, and consume them atomically with account creation in the private qualification service.
- [x] Add a private-alpha nonvisual route using operator-approved, expiring, single-use registration authorization issued by a local administrative command. Document that it is an alternative verification route, not proof that a visual puzzle is accessible to blind users. It grants no account/session privileges by itself.
- [ ] Test valid/invalid/expired/exhausted challenges, reused solutions, reused tokens, cross-operation reuse, concurrent redemption, allocation ceilings, and rendering on a low-resource Android device. CAPTCHA is never required for login, recovery, sending, receiving, or ordinary settings.

**A4 update, 2026-11-08.** The TLS challenge, three-attempt and 120-second limits, local operator grant, scoped hashed storage and transactional consume helper pass backend tests. The Android x64 native debug probe passes touch and keyboard rotation plus rejected and accepted solutions against the Linux onion server. Both Android ABIs build. The A5 harness redeems a TLS CAPTCHA grant inside the account transaction and exercises rollback. A4 is 3/4 task groups complete. Low-resource physical Android qualification remains open. [Challenge evidence](../../protocol/registration-challenge.md), [A5 registration](../../protocol/registration.md).

**A4 API 35 recheck, 2026-11-09.** The offline account APK rendered both puzzle images with two emulated vCPUs and 2,532,416 KiB of guest RAM. Touch rotation and server rejection and acceptance passed. The injected Android arrow event did not move the puzzle in this run. [Android recheck](../../protocol/registration-challenge.md#api-35-emulator-recheck).

### A5 — OPAQUE and atomic registration

- [ ] Wrap the chosen maintained RFC 9807 implementation in `crates/authentication/src/opaque.rs`. Fix cipher suite, password-stretching parameters, service identity/context, and stable credential identifiers in protocol documentation. Benchmark stretching on the minimum Android test device before accepting the parameter set.
- [x] Define password input as untruncated UTF-8 with no silent normalization or composition rules; propose 12-character minimum for newly created passwords and a 1,024-byte ceiling for bounded work. Permit passphrases and long passwords; ensure registration/login/change/recovery apply the same encoding rules. Define a generic initial login response that maps canonical handles to stable credential IDs without making undiscoverable-account failures distinguishable through response shape.
- [x] For private qualification, generate ownership and device keys locally and encrypt the initial backup before activation. The server assigns the stable OPRF credential ID. One transaction consumes authorization, reserves the username, stores the credential, public record and encrypted backup, authorizes the device, and records the result.
- [x] Exercise registration through TLS in `crates/server/tests/registration.rs`. Cover absent or invalid grants, canonical name and grant races, reserved and invalid names, each enrollment write and deferred commit failure, lost replies, and conflicting receipt digests.
- [x] Check enrollment frames, TLS transport bytes, captured logs, and SQLite/WAL data for the synthetic password canary.

**A5 qualification, 2026-11-09.** The debug service uses a pinned OPAQUE adapter and an Argon2id test profile. A later synthetic login recovers the ownership backup through a verified channel. The normal server keeps account operations unavailable. TLS tests now prove exact UTF-8 preservation at the 1,024-byte ceiling across enrollment, login, password change and lost-password reset, including rejection of trimmed and normalized variants. A5 is 4/5 task groups complete. Physical ARM64 KSF measurements and production trust and dependency adoption remain open; host timing and an ARM64 test-binary link do not close that device gate. [Registration contract and evidence](../../protocol/registration.md).

### A6 — Login, local protection, and sessions

- [x] In the debug qualification service, implement generic authentication errors, bounded login attempts, session expiry and revocation, logout, and resume with device proof bound to the verified channel.
- [x] Add protected device seed storage with Windows DPAPI and Android Keystore wrapping. Keep it separate from portable ownership backups. Abort persistence if platform protection fails.
- [x] In qualification, a new device receives a recovery-scoped session. Login leaves the existing device authorization intact. Replacement commit belongs to A7.
- [x] Qualify wrong password and service context, token and proof replay, expiry, logout, protected-store errors, and synthetic native vault lock and redaction.

**A6 login increment, 2026-11-08.** The debug TLS service runs OPAQUE login with the enrollment profile, fake-record challenges, and signed session operations. Backend tests exercise wrong passwords and contexts, replay, expiry, logout, device revocation, and changed credential revisions. A6 is 2/4 task groups complete in the qualification scope. Windows and Android protected storage and app locking remain open. Production review still needs timing measurements and a decision on pre-authentication identifier exposure. [Login contract and test evidence](../../protocol/login.md).

**A6 device storage increment, 2026-11-08.** The client can persist a protected device seed before registration Finish and use it to sign login and session proofs. Windows DPAPI and Android x86-64 Keystore reopen and tamper checks passed. A6 is 3/4 task groups complete in the qualification scope. The vault enforces its locked state. App lifecycle and user unlock wiring, UI redaction coverage, and physical ARM64 runtime remain open. [Device storage contract and evidence](../../protocol/device-storage.md).

**A6 lifecycle increment, 2026-11-08.** The synthetic native vault locks on Windows focus loss and Android backgrounding and requires a new explicit unlock. Native Windows and Android x86-64 emulator checks passed. A6 is 4/4 task groups complete in qualification. Physical ARM64 and production account UI authentication remain open. [Device storage contract and evidence](../../protocol/device-storage.md).

### A7 — Recovery, password changes, and device replacement

- [x] Implement the qualification ownership backup envelope and authenticated retrieval. Wrap a random data key with a domain-separated OPAQUE export key. Validate account, service, ownership key, format and suite, and backup and credential revisions during recovery.
- [x] Implement current-password change as a revision-checked, retryable transaction updating the OPAQUE credential and ownership backup. Specify the lost-password proof and verifier storage separately.
- [x] Implement replacement preparation, protected local key use, and a generation-checked commit. Revoke old sessions at commit and resolve lost replies with the same signed change and a fresh channel proof.
- [x] Qualify recovery and reset through the server TLS integration suite. Cover stable ownership, stale or damaged backups, interrupted writes, competing commits, lost responses, old sessions, missing and valid recovery codes, and local retired-slot cleanup.
- [x] Document backup rollback limits and the identity and metadata returned by the account backup.

**A7 recovery increment, 2026-11-08.** A proof-bound recovery session retrieves and decrypts the ownership backup. The prior device remains active after retrieval. A7 is 1/5 task groups complete. Device replacement, credential rotation, and lost-password recovery remain open. [Recovery contract and evidence](../../protocol/recovery.md).

**A7 mutation increment, 2026-11-08.** Private qualification now supports device replacement and current-password rotation with atomic revocation and receipt retries. A7 is 4/5 task groups complete. Lost-password recovery key provisioning and the reset endpoint, end-to-end cleanup tests, and production approval remain open. [Recovery and account changes](../../protocol/recovery.md).

**A7 reset increment, 2026-11-08.** The recovery code provisions a public verifier and a wrapped ownership seed. A signed TLS challenge authorizes a single-use reset. The reset updates the password, backup, and device together. Version 1 databases can be backed up and migrated without dropping accounts. A7 is 5/5 in qualification. Production approval, physical ARM64 runtime, and native account-screen integration remain separate gates. [Recovery contract and evidence](../../protocol/recovery.md).

### A8 — Directory, privacy settings, and account maintenance

- [x] Qualify exact authenticated lookup with canonical ASCII usernames, system reservations, display names, discovery visibility, and bounded per-account and service quotas.
- [x] Qualify revision-checked username, display-name, and password changes, discovery settings, account deletion, and mailbox provider preference storage. Preserve stable identity and reserve retired handles.
- [x] Revoke active devices, sessions, and recovery access at account deletion. Queue bounded dependent-data cleanup and document server backup and retention behavior.
- [x] Test hidden accounts, exact case matching, rename races, stable identity, deleted-account access, cleanup rollback, and restart with a partially drained queue.

**A8 directory increment, 2026-11-08.** Active device sessions can look up exact discoverable handles and update their own display name and discovery setting with an account revision check. Hidden and unknown targets return the same error. A8 is 1/4 in qualification. Rename, deletion, mailbox configuration, and their tests remain open. [Directory contract and evidence](../../protocol/directory.md).

**A8 maintenance increment, 2026-11-08.** Rename preserves the account ID and ownership key. Revision-checked mailbox preferences and deletion pass through the same device-bound protocol. A durable cleanup queue survives a failed transaction and a writer restart. A8 is 4/4 in private qualification. Native account screens and cross-target workflow testing follow in A9. [Maintenance contract and evidence](../../protocol/directory.md).

### A9 — Native account screens and cross-target gate

- [x] Implement welcome, registration, CAPTCHA/accessible-route explanation, login, restore/replace confirmation, account settings, and exact search using shared Slint components. Marshal events onto the UI thread; never run Argon2, SQLite, crypto, or Tor bootstrap on UI callbacks.
- [x] Make Tor bootstrapping/offline/error/retry states visible, preserve safe user input on recoverable errors, and provide dark/light themes, keyboard navigation, touch targets, and readable accessibility labels.
- [x] Run the account workflow separately on Windows and Android against the real Linux onion deployment, then replace Windows with Android and the reverse while preserving the stable identity.

**A9 native qualification, 2026-11-08.** Windows and the Android x86-64 emulator registered, authenticated and used exact search against the Linux onion host. Both handoffs preserved the account ID and ownership key. An intentionally damaged backup left the healthy device active. Android now exposes the shared form and control labels, and its accessibility actions passed a full account workflow. The label, focus and redaction checks also passed with TalkBack active. A9 is 3/3 in private qualification. Physical ARM64 remains a separate alpha gate. [Native account evidence](../../qa/networking/a9-native-accounts.md).

**Exit:** all account tests pass; real target builds demonstrate the same protocol; corrupt recovery never evicts a healthy device; original acceptance items 1–9, 21, 25, 27, and account-related parts of 28–30 have recorded evidence. Messaging-specific assertions remain unclaimed.

## Subproject 2 — Contacts, E2EE, and durable offline text

**Entry:** account foundation passes; E2EE adapter/store behavior is validated. **Output:** two accepted contacts exchange encrypted text through durable mailboxes.

### M1 — Mailbox capabilities and storage

- [x] Create `migrations/server/0004_mailboxes.sql`, `crates/server/src/mailbox/{capability,store,quota,expiry,ack}.rs`, and protocol types. Separate invitation submit, accepted-contact submit, owner fetch, and owner ACK permissions. Store opaque message bytes and minimal routing information only.
- [x] Bind permissions to the relevant mailbox/contact and authorization generation. Revocation is checked inside the accepting transaction, not merely when a connection opens. Store token hashes; raw secrets stay client-side.
- [x] Set configurable defaults: 64-KiB maximum text envelope, 1,000 queued envelopes or 16 MiB per mailbox, 1-GiB global ciphertext ceiling, 50-item/512-KiB fetch pages, seven-day retention, and 100-item cleanup batches. The first reached limit wins. Measure and adjust these bounds rather than treating them as proven capacity.
- [x] Use stable scoped submission IDs and ciphertext digests: identical retry returns the existing receipt; changed bytes under the same ID conflict. Retrying never extends the original expiry. Keep bounded dedup/expiry receipts for 14 days and bound sender retry to seven days.
- [x] Test unauthorized access, scope confusion, quota exhaustion, duplicate/conflicting upload, loss of upload response, server restart, fetch pagination, lost ACK, wrong-item ACK, expiry, and block/replacement racing with commit.

**M1 qualification, 2026-11-08.** The built-in mailbox verifies generation and route authorization in the same transaction as queue access. Synthetic TLS tests cover maximum-sized envelopes, pagination, recovery from lost replies after reopening the server and database, and revocation on already open streams. M1 is 5/5 in private qualification. [Mailbox contract and evidence](../../protocol/mailbox.md).

### M2 — Invitations and contact trust

- [x] Create `crates/contacts` and `migrations/client/0002_contacts.sql`. Persist incoming/outgoing pending, accepted, rejected, removed, and blocked states. Encrypt/authenticate invitations with the selected established session mechanism; bind request ID, sender, recipient, expiry, and intended action.
- [x] Give invitations their own bounded queue and quotas. Accept grants ordinary submission permission; reject grants none; block revokes permission and prevents old requests from reopening the relationship. Reciprocal requests converge to one contact/conversation.
- [x] Implement fingerprint/QR verification and invitation links. Pin account keys and authorized messaging keys. Unexpected identity substitution stops automatic trust; a matching username is insufficient.
- [x] Test offline invitations across restart, duplicates, replay, accept/reject/block, reciprocal requests, contact removal, username rename, revoked capabilities, and a malicious directory returning changed keys for an existing contact.

**M2 qualification, 2026-11-08.** The client applies authenticated invitation actions against persisted account and Signal key pins. Synthetic tests cover encrypted handshakes, durable contact state, queue restart, replay, reciprocal acceptance, removal and directory key substitution. The queue runs through the private TLS qualification service. The invitation client takes provisioned peer certificates and Signal stores. Prekey discovery and atomic session state are M3 work. [Invitation and contact contract](../../protocol/contacts.md).

### M3 — E2EE adapter and atomic client stores

- [x] Add `crates/messaging/src/crypto_adapter.rs` with the smallest wrapper around the chosen established implementation. It exposes session establishment, authenticated encryption/decryption, and transactional store effects; it does not implement new cryptographic primitives.
- [x] Add private/signed/one-time prekey persistence and atomic one-time-prekey allocation/publication. Bound skipped-message keys and malformed-input work. Test persisted-session round-trip, asynchronous first messages, simultaneous initiation, out-of-order messages, replay, exhausted prekeys, and tampering.
- [x] Outgoing local transaction: advance session, save exact ciphertext, stable message ID, protected history entry, and durable outbox row together; commit before sending. Retries resend saved bytes.
- [x] Incoming local transaction: advance session, save protected history, dedup marker, and pending ACK together; commit before ACK. Library callbacks must participate in this transaction; independently auto-committing stores are insufficient.
- [x] Protect session/identity/prekey records and local message bodies with client-held keys and per-record authenticated context; keep secrets out of plaintext SQLite sidecars, temporary files, and logs. Document residual metadata and endpoint limits.
- [x] Terminate the client at every send/receive/commit boundary. Assert no duplicated display, no lost committed outbox item, no transmitted ciphertext with uncommitted ratchet state, and safe replay ACK.

**M3 qualification, 2026-11-08.** The client stores encrypted libsignal state and commits ratchet changes with the outbox or with history and ACK intent. A private TLS service publishes and atomically claims device prekeys. Windows and Linux subprocess fixtures exit around send, receive and receipt commits and then reopen SQLite. Network synchronization, application integration and Android lifecycle tests belong to M4. [Messaging contract and evidence](../../protocol/messaging.md).

### M4 — Synchronization, receipt semantics, and chat UI

- [x] Add bounded synchronization with connection reuse, backoff, reconnect, and pagination. Persist work before background tasks start; make cancellation and Android process death safe.
- [x] Define UI states precisely: **sending** = local outbox committed; **queued** = mailbox durably accepted; **delivered** = recipient durably processed and sender received an authenticated E2EE delivery receipt. Mailbox deletion ACK and sender-facing receipt are separate. Optional read receipts default off.
- [x] Add conversation list, friend/request lists, search result, chat history/composer, retry, local deletion, block/remove, security verification, privacy, and Tor status screens. Hide attachment sending until its implementation exists.
- [x] Test two-way simultaneous send, offline recipient for days, server restart, storage-full responses, lost upload response, lost fetch/ACK/receipt, expired ciphertext, repeated reconnect, process death, and stable UI state after restart.

**M4 qualification, 2026-11-08.** Windows and Android use the account worker for protected conversations, mutual-link invitations, text and receipt synchronization. The shared store tests cover encrypted requests through removal, replay and local deletion. The live TLS fixture restarts the server with both clients offline and verifies two-way encrypted text, stable upload retries and authenticated delivery receipts. The Android x86-64 emulator provisions chat, changes its read-receipt preference, force-stops, signs in again and reopens the saved preference. M4 is 4/4 in private qualification. [Native chat evidence](../../qa/m4-native-chat.md).

**Native UI refresh, 2026-11-10.** The shared Slint client has a responsive welcome layout. Account settings group profile, security and service controls. Conversations separate messages, invitations and privacy, with incoming and outgoing message alignment. Windows accessibility automation exercised navigation at 390 px, and 23 host tests passed. Android packaged both ABIs. The API 35 x86-64 emulator verified the test onion service and opened the sign-in form and rotation challenge. Local evidence is under `.validation/ui-refresh/`. The release acceptance checks remain in R6.

### M5 — Device handoff and lost-device messaging recovery

- [x] Healthy-device handoff: freeze outgoing work, export current protected contact/session/outbox/inbox state through a versioned encrypted transfer, install it durably on the destination, then fence the old generation before allowing destination sends. Define interruption rollback/resume and one-use transfer authorization.
- [x] Lost-device recovery: restore ownership, authorize a fresh device generation and fresh E2EE sessions/prekeys, and publish an ownership-authenticated update. Contacts verify the update against their pinned root and stop sending to the old generation.
- [x] Implement sender-assisted re-delivery for retained unexpired messages: verify replacement, initiate a fresh established session, re-encrypt under that session with an explicit recovery-attempt identity, and deduplicate against the original logical message ID. Keep retained outgoing data protected and configurable; never reuse old session snapshots.
- [x] Show an explicit unavailable-history/pending-message result when no retained sender copy exists. Test available sender, disconnected sender, removed sender history, expired message, repeated recovery request, duplicate recovered delivery, and unauthorized generation update.
- [x] Document the limits before alpha distribution. Do not mark reinstall/pending-message acceptance as universally satisfied by identity recovery alone.

**M5 recovery evidence, 2026-11-09.** The TLS qualification test covers
ownership proofs, same-generation conflicts, and revocation of the old
publication. A Signal fixture replaces a contact, renews consent through
the invitation workflow, retries the same submission after restart, and
deduplicates by logical message ID even when a second attempt is encrypted.
The mailbox worker fixture covers an offline contact, available and
unavailable copies, local deletion, expiry, privacy opt-out, a generation
mismatch, and request replay. The replacement device shows a waiting state
until it receives an authenticated reply. Windows and Linux ran these
fixtures. Android ARM64 and x86-64 passed cross-target Clippy checks.
[Recovery behavior and limits](../../protocol/messaging-recovery.md).

**M5 handoff evidence, 2026-11-09.** The frozen-store fixture installs an
authenticated archive, reopens the destination, and continues a real Signal
session with the original queued bytes and pending ACK. It rejects tampering
and the wrong destination. The TLS fixture checks cancel and retry, rollback
after a failed receipt write, stale source access on an open connection, and
mailbox, prekey, and certificate continuity. The implementation checklist is
5/5. The native Android two-device transfer and release acceptance are
qualification work. [Healthy-device conversation handoff](../../protocol/messaging-handoff.md).

**Exit:** original messaging acceptance items 10–20 and 22–24 pass with recorded evidence; 14–16 run against a real server restart and offline receiver; 19 covers stale capabilities and open streams; recovery's tested conditional guarantees are explicit.

## Subproject 3 — Windows/Android alpha qualification and operations

**Entry:** end-to-end account and text flows pass. **Output:** usable installable builds and a reproducible Linux onion deployment.

- [x] **R1 — Android lifecycle and notifications.** Implement reconnect on resume, bounded sync after process death, device locking behavior, local notifications when messages actually arrive, API-33+ permission handling, and usability after notification permission denial. Test Doze, airplane mode, network changes, low-memory termination, and foreground/background transitions. No mandatory Google service or Orbot dependency.
  The Pixel 8 x86-64 API 37 qualification covered deep Doze, airplane mode,
  Wi-Fi loss and restoration, foreground lock, controlled process reclaim,
  and local notifications with permission granted and denied. Hardware
  and system-initiated low-memory killer evidence carry forward to release
  qualification. [Android lifecycle and alert evidence](../../qa/r1-android-lifecycle.md).
- [x] **R2 — Network and storage inspection.** Capture target traffic for registration, CAPTCHA, login, search, invitation, send, receive, and recovery. Separate expected Tor relay/bootstrap connections from application bypass. Assert no onion system-DNS lookups and no direct application fallback with Tor unavailable. Scan synthetic canaries in server data/logs and protected client artifacts.
  The storage fixtures inspect messages, invitation bearer grants, and
  rotated ownership backups. A repeatable Npcap harness passes DNS/TCP
  controls and captured two live Hello/Ping runs with zero onion DNS and
  service-port SYNs. An isolated Android API 35 guest now passes DNS/TCP
  controls and captures CAPTCHA, registration, login and exact username
  search. The account window contained zero onion DNS questions and zero
  service-port SYNs. The previously unclassified connections resolve to
  Google platform services and loopback. A second Android capture covered
  bidirectional text between two synthetic accounts, with zero onion DNS
  questions and zero service-port SYNs in every stage. A third captured
  the mutual invitation exchange and acceptance with the same zero
  counts. A fourth captured device replacement with recovery-scoped
  ownership-backup retrieval, again with zero onion DNS and service-port
  SYNs. A fifth run attributed the app UID's only public TCP peers to
  cached-consensus relays and found no service-port socket; system UIDs
  owned the Google endpoints. R2 evidence covers the flows exposed in the
  captured qualification build. A later native recovery-code reset
  passed a separate API 35 UI test. [R2 evidence and capture procedure](../../qa/r2-network-storage.md#per-process-attribution),
  [native account recovery](../../protocol/recovery.md#native-account-screens).
- [x] **R3 — Abuse and malformed-input testing.** Add serialization/parser fuzz targets, registration/login/search/invitation/mailbox resource tests, bounded queue saturation, disk-full behavior, replay/downgrade tests, and concurrency/crash suites. Avoid IP-based identity assumptions over Tor.
  Both frame fuzz targets completed 100,000 AddressSanitizer iterations.
  The server and client preserved state when SQLite ran out of pages,
  and the original operations succeeded after capacity was restored.
  [R3 test scope and reproduction commands](../../qa/r3-abuse.md).
- [ ] **R4 — Measure resources.** Record idle and active RAM/CPU, APK/EXE size, Tor bootstrap/reconnect latency, battery-relevant wakeups, disk growth, and bandwidth on named target hardware. Load-test the Linux VPS target with 25 synthetic users and bounded concurrency, then increase load to identify limits. Report percentile latencies/error rates and settings; no invented thresholds or benchmark claims.
  Windows EXE and dual-ABI Android APK debug sizes are recorded. Local
  loopback TLS tests cover 25, 50 and 75 synthetic accounts with
  stage latency, error rates, CPU, memory, and SQLite growth. The API 35
  emulator recheck records app memory, CPU snapshots and same-process
  recovery after guest network loss. The ARM64 VPS completed the
  25-account loopback TLS baseline. A 128-account run passed at 24
  concurrent users and hit five wire deadlines at 32.
  The temporary VPS Tor stack served 25 verified Windows exchanges and
  one synthetic registration and login. Physical device, sustained
  production workload and bandwidth measurements remain open.
  [R4 measurements](../../qa/r4-resources.md).
- [ ] **R5 — Package and deploy.** Produce Windows installation/portable instructions, Android debug and signed-release APK instructions, checksums, dependency/license notices, pinned builds, SQLite migrations/backup/restore procedures, non-root systemd service, onion identity/key backup, disk quotas, rotation/redaction, and upgrade/rollback procedures. Keep application-signing and onion private keys out of source control.
  Private debug packaging, signing-tool rehearsal, and local restore
  checks are recorded. The source rehearsal built the Windows TLS
  shell and both debug clients offline from vendored inputs and verified
  local Android Skia binaries. Upstream license-text candidates cover 98
  of 101 local omissions. The Android Skia archives match the upstream
  release digests, and the r26c/r26d cpu-features source and notice bytes
  match across both revisions. A separate optimized private candidate
  builds for Windows, both Android ABIs and the Linux test server. Windows
  and Android x86-64 verified the test service with that candidate. The
  opt-in release account profiles require an explicit trust record and
  Linux provisioning uses a separate setup and service-bound database.
  The ARM64 VPS rehearsal exercised a temporary non-root systemd unit
  and SQLite snapshot restore over the same onion identity. Release
  dependency approval, production trust and signing, complete notices
  and permanent VPS installation remain open.
  [Client packages](../../operations/r5-packaging.md) and
  [Linux operations](../../operations/r5-linux-operations.md).
- [ ] **R6 — Run release acceptance.** Use `docs/qa/acceptance-matrix.md` to record command, commit/lockfile, OS/device, assertion, actual result, and evidence path. Repeat only affected checks after fixes. Distinguish automated host tests, emulator tests, real-device tests, and manual observations.
  The [acceptance matrix](../../qa/acceptance-matrix.md) records the
  qualification baseline and open release checks by target and test lane.

**Exit:** Windows works without separate Tor; Android works without Orbot; cross-target identity replacement works; all first-alpha requirements have evidence or a clearly documented limitation; no blocking persistence, authentication, recovery, or network-bypass defect remains.

## Subproject 4 — Independent mailbox providers

**Entry:** alpha messaging contracts are stable and tested. **Output:** a recipient selects a separately operated mailbox without moving its account directory or stable identity.

- [ ] Add `crates/protocol/src/route.rs`, `crates/server/src/mailbox/route.rs`, `crates/client-core/src/settings/mailbox.rs`, and `docs/protocol/provider-migration.md`.
- [ ] Use signed, versioned mailbox routes bound to account/device generation and independently scoped provider credentials. Directory OPAQUE credentials/export keys never go to mailbox providers.
- [ ] Implement prepare-destination, publish-authenticated-route, stop-old-new-submissions, drain-old-backlog, and retire-old-route states with idempotent retries. Retain the old inbox for its remaining seven-day window or explicitly complete a verified drain before revocation; crashes cannot silently discard it.
- [ ] Test provider A→B migration, failed destination, stale route replay, hostile route substitution, old capabilities, duplicate delivery from both providers, and unavailable old provider. Document provider metadata/availability trust.

## Subproject 5 — Encrypted attachments

**Entry:** core text release gate passes. **Output:** bounded, resumable encrypted binary transfer through Tor.

- [ ] Add `crates/attachments/src/{manifest,encrypt,upload,download,resume}.rs`, `migrations/server/0009_attachments.sql`, and file-transfer UI state.
- [ ] Select an established authenticated chunk/stream encryption construction; authenticate file identity, chunk index/order, total size, and final completeness. Deliver keys and authenticated manifest inside an E2EE message.
- [ ] Persist exact encrypted chunks and upload state before transmission. Resume saved ciphertext; never reuse a nonce with different plaintext. Keep original names, MIME metadata, and thumbnails inside encrypted data where practical.
- [ ] Start with a configurable 10-MiB file cap, bounded 256-KiB transfer chunks, two concurrent transfers/client, mailbox/global attachment quotas, abandoned-upload cleanup, and seven-day expiry. These are proposed limits requiring measurements on target devices.
- [ ] Test interruption/resume, duplicate chunks, changed bytes under the same ID, swapped/truncated/corrupted chunks, missing final chunk, storage exhaustion, expiry, cancellation, and Tor-only upload/download. Server storage contains ciphertext and no file-decryption keys; no transcoding service is introduced.

## Requirement traceability

Original mandatory acceptance numbers refer to the supplied brief.

| Acceptance | Owning tasks/evidence |
| --- | --- |
| 1–4 Registration/CAPTCHA/uniqueness/reuse | A3–A5; concurrency, authorization, and crash tests |
| 5–7 Login, wrong password, no plaintext password | A2, A5–A6; controlled canary captures and storage/log inspection |
| 8 Recovery | A7, M5; healthy handoff and conditional lost-device recovery tested separately |
| 9 Exact username search | A8–A9 |
| 10–12 Friend requests/offline accept/reject | M1–M2 |
| 13 E2EE contacts | M2–M4; real target interoperability |
| 14–18 Offline storage/restart/ACK/dedup | M1, M3–M4; crash/fault matrix |
| 19 Block revokes access | M1–M2; revocation race and old-stream tests |
| 20 Server cannot read messages | M3, R2; client key ownership, ciphertext-only server path, synthetic inspection |
| 21 Server cannot decrypt identity backup | A7, R2; client-only keys and tamper/wrong-key tests |
| 22 Existing contact key substitution detected | M2, M5 |
| 23–24 Quotas and expiry | M1, R3 |
| 25 Windows without external Tor | A2, R2, R5–R6 |
| 26 Linux client without external Tor | Explicitly deferred; Linux server deployment still required |
| 27 Android without Orbot | A2, R1–R2, R5–R6 |
| 28 No application traffic bypass | A2, R2; not inferred from unit tests alone |
| 29 Android reconnect after suspension | R1–R2 |
| 30 Bounded server concurrency | A1, A3–A6, M1, R3–R4 |

Other brief requirements are owned explicitly: username/password/display-name changes and deletion → A7–A8; recovery key → A7; invitation QR/links and contact verification → M2; local history/deletion and optional read receipts → M3–M4; privacy/provider settings → A8, M2, Subproject 4; light/dark/accessibility → A4, A9, M4; encrypted attachments → Subproject 5; build/VPS/security docs and benchmarks → R2–R6.

## Execution discipline and completion evidence

- Within each implementation task, add a behavioral test, observe its intended failure, implement the smallest working change, run the targeted check, and commit the coherent change. Parser/security/persistence tests must assert observable invariants rather than mirror private helper code.
- Host checks once the workspace exists: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and selected dependency audit/license commands. Target-specific crates use their target-specific check lane rather than forcing Android code through a Windows test build.
- System scenarios live in the future `mestor-system-tests` package. Run, for example, `cargo test -p mestor-system-tests --locked --test acceptance registration_requires_authorization -- --exact`; the code-level subproject plan must create the named test before relying on that command.
- Real onion/device scenarios use a distinct explicit configuration. No real account keys, usernames, passwords, message contents, device serials, signing credentials, or deployment secrets are committed with test evidence.
- One worker owns a shared protocol/schema change at a time. Parallelize UI, test harness, and isolated modules after their interfaces are committed. Integrate and test each dependency boundary before expanding scope.
- Publish a final completion checklist describing completed, failed, deferred, and untested items. A passing upstream test suite, successful cross-build, or visual demo is not a completed messenger acceptance test.

## Source anchors checked on 2026-11-06

- [Official libsignal repository](https://github.com/signalapp/libsignal): Rust implementation, AGPL license, unsupported third-party use, changing APIs. [Tagged toolchain](https://raw.githubusercontent.com/signalapp/libsignal/v0.106.2/rust-toolchain): candidate v0.106.2 pins Rust 1.98.1.
- [opaque-ke documentation](https://docs.rs/opaque-ke/4.0.1/opaque_ke/) and [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html): maintained-library candidate, export-key usage, authenticated protocol context. Validate the exact chosen release graph/advisories before adoption.
- [Slint Android guide](https://docs.slint.dev/latest/docs/slint/guide/platforms/mobile/android/) and [license](https://github.com/slint-ui/slint/blob/master/LICENSE.md): native Rust Android path, API-26 baseline, separate licensing choices. The guide mixes Rust and C++ packaging tabs; do not copy C++ Gradle instructions as a complete Rust build wrapper.
- [Arti support policy](https://arti.torproject.org/contributing/support-policy/) and [client documentation](https://docs.rs/arti-client/latest/arti_client/): embedded/onion features and target-specific testing limits. Verify Windows and Android runtime behavior directly.
- [Android Keystore](https://developer.android.com/privacy-and-security/keystore) and [Doze guidance](https://developer.android.com/training/monitoring-device-state/doze-standby): device-local protection and background network limits.

Dependency research supports these planning choices. It does not replace compilation, an advisory scan of the selected lockfile, license review, target testing, or security review of the completed application.
