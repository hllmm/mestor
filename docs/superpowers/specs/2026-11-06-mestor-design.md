# Mestor design baseline

Date: 2026-11-06. Status: architecture selected; implementation planning requested. No application code has been implemented or tested.

## Confirmed decisions

- Product: a native Rust messenger named Mestor, based on the supplied anonymous Tor messenger brief.
- First client platforms: Windows and Android. Linux clients are a later expansion; Linux is the server deployment target.
- Initial audience: a small private test group.
- One active device per account. Device replacement must preserve account identity and revoke the previous device's service access.
- One modular Rust server with SQLite. Account identity, password authentication, username discovery, and mailbox permissions remain distinct concepts.
- Shared Rust client core, Slint UI, Tokio, embedded Arti, self-hosted CAPTCHA, OPAQUE, and an established E2EE implementation are the intended stack, subject to dependency validation.
- The user requested implementation planning immediately after choosing this architecture. Detailed recovery, protocol, and release defaults below are engineering proposals, not separately approved product decisions.

## Delivery boundaries

1. Prove the dependency/toolchain path on Windows and Android.
2. Deliver the account foundation: Tor-connected registration, CAPTCHA, login, protected local identity, encrypted recovery, device replacement, account maintenance, and exact username discovery.
3. Deliver the text messaging alpha: invitations, verified contacts, E2EE sessions, durable offline mailboxes, local history, acknowledgments, and meaningful delivery indicators.
4. Qualify and package the Windows and Android private alpha using real onion services, failure tests, and measured resource use.
5. Add independent mailbox deployments and encrypted attachments after the core alpha passes its release gate. Each extension gets its own detailed plan based on the working protocol.

Each boundary produces a testable result. Do not describe the account foundation as a finished messenger.

## Architecture

The Slint applications call the same client-core commands and receive bounded UI events. Platform adapters supply lifecycle handling, device-local key protection, notifications, and packaging. Embedded Arti is the only production application-network transport. Tor connectivity failure leaves operations queued or unavailable; it never selects a direct application connection.

The Linux backend is one Rust service with separate account, authentication, CAPTCHA, directory, invitation, and mailbox modules. SQLite transactions enforce uniqueness, authorization consumption, generation changes, and durable message storage. Synchronous SQLite work runs on a bounded database worker rather than Tokio networking threads. A C Tor onion-service sidecar is permitted by the original brief if selected instead of Arti server hosting; it forwards only to the backend's loopback listener.

The account ID is random and stable. A username is a mutable ASCII discovery handle. The account ownership key, active-device key, OPAQUE credential record, and E2EE protocol identity/session state have different purposes and storage rules. An authenticated account record binds device authorization and public messaging material to the stable account identity.

## Engineering defaults for the plan

- Target Windows x86-64 and Android arm64 first; use Android x86-64 for emulator verification. Minimum Android API 26 follows the current Slint backend; dependency validation may require a higher minimum, which must be documented before adoption.
- Use a pinned v3 onion service identity. Bind the OPAQUE exchange to the intended service, stable account credential identifier, and protocol version. The exact authenticated transport/channel-binding construction must be recorded before account protocol implementation; do not invent a password challenge-response scheme.
- Ship one bounded spatial CAPTCHA type first. Provide keyboard/touch controls and a real nonvisual verification route. A manually approved, single-use registration authorization can serve private-alpha accessibility needs; this is documented separately from automated CAPTCHA verification.
- Offer a high-entropy recovery key, with client-only key wrapping. Password changes atomically update the OPAQUE credential and backup-key wrapper.
- Recover account ownership separately from messaging state. A healthy-device handoff transfers current encrypted state while fencing the old device. Lost-device recovery creates fresh messaging sessions; old ciphertext is not assumed decryptable from an identity backup alone.
- For the lost-device flow, implement authenticated sender-assisted re-delivery of retained, unexpired outgoing messages. If the sender has no retained copy or is unavailable, show the limitation instead of claiming guaranteed recovery. This limitation must be visible in the alpha release notes and tested explicitly.
- Read receipts are disabled by default. No groups, calls, public server lists, simultaneous devices, or iOS client are in this alpha.
- Preserve retired usernames during the private alpha rather than immediately reassigning them.
- A provisional AGPL-compatible open-source distribution route is evaluated with the selected E2EE and UI libraries before adopting them. No license compatibility or third-party support is assumed from a successful build.

## Security and privacy boundaries

The directory learns registered handles and relevant account/public-key records. Mailbox operators observe necessary routing, timing, quotas, and ciphertext sizes. Exact lookup reveals whether a discoverable username exists. Tor does not promise immunity to traffic analysis. A malicious directory cannot silently replace an already pinned contact key without detection; first-contact trust still requires an explicit trust policy and optional out-of-band verification.

Server records contain no plaintext passwords, private identity keys, or decrypted messages. Client databases protect secret state and message history with client-held keys. Platform protection is required for device-local wrapping credentials. A compromised unlocked endpoint can expose content; revocation cannot erase keys already copied from an old device. A remote backup alone cannot prove freshness after complete local-state loss against a malicious server.

## Acceptance

The private alpha is ready only when two native target clients exchange E2EE text through the real onion deployment, offline messages survive server restart, device replacement and recovery match the documented guarantees, and the original acceptance checklist is mapped to executed evidence. Linux-client acceptance remains outside this release and must be explicitly marked deferred. No performance or security test is reported as passing before it runs.

The implementation roadmap and first executable plan are in `../plans/2026-11-06-mestor-implementation-roadmap.md` and `../plans/2026-11-06-mestor-platform-validation.md`.
