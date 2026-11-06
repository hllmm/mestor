# Signal session persistence validation

Validation date: 2026-11-06. Candidate: libsignal v0.106.2, immutable commit `850942581c06fa65c0323fd52029afa02fa1a1ba`. No cryptographic dependency was upgraded in this continuation.

## Executed results

| Check | Result |
| --- | --- |
| Workspace `cargo fmt --all --check` | Pass |
| Workspace Clippy `--all-targets --locked -- -D warnings` | Pass |
| Full workspace package tests | 14 integration tests pass: 7 Signal, 6 OPAQUE, 1 storage; zero unit/doc tests |
| Pinned upstream `--test session` | 28 pass, 0 fail, 2 upstream-ignored tests; test phase 33.01 seconds |
| Dependency audit | Still open: RSA vulnerability and two maintenance findings in selected targets; full-lockfile scan additionally reports the inactive legacy crypto path |

The upstream checkout remained clean at the expected commit and used its existing lockfile. Run from this worktree root in the documented x64 Visual Studio developer environment:

```powershell
cargo test -p mestor-platform-probe --test signal_candidate --locked
cargo +1.98.1 test --manifest-path .validation/upstream/libsignal/Cargo.toml -p libsignal-protocol --locked --test session
```

`test_chain_jump_over_limit` and `test_chain_jump_over_limit_with_self` retain upstream's `slow to run locally` ignore attribute. They were not run or counted as passes. The executed upstream suite now covers broader session interaction than the earlier 75-test `--lib` run, including prekey setup, multiple messages, simultaneous initialization, identity handling, resets, and failed decrypt behavior. See the [pinned upstream suite](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/tests/session.rs).

## Mestor fixture coverage

`crates/platform-probe/tests/signal_candidate.rs` creates two synthetic peers with separately generated identity keys and explicit remote identity pins. It initializes a real libsignal session from a signed EC/Kyber1024 prekey bundle, encrypts/decrypts transport-serialized messages, and supplies a test-only SQLite `SessionStore`. Every session load deserializes a fresh record; reopening explicitly closes the old database connection first.

| Test | Evidence |
| --- | --- |
| `bidirectional_text_and_serialized_sessions_survive_sqlite_reopen` | Initial prekey message and reply decrypt; one-time EC key is consumed; session bytes survive close/reopen; both peers continue exchanging text |
| `delayed_out_of_order_messages_survive_skipped_key_reload` | Messages arrive in order 3, 1, 0, 2 with database reopen before each delivery, exercising saved skipped-message keys |
| `replay_after_reload_is_rejected_without_saved_session_mutation` | A previously accepted message returns `DuplicatedMessage` after reload; saved session bytes remain unchanged |
| `tampered_message_is_rejected_and_original_still_decrypts` | Altered serialized message fails; saved session is unchanged; the authentic original still decrypts after reopen |
| `changed_identity_bundle_is_rejected_without_replacing_pin_or_session` | A new identity at the same synthetic address returns `UntrustedIdentity`; the existing pin and saved session remain unchanged |
| `failed_send_session_write_returns_error_and_preserves_saved_ratchet` | SQLite read-only failure returns a callback error rather than ciphertext; saved session does not advance; retry after reopening succeeds |
| `upstream_prekey_receive_can_consume_keys_when_session_write_fails` | Characterizes a limitation: receive returns a callback error and saves no session, but the one-time EC key has already been removed |

The fixtures use `rand 0.9.5` to match libsignal, aliased as `rand09` alongside OPAQUE's rand 0.10 API, and `async-trait 0.1.92` for the upstream callback signature. Both versions were already locked; only the probe's development dependency edges changed. SQLite errors are converted to an owned fixture error because the upstream callback requires `UnwindSafe`, which the full rusqlite error enum does not implement.

## Transaction boundary confirmed by failure injection

The last test is a passing **characterization of partial state changes**, not proof of rollback. SQLite `PRAGMA query_only` rejects the session write. Libsignal still attempts other store callbacks and consumes the EC prekey. Thus an error from `message_decrypt` does not mean every store is unchanged. The source [store traits](https://github.com/signalapp/libsignal/blob/850942581c06fa65c0323fd52029afa02fa1a1ba/rust/protocol/src/storage/traits.rs) do not define a multi-store transaction.

The production adapter must stage session, identity, EC/Kyber prekey consumption/replay markers, inbox/deduplication, and history changes in one transaction; sending must commit session changes with the exact outbox ciphertext. No plaintext should be delivered or ACK sent before the receive transaction commits. Crash/fault rollback and concurrency tests belong to that adapter. This continuation does not implement it or waive those tests.

## Evidence limits and build details

- Only synthetic session records are persisted, **unencrypted**, in temporary SQLite files. Identity and prekey stores remain in memory. Reopening a session database is not a full application/process restart, protected key storage, or durable restoration of every store.
- These tests run on Windows. They do not demonstrate Android E2EE execution, live Tor transport, mailboxes, offline synchronization, key recovery, skipped-key allocation ceilings, or a usable messaging application.
- The Windows host executable is now `mestor-platform-probe-ui` so it does not share the DLL's `mestor_platform_probe.pdb` filename. `cargo run -p mestor-platform-probe --locked` still selects the sole binary; Android's native library name is unchanged. Full tests no longer emit the PDB collision diagnostic. A pre-existing localized linker message about creating the import library remains nonfatal; it was not suppressed. Clippy with denied warnings passes.
- Runtime application code and normal dependency versions are unchanged. The Android APK was not rebuilt or retested for these host-only fixtures; its last verified evidence remains commit `873e52d` in [platform-probe.md](platform-probe.md).
- Raw logs are ignored `.validation/signal-candidate-*.log` and `.validation/signal-upstream-session-tests.log`. The refreshed [dependency ledger](../architecture/dependency-validation.json) records the current lockfile and graph hashes. No advisory ignore or source-policy exception was added.

This fulfills the host serialized-session/state-behavior portion of roadmap **P0.3**. Production library adoption, physical ARM64 testing, the RSA/maintenance dispositions, distribution notices, and the full Subproject 0 exit gate remain open.
