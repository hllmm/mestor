# R3 abuse and malformed-input qualification

## Frame fuzzing

The request target exercises the complete frame decoder and the body
decoder used after the server reads the length prefix. The response
target exercises the complete response decoder. Both targets require
each accepted value to encode and decode back to the same value. The
corpus generator includes the v1 wire fixtures and extended mailbox
frames carrying a maximum-size envelope or a maximum ciphertext page.

Linux x86-64 under WSL ran 100,000 iterations per target with AddressSanitizer,
using cargo-fuzz 0.13.2 and Rust nightly 1.102.0 (5b7b37aef). Both runs
finished without a crash, sanitizer report, timeout, or round-trip failure.
These runs cover Mestor framing and message parsing.
[Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz.html).

```sh
cargo install cargo-fuzz --version 0.13.2 --locked
rustup toolchain install nightly-2026-11-09 --profile minimal
cargo run --locked --manifest-path crates/protocol/fuzz/Cargo.toml --example seed_corpora
cargo +nightly-2026-11-09 fuzz run --fuzz-dir crates/protocol/fuzz request_frames -- -runs=100000 -seed=2718 -max_len=65620 -timeout=5
cargo +nightly-2026-11-09 fuzz run --fuzz-dir crates/protocol/fuzz response_frames -- -runs=100000 -seed=2718 -max_len=526914 -timeout=5
```

The fuzz workspace has a separate lockfile. LibFuzzer adds new inputs to
the ignored corpus directories. Use freshly generated seeds when
comparing runs. Local run logs are under `.validation/r3-abuse`.

## Resource, replay, and crash checks

| Area | Evidence |
| --- | --- |
| Connection and writer limits | The network tests exercise connection admission, partial frames, request ID reuse, and the per-connection request budget. The database test fills the bounded queue and verifies that cancelled waiting work is skipped. |
| Registration and login | CAPTCHA allocation reaches its ceiling and reclaims expired rows in bounded batches. Concurrent requests can consume each grant once. The login budget applies to unknown names. |
| Directory and mailbox | The directory quota is shared by an account's current device proofs. Invitation and contact queues have separate limits. Mailbox ACK releases byte quotas, and extended fetches paginate at the ciphertext budget. |
| Replay, downgrade, and concurrency | Handshake tests reject incompatible versions and invalid message order. The persisted trust test rejects a lower revision and conflicting data at the same revision. Duplicate submissions and ACKs survive restarts, and replacement or block fences stale streams and racing submissions. |
| SQLite full | The server's writer reaches `SQLITE_FULL` at its page limit. Failed TLS submission preserves the previous page and quota totals. Restoring capacity allows the same submission ID to commit once. The client similarly preserves its Signal ratchet, history, and outbox and delivers the original message ID after capacity is restored. |
| Process crashes | The messaging subprocess exits at selected persistence boundaries and verifies the consistency of ratchets, prekeys, history, outbox and ACKs after reopen. Registration and recovery tests also exercise rollback and single-use races. |

Application resource cases use grants, names, account/device proofs,
and capabilities on loopback. The SQLite fixtures bound the writer's
database page count inside isolated databases.
[SQLite implementation limits](https://www.sqlite.org/limits.html).

The Linux qualification suite passed 132 tests and Clippy with warnings
denied. The separate Linux server validation passed 72 tests and built
the release shell. The Windows persisted trust revision test passed
independently of the network. The fuzz workspace passed its own Clippy check.
