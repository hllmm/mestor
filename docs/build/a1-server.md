# A1 protocol and server shell

Validation date: 2026-11-06. The framing contract was committed as `ee6bd52` before the server consumer was implemented. This completes the bounded protocol/server-shell portion of A1; real onion transport, service authentication, account persistence, and account activation remain later work.

## Run locally

Use the documented Rust 1.98.1 / x64 Visual Studio developer environment on Windows:

```powershell
cargo run -p mestor-server --locked -- --bind 127.0.0.1:9847
```

The process prints the bound loopback endpoint and aggregate counters on shutdown. Ctrl+C is wired to the Tokio shutdown future. No real credentials should be sent: Hello negotiates a format only, and account starts return OperationUnavailable. Complete account schemas and service/channel trust must be reviewed in A2/A5. The [wire specification](../protocol/framing.md) records exact bytes, fields, states, errors, and versioned fixtures.

| Setting | Default | Accepted range |
| --- | --- | --- |
| `--bind` | `127.0.0.1:9847` | Numeric IPv4/IPv6 loopback only; port 0 allowed for tests |
| `--max-connections` | 64 | 1–1,024 |
| `--frame-timeout-ms` | 5,000 | 100–120,000 |
| `--max-requests` | 256 | 1–4,096 per connection, including Hello and unavailable operations |
| `--shutdown-grace-ms` | 1,000 | 10–10,000 |

There is one task per admitted connection and no per-request spawn or application waiting queue. A semaphore rejects excess connections by closing the accepted socket. Completed tasks are reaped before new admission; the JoinSet remains bounded too. The OS manages its own listening backlog. One 64-KiB body buffer at most is allocated per admitted connection, after checking the length prefix, plus bounded field copies and fixed-size responses. Default body-buffer capacity is therefore at most 4 MiB across 64 active connections; this is a design bound, not a measured total RSS claim.

One deadline covers the complete prefix/body read, so partial-byte activity cannot continually renew it. Each response write has a deadline. Malformed input gets a fixed typed error when the transport is still writable, then closes; clean EOF needs no response. A connection limit rejection has no protocol response. Shutdown stops accepting, signals all admitted tasks to cancel pending I/O, drains them within the configured grace, and aborts/drains remaining tasks if necessary.

## Executed verification

| Check | Actual result |
| --- | --- |
| `cargo fmt --all --check` | Pass |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass |
| `cargo test --workspace --locked` | **44 pass**, 0 fail: 16 protocol, 14 server, 14 prior crypto/storage fixtures |
| Server configuration | Loopback IPv4/IPv6 accepted; public/DNS binds, invalid numeric limits, missing values rejected |
| Real loopback sockets | Hello/Ping, concatenated frames, invalid lengths, truncation, versions/state order, reused IDs and budgets verified |
| Transport/resource behavior | Byte-fragmented frame reassembly, slow-drip timeout, two-slot connection saturation with existing-client progress, and shutdown of pending reads verified |
| Privacy | Tracing capture includes startup/shutdown but no synthetic username/OPAQUE canaries; CLI errors do not echo a canary argument |
| Linux target | `cargo check -p mestor-server -p mestor-protocol --target x86_64-unknown-linux-gnu --locked` passes |
| Focused Linux server graph | cargo-deny exits 0 with zero advisory/license/source errors; unused workspace allow-list entries produce warnings |

The logging canary runs in its own integration-test executable so unrelated parallel network tests cannot alter process-wide tracing callsite interest during capture. Server tasks propagate their current tracing subscriber. Only static event messages and aggregate resource counters are emitted; no peer address, request ID, account handle, opaque bytes, or frame body is logged. The CLI does not install a global verbose subscriber; its stderr contains the startup endpoint and shutdown aggregates. Later logging configuration must preserve this policy.

Linux checking establishes Rust target compilation, not Linux linking, runtime, deployment, or signal handling. The loopback network/CLI tests and shutdown-future tests ran on Windows. The actual OS Ctrl+C event path was wired but not exercised by an automated console event. No Android APK/UI code was changed or rebuilt for A1.

## Dependency and integration boundaries

`mestor-protocol` has no dependencies. `mestor-server` depends only on that local crate, Tokio 1.54.1, and tracing 0.1.44; it does not depend on Arti, OPAQUE, libsignal, or SQLite. Tokio's new `macros` feature adds the locked `tokio-macros 2.7.2` package; runtime dependency versions otherwise remain unchanged. The Linux Rust standard-library target was added to `rust-toolchain.toml`.

The existing workspace boundary check still passes. Raw workspace audits still report the existing RSA/maintenance findings, and no ignores were added. The focused Linux server graph can be checked separately with:

```powershell
cargo deny --locked --format json --target x86_64-unknown-linux-gnu --exclude mestor-platform-probe check advisories licenses sources
```

Excluding the independent platform probe here scopes this command to the server/protocol dependency graph. It does not remove or accept the probe's findings in the full workspace audit. The P0.4 license/source inventory is a snapshot of its earlier lockfile; it must be regenerated against the eventual distribution graph, as described in [distribution.md](../operations/distribution.md).

Raw evidence: `.validation/a1-protocol-tests.log`, `a1-server-final-tests.log`, `a1-workspace-tests.log`, `a1-workspace-clippy.log`, `a1-linux-check.log`, `a1-linux-server-deny.jsonl`, and `a1-audit.log`. The current [dependency ledger](../architecture/dependency-validation.json) records the updated graph. Next is **A2**, including real onion interoperability and authentication of the intended service before any production account traffic.
