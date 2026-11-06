# A2 authenticated service channel — 2026-11-06

This is the earlier increment's evidence. The subsequent [native Linux run](a2-linux-server.md)
resolves the recorded Linux build blocker and adds stricter certificate-error
classification; its current counts are 69 Windows / 45 selected Linux tests.

## Result and scope

The private-implementation construction in [ADR 0002](../../architecture/adrs/0002-authenticated-service-channel.md)
is implemented by `mestor-service-channel` and wired into the embedded client and
server executable. [The contract](../../protocol/service-channel.md) defines trust
records, TLS policy and the fixed OPAQUE AKE context. Account endpoints remain
unavailable. Neither this evidence nor a passing synthetic PAKE test adopts real
credentials, backup protection or production cryptographic parameters.

Windows and Android x64 **native shell-process** probes reach the real onion service
through embedded Arti, verify a private-CA certificate with its exact onion SAN,
take one binding context, and exchange Hello/Ping on two fresh TLS connections.
Both platforms fail before application traffic when configured with a different CA.
No Android APK/NativeActivity, physical ARM64, suspend/resume or network-loss claim
is made. The onion hosting sidecar is local Windows C Tor, not a Linux deployment.

## Executed evidence

| Check | Result |
| --- | --- |
| Windows workspace tests | 67 pass: previous 54, ten service-channel tests, two TLS server tests, one additional configuration test |
| Formatting / Clippy | Pass; workspace/all targets, Clippy warnings denied |
| Real TLS/OPAQUE fixture | Registration and fresh-connection login recover the same export key using actual upstream OPAQUE and bounded messages carried over in-memory TLS |
| Binding substitution | A context from another valid TLS connection fails OPAQUE login; no export/session material returned by the fixture |
| Unexpected OPAQUE key | Valid TLS with a mismatched provisioned OPAQUE pin returns no registration upload/export result |
| TLS negatives | Wrong CA/SAN/key, expired certificate, wrong/missing ALPN, TLS 1.2, plaintext and silent-peer deadlines rejected |
| Binding lifetime | Endpoint contexts match on one connection; distinct connections differ; second `take_context` fails; close-notify/EOF tested |
| Server integration | Hello/Ping responses flush under deadline; pending TLS consumes the existing admission budget and shutdown cancels it without orphan tasks |
| CLI policy | TLS trust/cert/key required; partial/duplicate options fail; error/Debug output excludes path canaries |
| Android arm64/x64 check | Both pass for embedded transport and service-channel, all targets, NDK 27.0.12077973 / API 26 |
| Dependency source/features | Existing 13-package/19-source-file boundary passes on all three client targets |
| Full raw audit | Still fails for the same three selected findings; license/source errors 0; no ignores |
| Linux server normal/build graph audit | Passes with `--exclude-dev` and both client/probe workspace packages excluded; unused allowance warnings remain |
| New Linux server compile check | **Fails before completion:** Ring native build cannot find `x86_64-linux-gnu-gcc`; no Linux linking/runtime evidence |
| Windows TLS-over-onion | Bootstrap 4,742 ms; two verified TLS Hello/Ping streams pass; total 13,407 ms |
| Android TLS-over-onion | Bootstrap 4,186 ms; two verified TLS Hello/Ping streams pass; total 10,613 ms |
| Windows wrong CA over real onion | Bootstrap 3,557 ms; exit 1, `ServiceChannel(Handshake)`; no successful Hello/Ping |
| Android wrong CA over real onion | Bootstrap 3,751 ms; exit 1, `ServiceChannel(Handshake)`; no successful Hello/Ping |

The first plaintext-rejection server test expected immediate TCP EOF; Rustls correctly
sent a TLS alert before closing. The test now accepts the bounded TLS alert path and
checks the aggregate handshake failure, rather than treating an alert as application
success. TLS integration also required flushing protocol responses: Tokio Rustls
buffers writes, so `write_all` alone is insufficient before waiting for another frame.

## Runtime setup and reproduction

Toolchain/environment match [the first transport run](a2-transport.md): Rust 1.98.1,
Arti 0.48.0, C Tor 0.4.9.15 from the already verified expert bundle, and Pixel_8
AVD x86_64/API 37. Prior private state/cache directories were reused. Android runs
with `umask 077`; this is not a production app startup validation. The probe has no
raw/plaintext dial option. The server runs from an ignored executable copy so Windows
does not block Cargo from replacing `target/debug/mestor-server.exe`.

Fresh unrelated Ed25519 QA CA/leaf keys were generated under ignored
`.validation/a2-tls/`, with a seven-day certificate for the actual test onion SAN.
The public record includes that CA, onion/port, revision 1, and a synthetic 32-byte
OPAQUE pin used only to exercise context construction. No OPAQUE messages are sent
by the live Hello/Ping probe; genuine generated server public keys are used by the
separate TLS/OPAQUE fixtures. The fixture key named `TEST-ONLY-leaf-key.der` is
deliberately public test data and unrelated to the live QA keys.

From the documented MSVC/LLVM environment:

```powershell
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo fmt --all --check
./tools/validation/check-dependency-boundaries.ps1
./tools/validation/audit-dependencies.ps1 # expected nonzero: open raw findings
cargo build -p mestor-server --bin mestor-server --locked --offline
cargo build -p mestor-embedded-tor --example onion_probe --locked --offline
mestor-server --service-trust '<trusted-record.json>' --tls-cert-der '<leaf.der>' `
    --tls-key-der '<leaf-key.der>' --frame-timeout-ms 15000
onion_probe '<absolute-private-root>' '<trusted-record.json>'
```

The current server executable has no plaintext mode. The legacy A1 `serve` library
API remains for the crypto-independent framing fixtures, with all account operations
disabled; production startup calls only `serve_tls`. A5 must require verified-channel
state for account dispatch and must not attach accounts to that legacy path.

Android builds/checks use both NDK environment variables set to the selected path:

```powershell
$env:ANDROID_NDK_HOME = "$env:LOCALAPPDATA/Android/Sdk/ndk/27.0.12077973"
$env:NDK_HOME = $env:ANDROID_NDK_HOME
cargo ndk -t arm64-v8a -t x86_64 --platform 26 check -p mestor-embedded-tor `
    -p mestor-service-channel --all-targets --locked --offline
$env:RUSTFLAGS = '-C link-arg=-Wl,-z,max-page-size=16384'
cargo ndk -t x86_64 --platform 26 build -p mestor-embedded-tor `
    --example onion_probe --locked --offline
```

After pushing the binary and public record into the dedicated private shell test
directory, the executed device command was:

```sh
umask 077; exec /data/local/tmp/mestor-a2-20261106/onion_probe /data/local/tmp/mestor-a2-20261106/tor-private-umask /data/local/tmp/mestor-a2-20261106/trust-tls.json
```

Wrong-CA probes use the same onion, port and persistent Tor root with an independently
generated CA in the public record. Exact certificate rejection occurs after onion
connection and before the probe obtains a verified channel or sends MSTR bytes.
Raw coarse logs are `.validation/a2-tls/{windows,android}-verified.log` and
`{windows,android}-wrong-ca.log`; build/tests/audits are `.validation/a2-secure-*`.
No live onion hostname, private deployment key, binding value or credential is committed.
The task-started TLS server, onion sidecar and headless AVD were stopped after the
checks; generated private QA state and coarse logs were retained under ignored paths.

## Remaining gates

The Linux server now has Ring C build requirements; A1's earlier pure-Rust target
check does not establish this increment's Linux build. A native Linux build, onion
deployment and target resource measurements remain required. Native app trust-record
installation, highest-revision persistence, lifecycle/creation policy, upstream log
filtering, fault/reconnect testing and physical ARM64 are still open.

A5 must validate the actual suite's pin/setup, keep one saved context per exchange,
close TLS after the mechanism, and withhold all upload/export/session material until
its checks pass. Production KSF/crypto/revision review and the existing three raw
dependency findings/distribution/source-notice holds remain. This is a tested private
transport increment, not alpha release readiness.
