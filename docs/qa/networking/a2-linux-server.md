# A2 native Linux server qualification — 2026-11-06

The TLS server builds, links and runs natively on the machine's existing Ubuntu
26.04.1 WSL2 distribution. A Linux C Tor sidecar hosts the onion and forwards to
the Linux release server. Windows' embedded Arti client verifies TLS and exchanges
Hello/Ping. This resolves [the prior missing-cross-compiler limitation](a2-service-channel.md)
through a native Linux toolchain, without installing a Windows GNU cross compiler.
This is local Linux qualification, not an external VPS deployment or capacity result.

[The machine-readable report](../../build/linux-server-validation.json) records
artifact/report hashes and limits. Accounts remain unavailable. Native app trust
installation, lifecycle/network-loss and physical ARM64 are still open. No APK was
rebuilt; Windows/Android UI qualification is not implied by these terminal probes.

## Executed checks

| Check | Result |
| --- | --- |
| Native Linux tests | 45 pass across protocol, server and service-channel, including in-memory TLS/OPAQUE |
| Native Linux Clippy / release | All selected-package targets with denied warnings pass; real GNU/Linux release link passes |
| Windows regression | Full workspace 69 tests, formatting and denied-warning Clippy pass |
| Android | arm64/x64 all-target checks pass for embedded Tor/service-channel; no device runtime result added |
| Source/features | Existing three-target boundary passes; no dependency versions/features or lockfile changes |
| Listener/files | Only 127.0.0.1:9847 application listener; no 9050 listener observed; private root/service 0700 and leaf key 0600; UID 1000 |
| Windows → Linux onion | Two verified TLS Hello/Ping streams pass, initial baseline total 13,137 ms |
| Controlled server restart | SIGINT shutdown/backend restart preserves onion/CA; two streams pass again, total 13,097 ms |
| Final controls | Same Arti instance: two verified streams, then explicit wrong-CA `CertificateRejected` before application traffic; total 15,130 ms, bootstrap 4,031 ms |
| Final controlled shutdown | completed=3, rejected=0, protocol_errors=0, timeouts=0, task_failures=0, tls_errors=1, transport_errors=0; TLS error is the deliberate negative |
| Full host restart | Tor/server start with identical private trust-record/onion-hostname hashes; no new identity or certificate |
| Cleanup | Task-started server/Tor processes stopped; private state and coarse logs retained |

The release ELF PIE is 3,077,000 bytes and links dynamically to libc/libgcc.
SHA-256: `C3B31341B1315A2E45160B21A2B3092077CAD7E5EE9D3FF81C93BADE0CA2428F`.
The ignored `.validation/a2-linux-runtime/mestor-server` copy is not a distribution-
approved release. Observed RSS was 4,096 KiB and one thread during light functional
work; this is not a throughput, 1-vCPU/VPS-size or older-libc promise. The host uses
glibc 2.43 and kernel `6.6.87.2-microsoft-standard-WSL2`.

## Findings and corrections

Two standalone wrong-CA attempts failed in Tor (`ConnectTimeout`, then `Connect`)
before TLS. They remain **inconclusive**. The probe now offers `--reject-ca` after
its positive controls, sharing the same Arti instance. Only a typed certificate
rejection passes; a transport failure still fails the run. Rustls `InvalidCertificate`
is classified without retaining error details. A new regression proves that IO
failure cannot become `CertificateRejected`. No check/deadline was weakened.

Earlier logs also exposed an EOF classification problem: TLS ending before any
new frame-prefix byte was counted as truncated MSTR. It is now IO failure; EOF
after a prefix starts remains a bounded framing error. A real TLS regression omits
close-notify and checks transport classification with zero protocol errors. CLI/
tracing adds only the aggregate `transport_errors` counter. Pre-fix observations
are retained; no peer, certificate, binding or payload details were logged.

## Toolchain and hosting tool

The existing WSL distribution now has Rust/Cargo 1.98.1, rustfmt/Clippy, GCC 15.2.0
and distribution C development packages. The official rustup 1.29.0 Linux installer
matched its [upstream SHA-256](https://static.rust-lang.org/rustup/archive/1.29.0/x86_64-unknown-linux-gnu/rustup-init.sha256):
`4ACC9ACC76D5079515B46346A485974457B5A79893CFB01112423C89AEB5AA10`.
It used `--no-modify-path`; [Rust documents this WSL route](https://rust-lang.org/tools/install/).
The validation script selects the pinned toolchain explicitly and separates Linux
build output from Windows targets.

Tor Linux x64 expert bundle 16.0 matches the [official checksum](https://dist.torproject.org/torbrowser/16.0/sha256sums-signed-build.txt):
`CC950EBE9ACB80188325C3A2CD8817DEF7DD7237D6FDCD861BB87B234A0CB2FD`.
Detached verification returned exit 0/VALIDSIG for subkey
`022DA248432D2A0E0F54E65E316C1FACD62D07D9`, primary
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`, using the previously verified keyring.
Tor reports 0.4.9.15, Libevent 2.1.13-stable and OpenSSL 3.5.9. Its bundled libraries
are selected for the Tor child only. No system-wide Tor/SOCKS service or systemd
unit was installed. Test certificates use host OpenSSL 3.5.5; Mestor uses Rustls/Ring.

## Reproduction

Install Linux prerequisites, then run as an unprivileged user:

```sh
bash tools/validation/linux-server.sh
python3 tools/qa/linux-onion-host.py start \
  --server "$HOME/.cache/mestor-validation/target/x86_64-unknown-linux-gnu/release/mestor-server" \
  --tor '<verified-expert-bundle-directory>/tor/tor'
```

The build script runs selected tests/Clippy/release with `--locked`, checks the lock
stays unchanged, and records ELF/linkage/report hashes. `MESTOR_VALIDATION_ROOT`
selects output location. It installs nothing and starts no services. The controller
uses private per-user paths, validates Tor config and issues a seven-day Ed25519
leaf for the generated onion. The public OPAQUE pin is synthetic context-test data;
there is no account traffic. Both processes run as the test user, without production
service-account isolation. Test private keys never enter the client record or Git.

Provision only the generated **public** `trust.json` to Windows, then run:

```powershell
onion_probe '<private-Tor-root>' '<trusted-record.json>' `
    --reject-ca '<same-onion-record-with-an-unrelated-CA.json>'
```

Changing the onion/port is not a CA test. The negative connection sends no MSTR data.
For an update or shutdown:

```sh
python3 tools/qa/linux-onion-host.py restart-server --server '<new-built-server>'
python3 tools/qa/linux-onion-host.py status
python3 tools/qa/linux-onion-host.py stop
```

The controller checks PID/executable/start ticks before signaling, reads only new
bounded startup-log data and stops its children on startup failure. Cleanup starts
with SIGINT and uses bounded escalation if needed, preserving state. Linux reports
are under `~/.cache/mestor-validation/`; Windows copies/probes are under ignored
`.validation/a2-linux-runtime/`, host checks under `.validation/a2-linux-increment-*`.
The inconclusive negatives, pre-fix counters, final controls and restarts are retained
separately. Native provisioning/lifecycle, external VPS hardening/capacity, physical
ARM64 and the raw advisory/distribution/source-notice holds remain open.
