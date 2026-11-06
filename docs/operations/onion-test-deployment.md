# Manual Linux onion test deployment

This is an operator runbook for the A1 protocol shell and A2 transport qualification.
The functional Linux sequence has been exercised on local Ubuntu/WSL2 with private
per-user paths and a verified expert bundle; see [Linux evidence](../qa/networking/a2-linux-server.md).
The package/dedicated-user/systemd/VPS variants below remain manual guidance.
Accounts, encrypted messaging and a release-ready host are not delivered.

## Host and process layout

Build `mestor-server` on a Linux builder with the pinned Rust toolchain and committed
lockfile (`cargo build -p mestor-server --release --locked`). Run the binary as a
dedicated unprivileged application user. The Linux linking/runtime and resource
budget still require measurement on the selected VPS; Windows cross-checking of
the server Rust code is recorded separately in [A1 evidence](../build/a1-server.md).
The TLS server now also builds Ring's native code and needs a working Linux C
compiler/toolchain. The Windows-host Linux check of this increment failed because
`x86_64-linux-gnu-gcc` is absent; the earlier pure-Rust A1 check is historical.
Native Ubuntu/WSL2 validation now passes with GCC 15.2.0 and Rust 1.98.1 via
`tools/validation/linux-server.sh`. This does not establish portability to other
Linux distributions or replace testing on the selected VPS.

Install C Tor from a maintained distribution package and run it under the package's
dedicated unprivileged Tor user. On Debian-like systems the package/service is
usually `tor` and its user is `debian-tor`; verify the distribution's actual unit,
configuration path, and ownership before applying commands. This sidecar hosts the
onion service. Windows and Android clients use embedded Arti and need no local Tor
daemon or SOCKS proxy.

## Configure and verify

1. Provision a [trusted public record](../protocol/service-channel.md) and a directly
   CA-issued Ed25519 server leaf for that exact onion SAN. Keep the CA private key
   offline; the server needs only the leaf/key plus public record. Protect the
   leaf private key under the application user (0600) and use a restrictive startup
   mask. These are operator-generated keys, not checked-in synthetic fixtures.
   Start `mestor-server --bind 127.0.0.1:9847 --frame-timeout-ms 15000
   --service-trust /etc/mestor/service.json --tls-cert-der /etc/mestor/leaf.der
   --tls-key-der /etc/mestor/leaf-key.der`. TLS configuration is mandatory. The
   longer frame deadline is bounded for Tor latency; retain other initial ceilings.
2. Use `ss -ltnp '( sport = :9847 )'` to verify only IPv4 loopback is listening.
   The application rejects public addresses and DNS bind names. Do not change the
   onion forwarding destination to a public interface.
3. Merge [the sample torrc](../../deployment/tor/torrc) into the package's active
   configuration. The persistent service directory `/var/lib/tor/mestor/` must be
   owned by the Tor user and private (0700). Let Tor create the directory, or
   provision it with those permissions. Retain the same service keys on restart.
4. Validate configuration with the installed Tor's `--verify-config` option,
   restart its actual systemd unit, and inspect its notice-level journal for
   bootstrap completion. Confirm no SOCKS, control, or relay listener was enabled
   by another included configuration file.
5. Read the service directory's `hostname` file. Provision that exact v3 onion
   identity and virtual port 9847, private CA and OPAQUE public-key pin through
   trusted operator/application configuration. For a first host, create/provision
   the onion identity and issue its certificate before starting the application.
   Do not fetch a replacement pin from the server being authenticated, redirects,
   DNS, messages, or an untrusted first connection. Keep private service keys out
   of the repository, issue reports, logs and ordinary client bundles.
6. On the Windows qualification machine, run:

   ```powershell
   cargo run -p mestor-embedded-tor --example onion_probe --locked -- `
       "$env:LOCALAPPDATA/MestorQualification/tor" '<trusted-service-record.json>'
   ```

   First create `MestorQualification` as a trusted private application parent.
   The example creates the dedicated `tor` subtree and refuses permissive existing
   ACLs. It verifies the configured private CA and onion SAN before sending synthetic
   Hello/Ping requests, takes one binding context per connection, and uses two
   TLS/onion streams from one Arti instance. Run again with the same path for cache reuse.
7. Record host/target versions, exact commands, exit codes, timings and failure
   cases in `docs/qa/networking/`. Transport success cannot close OPAQUE trust,
   channel binding, physical-device, lifecycle, or distribution gates.

If the onion service is unavailable, the client must report an error. There is no
direct application connection, SOCKS configuration, clearnet destination, or alternate
host option in the adapter. Tor itself necessarily connects to relay/directory IPs;
that is different from sending Mestor application frames to a clearnet server.

## Operational limits

The sample's TCP loopback hop now carries end-to-end application TLS; local processes
can still connect to or disrupt its listener. The host and operator remain trusted:
TLS is not isolation from a compromised server holding its leaf key. Unix sockets
can be revisited with production server integration. The Tor Project's [onion-service guide](https://community.torproject.org/onion-services/setup/)
explains forwarding, persistent service keys, and the Unix-socket option.

Keep service keys in an operator-controlled encrypted backup and verify restoration
before relying on the identity. The sample does not automate backup, firewall,
systemd hardening, bridge support, log retention or deployment. No Linux deployment
is implied by the checked-in configuration.
