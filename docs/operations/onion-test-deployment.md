# Manual Linux onion test deployment

This is an operator runbook for the A1 protocol shell and A2 transport qualification.
It has **not been executed on a Linux host**. It does not deploy accounts, credentials,
encrypted messaging, backups, an enrollment service, or a release-ready server.

## Host and process layout

Build `mestor-server` on a Linux builder with the pinned Rust toolchain and committed
lockfile (`cargo build -p mestor-server --release --locked`). Run the binary as a
dedicated unprivileged application user. The Linux linking/runtime and resource
budget still require measurement on the selected VPS; Windows cross-checking of
the server Rust code is recorded separately in [A1 evidence](../build/a1-server.md).

Install C Tor from a maintained distribution package and run it under the package's
dedicated unprivileged Tor user. On Debian-like systems the package/service is
usually `tor` and its user is `debian-tor`; verify the distribution's actual unit,
configuration path, and ownership before applying commands. This sidecar hosts the
onion service. Windows and Android clients use embedded Arti and need no local Tor
daemon or SOCKS proxy.

## Configure and verify

1. Start the application shell with `mestor-server --bind 127.0.0.1:9847
   --frame-timeout-ms 15000`. The longer frame deadline is a bounded test setting
   for Tor latency. Keep the default connection/request ceilings initially.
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
   identity and virtual port 9847 through trusted operator/application configuration.
   Do not fetch a replacement pin from the server being authenticated, redirects,
   DNS, messages, or an untrusted first connection. Keep private service keys out
   of the repository, issue reports, logs and ordinary client bundles.
6. On the Windows qualification machine, run:

   ```powershell
   cargo run -p mestor-embedded-tor --example onion_probe --locked -- `
       "$env:LOCALAPPDATA/MestorQualification/tor" '<trusted-v3-onion>' 9847
   ```

   First create `MestorQualification` as a trusted private application parent.
   The example creates the dedicated `tor` subtree and refuses permissive existing
   ACLs. It sends only synthetic Hello/Ping requests and uses two streams from one
   Arti instance. Run again with the same path to check persistent cache reuse.
7. Record host/target versions, exact commands, exit codes, timings and failure
   cases in `docs/qa/networking/`. Transport success cannot close OPAQUE trust,
   channel binding, physical-device, lifecycle, or distribution gates.

If the onion service is unavailable, the client must report an error. There is no
direct application connection, SOCKS configuration, clearnet destination, or alternate
host option in the adapter. Tor itself necessarily connects to relay/directory IPs;
that is different from sending Mestor application frames to a clearnet server.

## Operational limits

The sample's TCP loopback hop is accessible to local processes. The test host and
its operator are trusted; binding an onion identity is not application isolation
from a compromised host. Unix sockets or an authenticated local hop can be revisited
with the production server integration. The Tor Project's [onion-service guide](https://community.torproject.org/onion-services/setup/)
explains forwarding, persistent service keys, and the Unix-socket option.

Keep service keys in an operator-controlled encrypted backup and verify restoration
before relying on the identity. The sample does not automate backup, firewall,
systemd hardening, bridge support, log retention or deployment. No Linux deployment
is implied by the checked-in configuration.
