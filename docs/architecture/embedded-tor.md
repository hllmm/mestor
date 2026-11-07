# Embedded Tor application boundary

`mestor-embedded-tor` wraps the pinned Arti 0.48.0 client selected in
[ADR 0001](adrs/0001-platform-dependencies.md). This is the first A2 implementation
increment. The subsequent [TLS service channel](../protocol/service-channel.md)
implements [ADR 0002](adrs/0002-authenticated-service-channel.md). Account services
remain gated; a verified service transport is not an authenticated account session.

## Destination and instance ownership

Native startup constructs `OnionService` from trusted configuration and starts one
`EmbeddedTor`. Clones share the same `Arc<TorClient>`, cache, guards and four-attempt
ceiling. Connection requests take no arbitrary host parameter. The wrapper exposes no Arti
builder, SOCKS listener, DNS/exit-stream API, client key import/signing API, relay
configuration, generic key-manager RPC, environment configuration loader or direct
TCP fallback. The qualification example's trust-record path is operator test input;
shipping native applications still need their trusted configuration provisioning.

Hostnames are bounded at exactly 62 ASCII bytes before Arti's parser allocates. The
upstream `HsId` parser checks the v3 encoding, version and checksum; `HsIdKey`
validates its public-key encoding. Stored spelling is lowercase, port is nonzero.
URLs, IPs, v2 names, subdomains, embedded ports, trailing dots and whitespace fail.
Arti receives only that stored hostname/port and uses its default non-optimistic
onion stream, so `connect` waits for the upstream connection result. No application
payload is sent by the adapter itself. The public dial API is now
`connect_authenticated`: a matching `ClientEndpoint` is required, hostname/port
are checked before bootstrap, and TLS verification finishes before returning.
There is no public raw/plaintext Arti stream API.

Initialization uses manual bootstrap mode. Calls have a 120-second bootstrap wait
and a subsequent 60-second connection wait. Four in-flight bootstrap/connect calls
are admitted through TLS completion; excess calls return `Busy` immediately with no application waiter
queue. Dropping a timed-out future does not promise that Arti's shared bootstrap
tasks stop. Reuse the handle; do not create a client or change guards on each retry.
The wrapper performs no payload retry or application replay. Limits on established
streams and account operations belong to the upcoming client-core integration.

## Storage and TLS runtime

Startup supplies an absolute dedicated root under an existing trusted private
application parent. Android must use its internal app data directory; Windows
startup must provision its OS application-data parent. Network data never chooses
this path. Missing parents, root paths, `..`, files, root-path symlinks/junctions,
and Windows network paths fail. Persistent `state` and `cache` children are distinct;
normal reconnect/restart does not erase guard state or cached directory data.

Unix/Android use fs-mistrust's private-directory checks. Both the preparation check
and Arti's storage permission builder ignore permission-disabling environment
variables. No `dangerously_trust_everyone` or ignored parent prefix is enabled.
fs-mistrust's documented Unix ACL/SELinux and trusted-user limitations still apply.
Native Unix/Android startup must establish a restrictive process file-creation mask
before starting threads (qualification uses `umask 077`). The wrapper does not
change a process-global umask from an async library. The Android shell's permissive
default created a 0666 cache lock that Arti correctly refused on reopening; see the
recorded failure. The debug native probe now verifies 0077 in the actual emulator
NativeActivity and successfully reopens its private cache. Physical-device and
production startup qualification remain open.

fs-mistrust 0.16.1 explicitly accepts every Windows ACL. The wrapper therefore
creates root/state/cache with protected inheritable full-access entries for the
current process user and SYSTEM, with the process user as owner. Existing top-level
directories must have protected DACLs. All existing descendants must be regular
files/directories, owned by that user, with only allowed user/SYSTEM ACEs and an
effective full-access user ACE. Directory grants must propagate to both files and
subdirectories without `NO_PROPAGATE`. Unknown/denying ACE types, null/permissive DACLs,
reparse points and more than 16,384 entries fail. It rejects problematic existing
ACLs rather than silently rewriting them. New Arti files inherit the private DACL.
This is a local subtree policy: native startup must establish the trusted private
parent. It is not a full Windows ancestor-ACL, administrator, hostile-owner, network
filesystem, or concurrent trusted-user attack proof.

The adapter installs the selected Rustls Ring provider once, before constructing
Arti's runtime. Native startup can call the same `initialize_crypto_provider` helper
before UI/worker initialization; repeated calls reuse its result. A provider already
installed by another component returns an error. Service-channel
configurations use explicit Ring providers. Their sole root is the provisioned
service CA, with standard WebPKI verification and no OS/public-root fallback.

## Errors, tracing and source review

Application errors and `Debug` output contain static coarse categories, not upstream
error strings, paths, onion addresses or payloads. The wrapper adds no tracing
subscriber. Arti has its own diagnostics: the production logging subscriber must
filter/review upstream output before enabling it. The example installs no subscriber.
This does not inherit the A1 server's logging test guarantee for all Arti logs.

The actual application entry path is `TorClient::with_runtime` → local client
initialization with built-in client config → `bootstrap` → `connect` with a validated
v3 hostname. No application calls a key-manager, generic RSA, relay or authority
API. The reviewed feature/source boundary check remains unchanged and must pass
on Windows and both Android targets. This confirms the adapter's role boundary,
not a new exhaustive call graph or remediation of RUSTSEC-2023-0071. RSA private
helpers remain compiled; the previous raw advisory and release holds remain open.

The channel construction and coordinated out-of-band trust-change policy are
recorded in ADR 0002. Before accepting account traffic, A5 must validate the actual
suite/setup/key pin, retain binding state, release material only after its checks,
and close each mechanism's TLS connection. Production trust installation, protected
rollback/lifecycle and production adoption remain open. Account messages are
unavailable. See the [Linux runbook](../operations/onion-test-deployment.md),
[first transport evidence](../qa/networking/a2-transport.md) and
[TLS evidence](../qa/networking/a2-service-channel.md).

## Debug native qualification boundary

The opt-in `network-qualification` probe embeds an explicitly trusted bounded public
record at debug build time; release builds reject the feature. Its single worker
owns one Tokio runtime/Arti client. The OS supplies the trusted private parent:
Windows `LOCALAPPDATA`, Android internal data. Only that parent is canonicalized
before joining the dedicated root. `prepare_storage_root` runs on a blocking worker
before persisting public QA metadata. Android verifies its existing process umask
without changing global state after threads exist.

A bounded SQLite high-water store, keyed by canonical onion/port, atomically rejects
lower revisions and changed bytes at equal revision before Tor creation. It caps
services at 32, bundles at 36,864 bytes and revisions at positive i64. It stores no
credentials. This detects accidental in-place rollback, not uninstall, hostile local
edits or restoring the whole app-data snapshot. It is not the production trust-update
channel or Keystore/Windows-backed rollback protection.

Android Activity Resume/Pause/Stop/Destroy and explicit QA buttons feed a single
watch channel with monotonically changing generations. Pause cancels the in-flight
application future; latest lifecycle intent wins over a ready result. UI delivery
checks the generation again. Retry cannot resume a paused worker; Stop is terminal.
Each active generation opens a fresh TLS Hello/Ping exchange with the same Tor
instance and cache, without automatic timer/replay. Surface recreation alone does
not change Android foreground state. The Windows debug probe keeps a separate
suspend gate. Wake starts a new check when the manual gate is open. The real
system sleep/wake run remains open. [Windows lifecycle evidence](../qa/networking/a2-windows-lifecycle.md).

`set_background` selects Arti Soft/Normal dormancy, a resource hint rather than a
firewall. Shared bootstrap/relay work may continue; the caller must cancel/gate its
own requests. Worker shutdown is bounded, and only fixed states/coarse errors/
counters enter the private status JSON (maximum 1 KiB). Native execution evidence
and remaining qualification are [recorded separately](../qa/networking/a2-native-app.md).
