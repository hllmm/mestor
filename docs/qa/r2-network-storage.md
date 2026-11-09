# R2 traffic and protected storage inspection

## Storage

The Windows TLS restart fixture queued two synthetic messages from real
Signal sessions. Both exact ciphertext envelopes were present in the
server WAL before acknowledgment. The two plaintext markers, private
Signal identity keys, and submitted raw mailbox capabilities were absent
from the corresponding server artifacts. Client SQLite files and existing
sidecars were scanned before delivery and after the messages appeared in
decrypted history.

The invitation fixture checks both encoded links and their raw bearer
capabilities in the protected client databases. It also checks the reply
capability against the Signal invitation envelope. The fixture reopens
the encrypted state and completes the contact exchange.

The password-reset fixture checks the actual rotated ownership backup
in the server WAL, then verifies that it reopens with the new password.
The old and new synthetic passwords, recovery code, ownership seed,
and both device seeds are absent from the server database and WAL.
The existing registration fixture covers its password and private seeds
in the recorded TLS stream, SQLite files and server trace output.
A separate scan of the private Linux account host found zero matches for
the Android synthetic account password in its closed SQLite database
and server log. These scans cover the named artifacts and synthetic values.
Windows passed the message and invitation checks and targeted Clippy.
Linux passed the rotated-backup check. The Windows recovery retest later
passed on the current source after temporarily disabling the Npcap Loopback
Adapter; the adapter was restored to `Up`. The fixture verified the rotated
backup in the WAL and the absence of the tested passwords, recovery code and
private seeds from the inspected artifacts.

## Live traffic

The Windows headless Arti probe completed two verified onion Hello/Ping
exchanges with the private Linux QA service. There were 57 socket samples
with up to six remote TCP sockets, zero sampled loopback or application
service-port connections, and zero sampled UDP bindings. Sampling has gaps
between observations and does not attribute system DNS. PktMon returned
access denied for the capture driver in the current Windows session.

The Windows outage was inconclusive in this run because the loopback
listeners did not pass their positive controls. The earlier A2 outage
run remains a separate observation with successful controls.
[Earlier Windows outage evidence](networking/a2-windows-lifecycle.md).

The Android emulator capture was also inconclusive. The capture observed
packets from the emulator's 10.0.2.15 interface while the app was using
Wi-Fi on 10.0.2.16. The DNS and TCP controls were absent from that capture.
Later capture launches stalled before the emulator finished booting.
The resulting files establish neither app DNS coverage nor absence of
fallback. The isolated test emulator was stopped with Private DNS set to
Off for the attempted plaintext DNS control. A packet capture across the full account and messaging workflow
on both targets remains open. [RFC 7686](https://www.rfc-editor.org/rfc/rfc7686).

## Repeat the capture check

Use an isolated emulator capture and confirm the tested interface first.
In the control window, send a plain DNS query for
`mestor-r2-capture-check.invalid` and open a TCP connection to the
test listener at 10.0.2.2 port 19847. Leave any unrelated interfaces
outside the evidence. With Scapy 2.6.1 on the QA Python path, run:

```powershell
python tools/qa/inspect-synthetic-traffic.py <capture.pcap> --client 10.0.2.15 --require-controls
python tools/qa/inspect-synthetic-traffic.py <capture.pcap> --client 10.0.2.15 --start <utc-seconds> --end <utc-seconds> --consensus <cached-consensus>
```

Repeat `--client` for every recorded source address. The report counts
plain DNS questions parsed in UDP or TCP packets, TCP SYNs on the service
port, and TCP endpoints in the supplied Tor consensus. Other endpoints
remain unclassified. DNS-over-HTTPS, encrypted DNS, fragmented queries,
and process attribution are outside this decoder's scope. A synthetic
PCAP verified that the tool accepts positive controls and independently
rejects an injected onion DNS question or service-port connection.
Raw captures and logs are in the ignored `.validation/r2-inspection`
directory. The report emits aggregate counts.

## 2026-11-09 continuation

`tools/qa/capture-synthetic-traffic.py` now captures one selected Npcap
interface, injects a plaintext DNS question for the `.invalid` control
name, and sends a TCP connection attempt to a supplied test address. It
records the capture window and refuses to overwrite artifacts. On the
Windows QA host, run:

```powershell
python tools/qa/capture-synthetic-traffic.py <capture.pcap> --metadata <capture.json> --iface '<Npcap interface>' --seconds 120 --dns-server 1.1.1.1 --control-address 192.0.2.1
python tools/qa/inspect-synthetic-traffic.py <capture.pcap> --client <host-ip> --control-address 192.0.2.1 --consensus <cached-microdesc-consensus> --require-controls
python tools/qa/windows-onion-observe.py <pid> --port 9847 --seconds 60 --canary --canary-port <free-port> --canary-family ipv4
```

The control-only run captured 310 packets, one DNS control question and one
control SYN, with no onion question or service-port SYN. Two live headless
Arti runs completed both verified TLS Hello/Ping exchanges
(`qoder-windows-onion-probe.log` and `qoder-windows-onion-ipv4-probe.log`).
Their interface captures recorded zero onion DNS questions and zero
service-port SYNs (`qoder-windows-onion-report.json` and
`qoder-windows-onion-ipv4-report.json`). They also recorded 22 and 36
unclassified SYNs at 9 and 10 distinct endpoints, so host traffic is not yet
attributed to the application. A standalone IPv4 socket-observer self-check
passed with ten samples; simultaneous observer attempts failed on the
loopback connect, including a reproducible Python IPv6 timeout. A separate
no-canary run sampled a failed onion retry for 87 intervals with at most two
remote TCP sockets and zero sampled loopback, service-port or UDP bindings.
That is bootstrap/outage evidence only. The WSL relay owns the actual service
port, so `--canary-port` separates the control listener from the observed
service port.

The Windows account UI did not reach `Tor connected · service verified`
after its initial attempt and an explicit Retry. Its capture therefore does
not cover registration, login or search. Pixel 8 stalls before ADB with both
WHPX and `-accel off`; the resulting 24-byte PCAP files are headers only and
are not runtime evidence. A separate Pixel 2 AVD left Pixel 8 untouched but
API 37 still requested 4 GiB, and the ADB server repeatedly failed
`127.0.0.1:5037`. With user approval, the Npcap Loopback Adapter was then
temporarily disabled: ADB start, Python IPv6 loopback and the prior recovery
binary passed; the current source rebuilt with `-j 2` and the recovery test
passed in 3.28 seconds. This identifies the Npcap Loopback Adapter as the
observed loopback blocker for ADB, Python and Rust in this environment.
Disabling only its IPv4/IPv6 bindings was tested and failed, so those
bindings were restored. The accepted fix is to leave the adapter disabled;
ADB, Python IPv6 and the recovery test pass in that state. Android sessions
with the adapter disabled still stalled at WHPX before ADB, including a
Pixel 2/API 35 AVD; stale headless locks were cleared. R2 remains open for
full-workflow attribution, onion DNS/no-fallback proof and Android capture.

### Windows transport recheck with the accepted adapter state

ADB enumeration answered but listed no device. The Windows headless
probe verified two TLS exchanges against the existing private WSL
onion service before the outage and two after restarting that same
identity. The probe used the same private Arti cache across processes.

| Window | Socket samples | Verified TLS exchanges | Maximum remote TCP sockets | Maximum loopback / service-port TCP sockets |
| --- | ---: | ---: | ---: | ---: |
| Before outage | 63 | 2 | 2 | 0 / 0 |
| During outage | 95 | 0 | 2 | 0 / 0 |
| After restart | 62 | 2 | 2 | 0 / 0 |

During the outage, the probe bootstrapped Arti and returned `Connect`.
Listeners on the actual application port 9847 accepted a positive
control on IPv4 and IPv6 before and after the probe. They recorded zero
accepts during the probe. The first attempt could not bind immediately
after stopping the WSL host. The recheck waited for WSL forwarding to
release the port before starting the probe.

Reproduce the sequence with the [Linux test host](networking/a2-linux-server.md)
and the socket observer above. Verify Hello/Ping, stop the owned host,
wait for the port to become available on both families, validate both
listeners and run the headless probe with its warm cache. Restart the
same host and verify Hello/Ping again. Local scripts and logs are under
`.validation/a2-windows-recheck-final`. This covers the Windows
transport outage scenario. Android and the full application workflow
still need packet-level attribution.

### Android API 35 guest capture recheck

A fresh Google APIs x86-64 AVD booted with Emulator 37.2.13.0 using
`-no-window -no-snapshot -no-audio -no-boot-anim -gpu swiftshader -feature -Vulkan -memory 1536`.
The guest reported two vCPUs and 2,532,416 KiB RAM. The emulator's host-side
`-tcpdump` missed the positive controls on the active Wi-Fi route. A guest
capture with `tools/qa/android-ip-capture.c` recorded both a synthetic UDP
DNS query and a TCP SYN to a loopback-backed host listener. The capture
recorded 1,460 packets, zero socket drops, and did not reach its size limit.

The verified offline APK from `c74dbf1` fetched, rendered, rejected and
accepted [a registration challenge](../protocol/registration-challenge.md).
In a separate 47-second capture window the account instrumentation passed
registration by operator grant, login, profile save, exact username search
and deletion of the synthetic account. The window contained 495 packets,
including 238 from guest addresses. The analyzer counted six DNS questions,
zero onion DNS questions and zero TCP SYNs to the service port (9847). Of
the six outbound SYNs, three matched endpoints in the QA host's Tor
consensus and three were TLS connections to Google platform services
(`clientservices.googleapis.com`, `update.googleapis.com` and
`edgedl.me.gvt1.com`). The guest capture covers the whole emulator and
has no per-process attribution. Invitation, message send and receive,
and recovery still need Android traffic verification. [SYN
classification](#syn-classification).

To reproduce on an isolated root-capable test AVD, compile
`android-ip-capture.c` with the NDK's `x86_64-linux-android26-clang` and
push it to `/data/local/tmp`. Start it with
`adb shell su 0 /data/local/tmp/android-ip-capture /data/local/tmp/test.pcap 300`.
Send known DNS and TCP controls on the app's active guest route. Record
each test window using `adb shell date +%s`, stop the capture with `SIGINT`
and retrieve it with `adb exec-out su 0 cat /data/local/tmp/test.pcap`.
Pass the guest IPv4 and IPv6 addresses and the recorded windows to
`inspect-synthetic-traffic.py`. Require both positive controls before
interpreting the application windows. Raw artifacts stay under the ignored
`.validation/android-target-recheck/` directory.

#### Android onion host outage

With the account screen already showing verified service, the test stopped
the owned WSL Tor and server processes and requested a new rotation
challenge from the running Android app. The app reported `Tor is offline`
and explained that the onion service was unavailable. The 26-second guest
capture window contained 144 packets. A direct TCP control received its
expected response and a synthetic DNS control appeared in the capture on
each side of the failed challenge request. The two TCP controls were the
only outbound SYNs in that window. There were zero onion DNS questions
and zero service-port SYNs. This tests loss of the onion host while guest
network access is available, with the qualification APK on this emulator.
The longer capture reached its 32 MiB limit after the outage window and
reported 1,488 socket drops in aggregate. It cannot establish a lossless
capture or complete coverage of the restart period.

After restarting the same onion host, in-app Retry did not recover within
the 100-second observation period. Relaunching the app then displayed
`Tor connected · service verified` within 20 seconds. Recovery in the
running process was unverified in that run.

#### Android reconnect after an account request

Previously the Android account worker scheduled a connection check only
when a previous check failed. An account operation that returned `Offline`
left the UI offline without starting that schedule. The worker now also
schedules a verified connection check after an offline account operation.
It keeps the existing 1–32 second backoff and cancels pending checks on a
service identity verification failure. The connection check runs Hello/Ping.
Users can resubmit the interrupted account operation after verification.

The new API 35 run stopped the same isolated onion host and requested a
rotation challenge. Both DNS and TCP controls passed before and after the
app reported the outage. The 26-second window contained 1,001 packets,
zero socket drops and no cap hit. It contained zero onion DNS questions and
zero service-port SYNs. Its eight outbound SYNs resolve to four Google
platform connections and two loopback connections observed twice each
in the guest-wide capture. [SYN classification](#syn-classification).

The app verified the service automatically 168 seconds after the host
controller reported both processes running. Its PID stayed the same and
the test did not use the Retry button. Requesting a fresh challenge then
rendered the puzzle within 10 seconds. During the restart period, an
independent Windows probe bootstrapped Tor but failed to connect to the
onion service. The controller's readiness timestamp measures process
startup and Tor bootstrap, so the 168 seconds include any time the
service took to become reachable.

The offline build linked both Android ABIs. APK signature and 16 KiB ZIP
alignment checks passed. The Windows host test command was
`cargo test -p mestor-platform-probe --features account-qualification --locked --offline`
with the QA public trust record configured. All 22 tests passed, including
the two reconnect policy regressions. Local logs and guest capture are
under `.validation/android-a2-reconnect/`.

APK SHA-256 `C1D2F63E26B99EF3651F51B93DDB8179AC010592A1417198A04780EE3F335FAD`.

#### SYN classification

The Android windows left eight and three SYNs outside the relay, control
and service-port sets. Re-reading the captures resolves their
destinations; this does not add per-process attribution.

| Window | Client SYNs | Control | Relay | Google platform | Loopback | Other |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Registration, login, profile, search, deletion (47 s) | 6 | 0 | 3 | 3 | 0 | 0 |
| Offline challenge and reconnect (26 s) | 10 | 2 | 0 | 4 | 4 | 0 |

The three Google connections in the account window carried TLS server
names `clientservices.googleapis.com`, `update.googleapis.com` and
`edgedl.me.gvt1.com`. Three of the four in the outage window carried
`android.googleapis.com`, `play.googleapis.com` and
`www.google.com`; the fourth was the plaintext
`connectivitycheck.gstatic.com` request identified by its preceding DNS
query. The four loopback SYNs were two connections to
`127.0.0.1:7810`, each observed twice on the loopback interface. The
application and its pinned trust record reference none of these
platform destinations; its only application-layer destination is the
configured onion service.

The classification reads TLS Client Hello server names from the first
application-data packet of each flow, associates plaintext HTTP with the
immediately preceding DNS question, marks `127.0.0.1` destinations as
loopback, and checks relay endpoints against the cached consensus. A
guest-wide capture identifies destination services, not the emitting
process; the per-process section below covers that for the exposed
flows.

#### Android messaging capture

Two synthetic accounts ran on one isolated API 35 emulator. Each created
a signed invitation link and saved the other's link; one accepted the
request before either sent text. The capture then covered send, upload,
receive, reply, upload and final verification of "R2 alpha to beta" and
"R2 beta to alpha". Every stage completed and both histories showed the
opposite message.

The guest capture recorded 3,221 packets and 1,515,458 bytes with zero
socket drops and no size cap. The synthetic DNS and TCP controls passed
before and after the workflow. The analyzer counted 17 client SYNs: 13
at cached-consensus relay endpoints, two controls, and two TLS
connections to `voilatile-pa.googleapis.com` and
`android-context-data.googleapis.com`. It counted zero onion DNS
questions and zero service-port SYNs in the whole capture and in each
stage window.

| Stage | Client SYNs | Relay | Control | Google platform | Onion DNS | Service-port SYNs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Send alpha to beta | 2 | 2 | 0 | 0 | 0 | 0 |
| Upload alpha message | 3 | 3 | 0 | 0 | 0 | 0 |
| Receive and reply on beta | 2 | 2 | 0 | 0 | 0 | 0 |
| Upload beta reply | 5 | 3 | 0 | 2 | 0 | 0 |
| Verify reply on alpha | 3 | 3 | 0 | 0 | 0 | 0 |

The two Google destinations are platform services; the application and
its trust record reference neither. The capture is guest-wide and runs
the two accounts alternately in one app, so it adds no per-process
attribution. A separate capture below covers the invitation exchange,
and the device-replacement capture covers recovery. The PCAP SHA-256 is
`920A57C01DE7942C7464903AC3E547360F0B14D4F16921FFD32B4691995D3699`;
reports, stage epochs and the capture are under
`.validation/r2-android-flows/`.

#### Android invitation capture

A separate capture used two fresh synthetic accounts on the same
emulator. Each created a signed invitation link. The first account saved
the second's link and submitted a contact request; the second saved the
first's link and submitted a reciprocal request, then accepted. The
accepting account then sent the first text message.

The capture recorded 5,875 packets and 2,798,961 bytes with zero socket
drops and no size cap. Synthetic DNS and TCP controls passed before and
after. The analyzer counted 24 client SYNs: 21 at cached-consensus relay
endpoints, two controls, and one TLS connection to
`voilatile-pa.googleapis.com`. It counted zero onion DNS questions and
zero service-port SYNs in the whole capture and in every stage.

| Stage | Client SYNs | Relay | Control | Google platform | Onion DNS | Service-port SYNs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Create first link | 2 | 2 | 0 | 0 | 0 | 0 |
| Create second link | 3 | 3 | 0 | 0 | 0 | 0 |
| Submit first request | 4 | 3 | 0 | 1 | 0 | 0 |
| Submit reciprocal request | 2 | 2 | 0 | 0 | 0 | 0 |
| Accept | 3 | 3 | 0 | 0 | 0 | 0 |
| Upload acceptance | 3 | 3 | 0 | 0 | 0 | 0 |

The Google destination is a platform service; the application and its
trust record reference it nowhere. This capture is guest-wide and
alternates the two accounts in one app, so it does not attribute
processes by itself; the per-process section below does. PCAP SHA-256
`4EBAA5355052C96FABD33E211758B9120B4C8FCC4AAB3391C88B58AC4E72C9CC`;
reports and stage epochs are under `.validation/r2-android-flows/`.

#### Repeat the Android workflow capture

Build the account qualification APK offline with the public trust
record. Provision accounts with the `chat` instrumentation mode, then
use the workflow modes in order. `r2-link` writes the exported link to
`files/mestor-account-qa/r2-invitation-link` when it creates the
app-private `r2-export-invitation` marker. `r2-import` reads the peer
link from `files/mestor-account-qa/r2-peer-link`, saves it and sends the
request. `r2-accept`, `r2-sync`, `r2-receive` and `r2-verify` cover
acceptance, upload, receive and final history. `r2-replace` signs in
after `pm clear org.mestor.probe` and commits a new device generation.

Start `android-ip-capture` before the first mode, send the DNS and TCP
controls, run the modes, send the controls again, stop the capture with
`SIGINT`, and analyze with `inspect-synthetic-traffic.py
--control-port 19848`. Pass every observed guest source with
`--client`; record each stage window with `adb shell date +%s`. Raw
artifacts belong under the ignored `.validation/r2-android-flows/`
directory.

#### Android device replacement and recovery capture

Clearing the app data removed the device vault. Signing in with the
existing account and password then used a recovery-scoped session,
retrieved the ownership backup, authorized a device replacement,
committed the new generation, revoked the old device, and signed in
again. The first cold attempt exceeded the Tor verification wait; the
second completed the whole flow in 62 seconds.

The capture recorded 4,269 packets and 3,230,574 bytes with zero socket
drops and no size cap. Synthetic DNS and TCP controls passed before and
after. The analyzer counted ten client SYNs: eight at
cached-consensus relay endpoints and two controls. It counted zero
unclassified SYNs, zero onion DNS questions and zero service-port SYNs
in the whole capture and in the replacement window.

This covers device replacement with recovery-scoped ownership-backup
retrieval. The native client exposes change-password but no
recovery-code reset screen, so that route is not reachable from this
build. Chat re-delivery is a separate native-flow check.

#### Per-process attribution

A 0.5-second sampler (`tools/qa/android-uid-sockets.sh`) read
`/proc/net/tcp` and `/proc/net/tcp6` for 320 samples while the app held
a signed-in session. The app UID is 10209
(`u0_a209`). Relay endpoints came from the cached consensus; the same
window had a guest packet capture with DNS and TCP controls.

The app UID owned 402 sampled socket rows. Every one was an established
connection to one of two cached-consensus relays
(`135.148.103.15:8443` and `87.106.235.75:9001`), each present in 201
samples. The app UID had no socket on the service port and no public
non-relay endpoint. The only non-app public socket belonged to system
UID 10143 and reached a Google IPv6 HTTPS endpoint.

| Check | Result |
| --- | --- |
| App-UID public remote endpoints | 2, both cached-consensus relays |
| App-UID sockets on service port 9847 | 0 |
| App-UID public non-relay sockets | 0 |
| Packet capture | 463 packets, zero drops |
| Client SYNs | 2 relay, 2 control, 2 Google platform |
| Onion DNS questions / service-port SYNs | 0 / 0 |

The two Google SYNs carried `android-context-data.googleapis.com` and
`voilatile-pa.googleapis.com` and match the non-app system sockets, not
the app UID. `/proc/net/tcp` covers TCP only, so UDP and DNS
attribution still come from the packet decoder. The sampler can miss
short-lived sockets, and this run held one signed-in session without
chat. PCAP SHA-256
`87F53D05B1750F7E77A7DAE8176C108AB50355260A99B4447B8896CB27536B8F`;
samples, reports and stage epochs are under
`.validation/r2-android-flows/`. PCAP SHA-256
`211DE5929B1139A47DCE5E076F4DD9966DDEED04D970DDDC93749A0F130D1F55`;
reports and stage epochs are under `.validation/r2-android-flows/`.
