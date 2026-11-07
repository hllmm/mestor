# A2 Windows outage and lifecycle — 2026-11-07

The Windows debug probe recovered from an onion service outage in the same UI
process with one Arti instance. It also completed a normal window close. The new
power subscription passed registration and callback tests on Windows 11 Pro x64
10.0.26300 with Rust 1.98.1. The live peer was the Ubuntu/WSL2 release TLS server
and its C Tor sidecar from [the Linux qualification](a2-linux-server.md).

| Native action | Generation | Worker state | Attempts | Successes | Tor instances |
| --- | ---: | --- | ---: | ---: | ---: |
| Launch with revision 3 and existing private cache | 1 | connected | 1 | 1 | 1 |
| Pause checks, then click Check onion while paused | 2 | paused | 1 | 1 | 1 |
| Stop the test onion host and click Resume checks | 3 | failed (`connect`) | 2 | 1 | 1 |
| Start the same test host and click Check onion | 4 | connected | 3 | 2 | 1 |
| Close the window and wait for process exit | 5 | stopped | 3 | 2 | 1 |

Process identity was checked by PID, executable path and start time before and
after the outage. The Linux controller confirmed both owned processes stopped
before the failure attempt, both started for recovery and both stopped at cleanup.

## Windows power events

The debug probe registers for `PBT_APMSUSPEND` and `PBT_APMRESUMEAUTOMATIC` before
starting its network worker. Suspend closes the power gate and invalidates pending
application checks. Automatic resume opens that gate and creates a fresh generation
when the manual gate is open. Duplicate notifications leave the generation stable.
The later user-presence notification is ignored. Closing the probe clears the
callback recipient and unregisters the native subscription. Opaque recipient tokens
isolate delayed callbacks across registrations. [Windows registration API](https://learn.microsoft.com/en-us/windows/win32/api/powerbase/nf-powerbase-powerregistersuspendresumenotification) and
[automatic resume event](https://learn.microsoft.com/en-us/windows/win32/power/pbt-apmresumeautomatic).

The regression test calls the actual register/unregister APIs and delivers
simulated notifications to the callback. It covers cancellation, exactly one
generation on wake, manual pause surviving sleep/wake and stale recipient tokens.
The real S3 event delivery and wake exchange remain unverified.

## Traffic observation

The non-elevated account received access denied from `pktmon status`. The sampler
used `netstat -ano` with the probe PID and retained aggregate socket counts. During
the outage it bound exclusive listeners on `127.0.0.1:9847` and `[::1]:9847`.
An explicit direct connection to each listener passed before the failed onion
attempt. Both listeners received zero connections during the 90-second observation.

| Phase | Samples | Maximum remote TCP rows | Maximum loopback TCP rows | Maximum TCP rows to port 9847 | Maximum UDP bindings | Canary accepts after self-check |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 8 | 2 | 0 | 0 | 0 | — |
| Outage | 142 | 2 | 0 | 0 | 0 | 0 |
| Recovery | 8 | 2 | 0 | 0 | 0 | — |

The listeners directly cover a loopback fallback to the service port during the
test. Socket samples can miss short-lived connections and lack packet, relay identity
and system DNS attribution. This run isolates a service outage. Windows adapter
loss, full traffic/DNS inspection and physical Android ARM64 remain open.

## Reproduce

Build and launch the debug probe with the trusted public QA record as described in
[native setup](a2-native-app.md). With the Linux host running, wait for one successful
check. Pass the running probe PID to the sampler:

```powershell
python tools/qa/windows-onion-observe.py $probePid --seconds 4
python tools/qa/windows-onion-observe.py $probePid --seconds 90 --canary
```

Run the second command after pausing the probe and stopping the owned Linux host.
Wait for the readiness record with two self-checks, then press Resume checks.
Require the failed result during the observation window. After the sampler releases
the listeners, start the same host, press Check onion and require a fresh successful
exchange on the original process. Close the probe and check its final private status
record for `stopped`.

The host passes 69 default and 74 feature tests, formatting and Clippy with warnings
denied. Both Android target Clippy lanes pass with the debug feature. The new
Windows-only dependency edge reuses pinned `windows-sys 0.61.2`. The default target
trees and reviewed source boundaries match, with three existing selected advisory
errors and zero license/source errors. [Dependency ledger](../../architecture/dependency-validation.json).

Ignored snapshots, socket counts and build logs are under
`.validation/a2-windows-lifecycle/`. Probe EXE SHA-256
`8852B3A0BEA254CB110D7E59B2E0D63EB5503DCB79E3B7B71156C0C88EE6AA53`.
