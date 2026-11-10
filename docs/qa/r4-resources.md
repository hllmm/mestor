# R4 resource measurements

## Artifact size baseline

Measured on 2026-11-09 using Windows 11 Pro build 26300 on an AMD
Ryzen 5 5600X with 16 GiB installed RAM. The Android package includes
ARM64 and x86-64 libraries. The paths identify the debug build outputs
available during qualification.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `target/debug/mestor-platform-probe-ui.exe` | 67,105,792 | `e7203728187b3bf7c62305de16dcaa3753aca50262deac80f33582ea711e7077` |
| `apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk` | 168,912,648 | `3f539b226eda41f76c88a27754391a8ae0f78d389cd885578bc0cf53b1428b8f` |

The APK contains 65,646,096 uncompressed bytes for the ARM64 native
library and 76,961,008 for the x86-64 library. Release package sizes
remain to be measured.

```powershell
$exe = 'target/debug/mestor-platform-probe-ui.exe'
$apk = 'apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk'
Get-Item -LiteralPath $exe, $apk | Select-Object Name, Length, LastWriteTimeUtc
Get-FileHash -LiteralPath $exe, $apk -Algorithm SHA256
python -m zipfile -l $apk | Select-String 'lib/.+\.so'
```

## Local TLS workload

The ignored registration fixture creates a fresh temporary SQLite database and
runs bounded concurrent synthetic account flows against the real loopback TLS
listener. Each user redeems an operator grant, logs in through OPAQUE, publishes
and finds its exact username, and installs mailbox capabilities to submit, fetch
and acknowledge a synthetic 4 KiB envelope. It measures each flow stage,
including its connection setup, and records attempted, successful and failed
stages. Later stages are skipped after a user fails. Percentiles use nearest
rank over successful stages. Connection admission and the SQLite writer use
their default limits of 64 connections and 32 waiting writes.

The client helper has a 2-second deadline per wire read/write. The server has a
5-second frame deadline. The fixture shares one process and Tokio runtime between
load generation and the server. It uses the debug-only account qualification
feature and a local TCP connection. These settings affect timings and the
observed limits.

```sh
MESTOR_QA_LOAD_USERS=25 MESTOR_QA_LOAD_CONCURRENCY=2 \
  cargo test -p mestor-server --features registration-qualification --test registration \
  --locked load::local_tls_load -- --ignored --nocapture
```

### WSL2 results

The 2026-11-09 runs used the same Ryzen 5 5600X host and Ubuntu WSL2
kernel 6.6.87.2. The test executable ran on one logical CPU using
`taskset -c 0`. GNU time sampled the combined client and server test
process. The memory value is peak RSS, and CPU time includes both user
and system time. The runs did not impose a separate memory limit.

| Accounts / concurrency | Completed | User flow error rate | Elapsed s | CPU s | Peak RSS KiB | Final DB / WAL bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 25 / 2 | 25 / 25 | 0% | 41.39 | 30.28 | 33,288 | 241,664 / 4,136,512 |
| 50 / 8 | 48 / 50 | 4% | 47.25 | 45.86 | 34,260 | 327,680 / 4,157,112 |
| 75 / 65 | 21 / 75 | 72% | 24.49 | 24.32 | 35,044 | 327,680 / 4,132,392 |

The database began at 204,800 bytes with an empty WAL in each run.
The final sizes were sampled before closing the writer. This includes
the allocated WAL space after messages have been acknowledged.

| Accounts / concurrency | Stage | Successes / attempts | p50 / p95 / p99 (ms) |
| --- | --- | ---: | ---: |
| 25 / 2 | Registration | 25 / 25 | 877 / 1,947 / 2,010 |
| 25 / 2 | Login | 25 / 25 | 962 / 2,192 / 3,055 |
| 25 / 2 | Directory publish and lookup | 25 / 25 | 102 / 822 / 956 |
| 25 / 2 | Mailbox round trip | 25 / 25 | 732 / 1,894 / 2,269 |
| 50 / 8 | Registration | 49 / 50 | 2,611 / 3,618 / 3,878 |
| 50 / 8 | Login | 48 / 49 | 3,755 / 5,374 / 6,332 |
| 50 / 8 | Directory publish and lookup | 48 / 48 | 576 / 1,851 / 3,270 |
| 50 / 8 | Mailbox round trip | 48 / 48 | 307 / 817 / 5,996 |
| 75 / 65 | Registration | 22 / 75 | 13,319 / 13,511 / 13,511 |
| 75 / 65 | Login | 21 / 22 | 10,451 / 14,861 / 15,074 |
| 75 / 65 | Directory publish and lookup | 21 / 21 | 157 / 6,514 / 6,546 |
| 75 / 65 | Mailbox round trip | 21 / 21 | 537 / 555 / 558 |

The 50-account run had two client deadlines. The 75-account run had
41 `Busy` results while issuing operator grants and 13 client deadlines.
Peak server task counts were 3, 9 and 34 respectively, with zero
connection admission rejections in all three runs. The largest run
reported two transport errors. Latency in that run describes the
smaller set of successful stages. Raw results are under
`.validation/r4-resources/load-*-final.log`. The regular registration
suite passed 38 tests, and Clippy passed with warnings denied.

### Target ARM64 VPS results

On 2026-11-10, the 2-vCPU Ubuntu 26.04.1 ARM64 VPS had 903 MiB of RAM
and no swap. The test executable was built from `b70b7b5` in the
optimized `release-accounts` profile for `aarch64-unknown-linux-gnu`,
with verified SQLite 3.54.1 linked statically. The executable SHA-256
was `9a0e4589987b579984201b317f233d0031f653c68569ac269f4dd833df825dc2`.
The checkout lockfile SHA-256 was
`d637ccc4faf790bd8107e9d02068b125ff678683d676b922b7b056d43a1e736f`.

Each run executed `registration-arm64 --ignored --exact load::local_tls_load --nocapture`
in a fresh systemd user unit with a 256 MiB memory limit, a quota of
half a vCPU, a 32-task limit and a five-minute runtime limit. The
workload shared a process between the synthetic client and loopback TLS
server. Each run used a fresh database with 204,800 bytes and an empty
WAL at startup. Peak memory is for the entire cgroup. WireGuard was
active before and after the runs.

| Accounts / concurrency | Completed | Flow error rate | Elapsed s | Workload CPU s | Cgroup peak MiB | Final DB / WAL bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 25 / 2 | 25 / 25 | 0% | 8.88 | 2.73 | 33.2 | 245,760 / 4,120,032 |
| 50 / 4 | 50 / 50 | 0% | 12.98 | 5.38 | 34.2 | 307,200 / 4,144,752 |
| 75 / 8 | 75 / 75 | 0% | 16.59 | 8.01 | 34.1 | 352,256 / 4,165,352 |
| 100 / 16 | 100 / 100 | 0% | 21.38 | 10.60 | 35.1 | 499,712 / 4,140,632 |
| 128 / 16 | 128 / 128 | 0% | 27.27 | 13.58 | 34.3 | 577,536 / 4,165,352 |
| 128 / 24 | 128 / 128 | 0% | 27.21 | 13.57 | 35.6 | 634,880 / 4,181,832 |
| 128 / 32 | 123 / 128 | 3.9% | 26.70 | 13.33 | 36.9 | 581,632 / 4,161,232 |

Each cell gives p50 / p95 / p99 in milliseconds for completed
operations.

| Accounts / concurrency | Registration | Login | Directory publish and lookup | Mailbox round trip |
| --- | ---: | ---: | ---: | ---: |
| 25 / 2 | 98 / 155 / 193 | 180 / 194 / 194 | 99 / 179 / 180 | 274 / 284 / 316 |
| 50 / 4 | 252 / 379 / 426 | 317 / 402 / 416 | 106 / 385 / 445 | 279 / 477 / 710 |
| 75 / 8 | 596 / 709 / 840 | 604 / 703 / 918 | 178 / 902 / 1,106 | 337 / 491 / 935 |
| 100 / 16 | 1,027 / 1,408 / 1,425 | 920 / 1,464 / 1,619 | 406 / 1,515 / 1,520 | 715 / 1,422 / 1,622 |
| 128 / 16 | 1,141 / 1,405 / 1,431 | 1,312 / 1,449 / 1,804 | 371 / 1,399 / 1,409 | 442 / 1,314 / 2,141 |
| 128 / 24 | 1,491 / 2,613 / 2,633 | 1,803 / 2,783 / 2,789 | 741 / 2,312 / 2,421 | 629 / 1,289 / 1,502 |
| 128 / 32 | 2,156 / 3,709 / 4,002 | 2,460 / 3,754 / 3,775 | 847 / 2,589 / 2,808 | 885 / 1,391 / 1,965 |

At 32 concurrent users, four login stages and one directory stage
hit a client wire deadline. The server reported five transport errors
and zero connection admission rejections. The memory controller
recorded zero OOM events. CPU throttling was recorded in every run.
All 128 accounts completed at 24 concurrent users, with a login p95
of 2,783 ms. At 16 concurrent users the login p95 was 1,449 ms. Cleanup
verified zero remaining fixture units and directories. Raw per-stage
counts, cgroup counters and host snapshots are under
`.validation/r4-vps/`.

### Target VPS onion transport

The same ARM64 VPS ran the release account service with Tor 0.4.9.16
from the signed Tor Project repository. Tor and the server shared an
unprivileged transient systemd unit with half a vCPU and a 256 MiB
memory limit. The server listened on `127.0.0.1:9847`. At the end of
the transport and account rehearsal the unit had used 4.41 CPU
seconds and had a peak memory charge of 54.0 MiB.

A Windows x64 probe used a fresh Arti cache and one client instance.
It bootstrapped in 8.78 s and completed all 25 sequential authenticated
TLS Hello/Ping exchanges. The connection and exchange latency
p50/p95/p99 was 1,496/3,463/45,423 ms. The first connection was the
45,423 ms sample. A wrong CA was rejected before application traffic.
The native Windows release client also registered and signed in with
a synthetic account on that service. After the VPS restart, the first
warm Arti attempt hit its 60-second connect timeout. A later run
completed two verified exchanges in 13.28 s. This run measures an onion
transport sample and one account workflow. The concurrent account
capacity results above apply to loopback TLS. Evidence is under
`.validation/vps-onion/`.

## Windows headless Arti measurements

The debug `onion_probe.exe` used the Windows host above and a temporary
private Tor cache. A WSL2 C Tor sidecar hosted the test onion. The probe
measures from client initialization through bootstrap and requires two
TLS-verified Hello/Ping exchanges to record a complete transport run.
The sampler reads process working set every 200 ms and takes total process
CPU time and logical cache file sizes. These are headless transport probe
measurements.

| Cache | Bootstrap ms | Process elapsed ms | CPU ms | Peak sampled working set bytes | Cache growth bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh | 57,126 | 85,650 | 8,453 | 43,184,128 | 10,787,478 |
| Reused | 3,907 | 31,404 | 8,281 | 45,035,520 | 710 |

In both measured runs the onion connection returned `Connect` before
any verified exchange. An earlier cold attempt reached the 120-second
process deadline.

```powershell
cargo build -p mestor-embedded-tor --example onion_probe --locked
tools/qa/windows-onion-resources.ps1 -Probe target/debug/examples/onion_probe.exe `
    -TrustRecord '<trusted QA record>' -PrivateRoot '<unused directory under a private parent>'
```

The sampler reuses the same cache on the second process launch when
the first run reaches bootstrap. Use `-WarmOnly` with an existing
qualification cache to repeat that lane. A partial or failed exchange
produces JSON and a nonzero exit code. Local records are under
`.validation/r4-resources/windows-transport*.json`.

## Android Studio API 35 recheck

The Android SDK emulator reported x86-64, two vCPUs and 2,532,416 KiB of
guest RAM. The test installed the signed debug qualification APK from
the [native account recovery run](../protocol/recovery.md#native-account-screens).
It matched the recorded APK hash and was 144,114,548 bytes.

The application verified the onion service 93 seconds after launch with
existing guest app storage. An account challenge request reported offline
10 seconds after airplane mode was enabled and both Wi-Fi and mobile data
were disabled. With airplane mode off and Wi-Fi restored, the same app
process automatically verified the service within 38 seconds. The next
challenge showed both images 9 seconds after verification.

| UI snapshot | PSS (KiB) | RSS (KiB) | Process CPU in one 1-second sample |
| --- | ---: | ---: | ---: |
| Connected welcome | 120,191 | 211,456 | 1.0% |
| CAPTCHA displayed | 128,095 | 220,376 | 1.0% |

`adb shell dumpsys meminfo org.mestor.probe` supplied memory. CPU uses the
second sample from `adb shell top -b -n 2 -d 1 -p <pid>`. The CPU values
describe the visible screens, with no sustained workload. Local evidence
is under `.validation/android-studio-recheck/`.

## Remaining measurements

- Record idle and active UI RAM and CPU, wakeups, disk growth,
  bandwidth, and verified end-to-end reconnect latency on Windows and
  Android. Record Android emulator and physical-device runs separately.
- Record end-to-end bandwidth and run a sustained workload through
  the production onion deployment. The VPS rehearsal above measures
  the temporary Tor and server stack.
