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

## Remaining measurements

- On Windows and Android, record idle and active RAM and CPU,
  bootstrap and reconnect latency, wakeups, disk growth, and bandwidth.
  Record cache state and separate cold bootstrap from reconnect to an
  existing cache. Record Android emulator and physical-device runs
  separately.
- On the intended Linux VPS, measure the service with 25 synthetic
  accounts under bounded concurrency, then raise the load. Record
  CPU and memory limits, Tor and server settings, the operation mix,
  request counts, error rates, and p50/p95/p99 by operation.
  The available WSL functional qualification is tracked separately.
  [Local Linux environment and earlier observations](networking/a2-linux-server.md).
