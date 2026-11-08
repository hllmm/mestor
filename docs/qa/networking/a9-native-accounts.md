# Native account qualification

The Windows executable and Android NativeActivity share the Slint account
screens under the debug-only `account-qualification` feature. They use one
embedded Arti instance, an embedded operator-supplied public trust record,
and TLS verification against the configured onion identity. Registration
and login keep their multi-frame exchanges on one verified stream. Signed
account operations take a fresh binding from each verified stream.

One worker owns SQLite, the device vault, Argon2 and protocol operations.
Slint callbacks enqueue at most one operation. A lifecycle generation
invalidates in-flight work and stale UI results. Android backgrounding
pauses Tor and locks the account. Windows focus loss locks the account,
and Windows suspend pauses Tor. Signing in again requires a password.
The device index stores public keys keyed by service and account. Seeds
stay in the DPAPI or Android Keystore vault.

The registration screen supports rotation and a nonvisual operator grant
bound to the displayed request code. Password and grant fields clear on
submission. A verified ownership backup is required to show the device
replacement confirmation. The prior device stays active until the new
device signs and commits the replacement. The delete screen also requires
an explicit confirmation.

## Running against an isolated Linux host

Build the server with its existing qualification feature in the debug
profile and use a fresh private host directory. The host script creates a
persistent QA-only OPAQUE setup and places its public key in the trust
record before either client is built. Keep the private setup and the TLS
leaf key in that host directory. The default server retains its standard
TLS shell behavior.

```sh
cargo build -p mestor-server --features registration-qualification --locked
python3 tools/qa/linux-onion-host.py start --accounts \
  --root "$HOME/.cache/mestor-validation/a9-accounts" \
  --server target/debug/mestor-server --tor /path/to/verified/tor
```

Copy the public `trust.json` to the build machine through a trusted path.

```powershell
$env:MESTOR_QA_TRUST_RECORD = (Resolve-Path '<trust.json>').Path
cargo run -p mestor-platform-probe --features account-qualification --locked
./tools/validation/build-android.ps1 -AccountQualification -TrustRecord $env:MESTOR_QA_TRUST_RECORD
```

To approve the nonvisual route, pass the two hex strings shown by the
client to the local operator command. Return its output to the client as
the single-use grant.

```sh
mestor-server grant-registration /absolute/path/accounts.sqlite \
  '<operation-id>' '<scope-commitment>'
```

## Evidence from 2026-11-08

- Ubuntu on WSL2 hosted an unprivileged C Tor onion service forwarding to
  the Rust TLS server on IPv4 loopback. A cold Tor directory download
  exceeded the original two-minute startup bound twice. The account QA
  host bootstrapped with the five-minute bound and warmed directory data.
- Windows UI Automation observed the labeled fields and controls and
  exercised operator-grant registration, password login, discovery
  opt-in, profile updates and exact search. The Android x86-64 API 37
  emulator created a separate account after a successful rotation puzzle.
- The Android client connected with embedded Arti, switched themes and
  used exact search. The on-screen keyboard preserved mixed-case input.
  Injected Android hardware key events lost the uppercase modifiers,
  producing a generic login failure with the username preserved.
- Windows handed off its account to Android and Android handed it back
  to Windows. Each new device opened the same account ID and the
  server-side ownership public key stayed identical. The active
  authorization advanced from generation 1 to 2 to 3. A corrupted
  backup presented during the return handoff blocked the confirmation
  and left generation 2 active. The valid ciphertext was restored
  before testing the return handoff. The old Android session could no
  longer search after that handoff. Backgrounding Android cleared
  the account view and the app returned to welcome on resume.
- Windows passed 94 default and 129 qualification tests. Linux passed
  66 default and 96 qualification tests. The
  default Linux server linked in release mode. Both Android ABIs built
  and passed Clippy at API 26. The debug APK passed signature and 16 KiB
  alignment verification.

Android's accessibility hierarchy exposed only generic views. The
Slint labels were visible through Windows UI Automation. Android
screen-reader navigation remains open along with physical ARM64 runtime
and the separate production network and trust gates.
