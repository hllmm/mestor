# A4 registration challenge — 2026-11-07

The server exposes the rotation challenge after Hello on verified TLS connections
when account storage is enabled with `--database`. The native debug probe fetches
and submits challenges through its existing authenticated onion path. Account
creation belongs to A5.

## Wire and storage

The framing header and Hello are unchanged. These tags extend the private v1.0
shell. Upgrade older deployments before requesting them.

| Tag | Direction | Exact payload |
| --- | --- | --- |
| `0110` | Client | Operation ID (16 bytes), private scope nonce (32 bytes) |
| `0111` | Client | Same operation and nonce, challenge ID (16 bytes), submitted turn (u8) |
| `8110` | Server | Challenge ID, reference image, scrambled image |
| `8111` | Server | Registration grant token (32 bytes) |

Each image is 9,216 row-major grayscale bytes for a 96 × 96 raster. The server
uses OS randomness for the ID, marker offsets and target rotation. It stores
the target server-side. Turns are 0–71 clockwise steps of 5°. The verifier
accepts one step of circular tolerance and generation excludes poses already
within tolerance. Image matching can automate this fixed-shape puzzle. Its
scope is the private alpha.

An operation uses independent random nonzero ID and nonce values. The database
stores the operation ID and SHA-256 of
`Mestor/registration-scope/v1\0 || operation_id || nonce`. The client can share
the commitment with the operator and retains the nonce. Start, solve and later
registration can use separate verified TLS connections. A5 binds the OPAQUE
exchange to its own TLS channel. [Service channel contract](service-channel.md).

The server gives a challenge 120 seconds and three attempts. A wrong turn spends
one attempt. Expired, exhausted, mismatched and previously solved requests return
`CaptchaRejected` (18). Scope mismatches leave the attempt budget intact. The
right answer atomically marks the challenge solved and mints a grant with a
fresh 120-second lifetime. Resource ceilings return `Busy` (19).

The store caps challenges and grants at 256 rows each. An unexpired challenge or
grant blocks a new challenge for its operation/scope. An unexpired grant also
blocks another grant for the scope. Issuance prunes at most 32 expired rows of each
type and retains challenge rows referenced by grants. The shell budgets eight
CAPTCHA requests per TLS connection. Four render jobs can run or wait for the
database. A spawned render retains its permit through completion if its caller
drops the reply.

A grant is 32 random bytes. The database stores only SHA-256 of
`Mestor/registration-token/v1\0 || token`. `consume_grant` checks the token,
operation, scope, time window and unused state in the caller's SQLite transaction.
The A5 debug harness combines this check with account creation and an operation
receipt. Its integration test redeems a grant issued by the TLS CAPTCHA route.
[Atomic enrollment](registration.md).

## Nonvisual operator route

After approving a registration request, the local operator supplies its operation
ID and scope commitment as 32 and 64 hexadecimal characters.

```sh
mestor-server grant-registration /srv/mestor/private/accounts.sqlite "$operation_id" "$scope_commitment"
```

Use the service owner's private database. On success stdout contains the one-time
token as 64 hex characters. Keep that output private when delivering it to the
approved client. The operator route uses the same expiry and redemption rules.
It grants registration eligibility. Account ownership and sessions require the
later authentication flow. Keyboard controls support visual rotation. Nonvisual
verification uses the operator route, with the full client screen planned for A9.

## Executed verification

- Windows passed 86 default and 91 native-feature tests with Clippy. Ubuntu/WSL2
  passed 62 server, protocol and service-channel tests, Clippy and native release
  linking. The tests cover fixed frames, invalid turns, persistent attempts,
  expiry, scope mismatches, concurrent solves and redemption, operator issuance,
  transaction rollback, allocation ceilings and TLS dispatch.
- Both Android ABIs built and passed feature Clippy. The debug APK passed signature
  and 16 KiB ZIP alignment checks. The Pixel_8 x86-64 API 37 emulator exposed two
  vCPUs and 4,007,036 KiB of guest memory. Its NativeActivity fetched the puzzle
  through embedded Arti and verified TLS to the Linux onion host.
- The final APK rendered both images. Touch moved 0° to 355° and the following
  right arrow returned it to 0°. The server rejected that answer. Fifteen right
  arrows aligned the sample at 75° and the server issued a grant. The test used
  the expected turn from the owned server. The store had one grant and zero accounts.
- The first cold run displayed a System UI ANR. The component restarted and the
  probe flow resumed. A transient connect failure after the controlled server
  restart cleared on the next challenge request. Physical low-resource Android
  and ARM64 runtime remain open.

Run `cargo test -p mestor-protocol -p mestor-server --locked` and
`bash tools/validation/linux-server.sh` for the backend checks. Start the Linux
QA host using `tools/qa/linux-onion-host.py start --captcha` with explicit server
and Tor binary paths. Use `--captcha` again when restarting the server. Build the
APK using `build-android.ps1 -NetworkQualification -TrustRecord <public-record>`,
then open Rotation challenge. Ignored observations and logs are under
`.validation/a4-captcha/`.

Linux release SHA-256
`B4656693E985DC1382A00734B8BD254E667A2591000BD68CE638D3C50D8D88AD`.
Final debug APK SHA-256
`B1F7708BAAA9896DDE45B797F66423CBA5294995AE887FAF1DF9E752E2F7E39C`.

## API 35 emulator recheck

The verified offline qualification APK from `c74dbf1` rendered both images
in the account registration screen on a fresh Google APIs x86-64 emulator.
The guest reported two vCPUs and 2,532,416 KiB of RAM. `dumpsys meminfo`
reported 104,331 KiB PSS and 192,572 KiB RSS for the app with the puzzle open.
Touch advanced the angle from 0° to 5°. An injected Android left-arrow event
left it at 5° in this run.

Using the expected turn from the isolated QA server, the test submitted a
50° offset and observed the remaining attempt count fall from three to two.
Submitting the exact turn then set the server's solve timestamp and displayed
“Rotation verified. Create the account before the grant expires.” The run
stopped at grant issuance. Physical low-resource Android qualification is
still open. Local screenshots are under `.validation/android-target-recheck/`.

Offline qualification APK SHA-256
`9EDA2B9CED304CD1DF6FAA5BEFE3AE647F58A5C4EEDFFFFE65A4F0ED97C5AC44`.

The later native recovery APK from `40cac2d` also rendered both images on
API 35 after a guest network outage. Touch moved the angle from 0° to 5°.
The injected Android left-arrow event left it at 5°. The server rejected
a 50° offset and then accepted the expected turn, which came from the
isolated test server. [Emulator and resource evidence](../qa/r4-resources.md#android-studio-api-35-recheck).

### API 35 keyboard follow-up

The same APK accepted both arrows in a later run. The Android virtual
keyboard device delivered left and right key events and the visible angle
changed from 15° to 10° and back to 15°. Standalone `adb shell input keyboard
keyevent` calls with `KEYCODE_DPAD_LEFT` and `KEYCODE_DPAD_RIGHT` repeated
that sequence. Android's input dispatcher showed both key codes from each
input path. This run used the existing rotation implementation. The
cause of the earlier input failure is unconfirmed.
Physical keyboard and low-resource handset verification remain open.
Local evidence is under `.validation/android-captcha-key/`.
