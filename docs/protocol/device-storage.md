# Device-local seed storage

The `device-storage` client feature adds a vault for the 32-byte Ed25519
device seed. Enrollment protects the seed before sending Finish through the
vault API. Login and session proofs can load it on demand. The portable
ownership backup continues to use the OPAQUE export key and its own format.
[Enrollment](registration.md), [login and sessions](login.md).

| Platform | Protection |
| --- | --- |
| Windows | Current-user DPAPI. The call forbids interactive prompts and supplies the slot digest as optional entropy. |
| Android | An app-scoped, non-exportable AES-256 key in Android Keystore. AES-GCM uses a provider-generated 12-byte nonce and a 16-byte tag. The slot digest is authenticated as associated data. |

The Android bridge generates the wrapping key on demand for a write. A read
requires the existing key. DPAPI uses the Windows user profile as its security
boundary. Android hardware-backed key support depends on the device.
[Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [Android Keystore key parameters](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec).

## Record and lock behavior

The vault receives an existing app-private directory. Its slot digest is
SHA-256 of `Mestor/local-device-seed/v1\0 || MDS1 || service || account ||
device_public_key`. Service contains the canonical onion hostname and
big-endian virtual port. A file named for the digest contains the four-byte
`MDS1` header and up to 4,096 bytes of platform-wrapped data. The Android
payload is nonce, ciphertext, and tag in that order.

The vault checks that the seed derives the expected device key. It protects
the seed before creating a staging file and synchronizes that file before
publishing it without replacing an existing entry. Repeated persistence
validates the existing entry. A bad record or unavailable protector returns
an error, and the stored record is preserved. A crash can leave a protected
staging file. The directory entry has no separate power-loss guarantee.

New vaults start locked. The caller unlocks after its app authentication
step and locks when leaving that state. Locking blocks writes, reads, and
new proofs through the vault. The vault holds no cached plaintext seed. The
client loads a zeroizing seed only for signing after the login server pin or
session issuer check.

The native qualification window starts locked and uses a synthetic test
record. A Windows focus loss or Android Pause, Stop, or Destroy invalidates
the unlock. Foregrounding enables the unlock control and requires a new
explicit action. The probe performs at most one vault operation at a time
off the UI thread and ignores stale results after a lock. It displays
fixed state labels for vault operations. Production account screens still
need to connect their authenticated unlock and lifecycle to these rules.

## Qualification

Windows unit tests exercise DPAPI reopen, context substitution, ciphertext
tampering, lock, and proof generation. A simulated provider failure confirms
that the vault creates no file.

The Android debug APK has an explicit `-DeviceStorageQualification` build
switch. Its instrumentation operates on synthetic data in the app's
no-backup directory. Run the two phases in separate app processes to check
that a Keystore-wrapped seed survives process death.

```powershell
./tools/validation/build-android.ps1 -DeviceStorageQualification
adb install -r apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk
adb shell am instrument -w -e phase write org.mestor.probe/.DeviceStoreQualification
adb shell am force-stop org.mestor.probe
adb shell am instrument -w -e phase reopen org.mestor.probe/.DeviceStoreQualification
```

Both phases report `mestor_device_storage=0` on success. The reopen phase
also checks authentication failure after tampering and restores its fixture.
Both phases passed on the Pixel_8 x86-64 API 37 emulator. The APK includes both
Android ABIs, passed signature and 16 KiB alignment checks, and launched
NativeActivity after the instrumentation run.

Windows UI Automation exercised explicit unlock, minimize and restore,
explicit unlock again, and manual lock. On the x86-64 Android emulator the
same activity process relocked on Home and resumed locked. Touch reopened
it and locked it manually. A deliberately damaged synthetic record produced
the generic unavailable label. Android's automation tree did not expose
the Slint control labels in this run, so the Android UI check used touch
and screen observations.

Windows passed 90 default and 111 qualification tests. Linux on WSL2 passed
63 default and 79 qualification tests and linked the default release server.
Clippy passed on both hosts and both Android ABIs.
The focused Linux dependency graphs reported zero advisory, license, and
source errors. The full workspace retains the three existing advisory
findings. [Dependency evidence](../architecture/dependency-validation.json).

Physical ARM64 runtime, accessible Android account screens, and production
account unlock integration remain open.
