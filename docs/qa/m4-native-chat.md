# Native chat qualification

The Windows and Android account qualification builds open Conversations
from account settings or an exact directory result. Chat activation
uses the current device and a fresh password-authenticated ownership
backup to sign the Signal identity. The device vault derives a
domain-separated chat storage key from the protected device credential.
The private Signal identity is stored encrypted. Its signed public
certificate identifies the store on later opens.

Chat runs on the existing account worker. The worker opens the
protected store before polling. Switching to another command cancels
the in-flight exchange and gives the command priority. Android pause,
stop and destroy events cancel the work and close the account view.
The app drops the decrypted chat view on lock. After sign-in, the
same device can reopen the store and resume durable work.

## Invitations and conversations

Both contacts exchange signed invitation links out of band and save
the other's link before processing a first request. This supplies the
expected sender certificate without a directory lookup from mailbox
data. An exact directory result can refresh an already pinned contact
when the account and ownership key match. The UI generates a link
after the owner confirms the account password. The link is a bearer
secret and is redacted from the Android accessibility snapshot.

The invitation worker polls the separate invitation queue. A versioned
envelope prefix carries the same opaque conversation route used for
text dispatch. The service can observe that route. The authenticated
Signal body carries the account IDs and action. A receive transaction
commits Signal state, the contact transition and the pending mailbox
ACK. An outgoing transaction commits the local transition and the
exact retry envelope together. Ordinary messaging grants are
installed before sending acceptance or confirmation.

The native view shows friend and request states, paged history,
the composer, manual mailbox retry, delivery states, numeric
fingerprint verification, privacy preferences and Tor status.
Remove sends an authenticated control through the ordinary mailbox.
Block records a local fence and retries the signed mailbox operation.
Local deletion replaces the protected message body with a protected
deduplication digest. Previously queued ciphertext and older backups
retain their own lifetimes. The native composer exposes text.

## Verification

The client fixture uses real Signal ciphertext for mutual introduction,
a persisted prekey claim, request, accept, confirm, text, local deletion,
replay and removal. It reopens SQLite across the workflow and verifies
stable grants and ACKs. The previous M4 fixtures exercise simultaneous
text, four-day offline delivery, quota exhaustion, cancellation, lost
responses and live TLS connection reuse. A separate Windows fixture
runs both encrypted peers over a live qualification TLS server and
restarts that server with both clients closed. It checks exact upload
retry, receipt and ACK separation, and one incoming history entry
per peer. The sender clocks model messages created four days earlier.

Run the live TLS fixture with the existing public QA trust record.

```powershell
cargo test -p mestor-platform-probe --features messaging-qualification --test messaging_restart --locked
```

On the synthetic Android account host, the chat instrumentation
modes can be run consecutively. Pass the first mode's operator grant
through the existing app-private file. Stop the app between the modes.
The second mode signs in again, opens the previously provisioned chat
store and checks the saved privacy preference before deleting the
synthetic account. [Account fixture and grant transfer](networking/a9-native-accounts.md).

```powershell
adb shell am instrument -w -r -e mode chat org.mestor.probe/.AccountAccessibilityQualification
adb shell am force-stop org.mestor.probe
adb shell am instrument -w -r -e mode chat-reopen org.mestor.probe/.AccountAccessibilityQualification
```

The final Windows qualification passed 158 tests, including the
live TLS restart fixture. Linux passed 124 selected tests and
linked the release server. Clippy passed on Windows, Linux, and the
Android arm64 and x86_64 account builds. The debug APK built and passed
signature and 16 KiB alignment verification.

Both Android instrumentation modes passed on the Pixel 8 x86-64
emulator against the private Tor host. Chat setup verified the mailbox,
then the test enabled read receipts and force-stopped the app. After
signing in again, chat reopened with the preference saved and the test
deleted its synthetic account. Earlier cold Tor attempts timed out
before sign-in. The successful run reused the warmed directory state.
The Android process test and the two-peer TLS restart fixture exercise
separate environments.
