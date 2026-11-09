# Android lifecycle and local message alerts

Pause, stop, and destroy cancel the current account or mailbox exchange.
The account worker drops the unlocked vault, session, decrypted views,
and reusable mailbox connection. The next foreground generation opens
the verified onion service and retries transient failures with a delay
from one to 32 seconds. After password sign-in, an existing protected
chat store reopens and begins its bounded mailbox pass. Returning to
account settings keeps sync active while the signed-in app is in the
foreground.

A first-time incoming text write advances a local notification checkpoint
in the same SQLite transaction as the message and ACK intent. Text
recovered on a replacement device uses the same checkpoint when inserted.
Receipts, invitations, replay, and outgoing text leave it unchanged.
Android handles the checkpoint with one replaceable notification on the
Messages channel. The alert has private lock-screen visibility and uses
generic text. A platform failure leaves the checkpoint for retry. System
denial or a disabled channel handles the checkpoint silently, so granting
permission later does not alert on those earlier arrivals. A healthy
handoff clears the inherited notification checkpoint at install.

**Message notifications** in account settings requests the Android 13+
permission when appropriate and otherwise opens the system notification
settings. Synchronization continues with either permission outcome. The
foreground worker uses the built-in Tor connection. While locked or
stopped, messages wait in the mailbox until the next authenticated sync.
Android may defer network activity in Doze.

- [Android notification permission](https://developer.android.com/develop/ui/compose/notifications/notification-permission)
- [Android notification channels](https://developer.android.com/develop/ui/compose/notifications/channels)
- [Android Doze and App Standby](https://developer.android.com/training/monitoring-device-state/doze-standby)

## Qualification

Windows passed 164 tests. Linux passed 130 selected tests and built the
release server. Clippy passed on Windows and Linux and for Android ARM64
and x86-64. The SQLite fixture verifies checkpoint persistence across
reopen and replay, receipt exclusion, and acknowledgment of an older
checkpoint while a newer one stays pending.

On the Pixel 8 x86-64 API 37 emulator, the notification bridge produced
one private, generic local notification when permission was granted and
no notification when permission was denied. The debug APK passed signature
and 16 KiB alignment checks.

The resume scenario passed on the same emulator with notification permission
denied. Android accepted a `RUNNING_CRITICAL` trim signal and the harness
reclaimed the background process with `am kill`. Android's exit record
reported a background kill and the process ID disappeared. After sign-in,
the replacement process synchronized from Settings before Conversations
was opened. The protected read-receipt preference was still present.

The harness then backgrounded the app, observed deep Doze, enabled airplane
mode, and disabled Wi-Fi. On return the app showed the locked welcome screen
and the offline Tor status. Restoring connectivity brought back the verified
onion connection without using Retry. The account was signed in again and
the mailbox synchronized. The harness removed the synthetic account. The
memory scenario used controlled process reclamation. A device-driven
low-memory killer run and physical ARM64 remain release qualification.

The emulator tests use the debug instrumentation package. Run the two
notification checks with the corresponding permission set through the
emulator shell. Start the chat setup with permission denied, supply the
synthetic operator grant, and reclaim the test process before the resume
run. [Synthetic account host and grant workflow](networking/a9-native-accounts.md).

```powershell
adb shell pm revoke org.mestor.probe android.permission.POST_NOTIFICATIONS
adb shell am instrument -w -r -e mode r1-notifications -e permission deny org.mestor.probe/.AccountAccessibilityQualification
adb shell pm grant org.mestor.probe android.permission.POST_NOTIFICATIONS
adb shell am instrument -w -r -e mode r1-notifications -e permission allow org.mestor.probe/.AccountAccessibilityQualification
adb shell pm revoke org.mestor.probe android.permission.POST_NOTIFICATIONS
adb shell am instrument -w -r -e mode chat org.mestor.probe/.AccountAccessibilityQualification
adb shell am force-stop org.mestor.probe
adb shell am instrument -w -r -e mode r1-resume org.mestor.probe/.AccountAccessibilityQualification
```
