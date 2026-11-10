package org.mestor.probe;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.UiAutomation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.service.notification.StatusBarNotification;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

import static android.view.accessibility.AccessibilityNodeInfo.*;

public final class AccountAccessibilityQualification extends Instrumentation {
    private static final String PASSWORD = "A9 Accessibilité 🔐 valid";
    private UiAutomation automation;
    private boolean smoke;
    private boolean chatSetup;
    private boolean chatReopen;
    private boolean r1Resume;
    private boolean notificationCheck;
    private boolean expectNotification;
    private boolean recoveryReset;
    private boolean r2Link, r2Import, r2Accept, r2Receive, r2Verify, r2Sync, r2Replace, r2Hold;
    private String r2User;

    @Override
    public void onCreate(Bundle args) {
        String mode = args.getString("mode");
        smoke = "smoke".equals(mode);
        chatSetup = "chat".equals(mode);
        chatReopen = "chat-reopen".equals(mode);
        r1Resume = "r1-resume".equals(mode);
        notificationCheck = "r1-notifications".equals(mode);
        expectNotification = "allow".equals(args.getString("permission"));
        recoveryReset = "recovery-reset".equals(mode);
        r2Link = "r2-link".equals(mode);
        r2Import = "r2-import".equals(mode);
        r2Accept = "r2-accept".equals(mode);
        r2Receive = "r2-receive".equals(mode);
        r2Verify = "r2-verify".equals(mode);
        r2Sync = "r2-sync".equals(mode);
        r2Replace = "r2-replace".equals(mode);
        r2Hold = "r2-hold".equals(mode);
        r2User = args.getString("user");
        start();
    }

    @Override
    public void onStart() {
        Bundle report = new Bundle();
        try {
            automation = getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
            Intent intent = new Intent(getTargetContext(), android.app.NativeActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
            Activity activity = startActivitySync(intent);
            if (notificationCheck) verifyNotifications(activity);
            else if (r1Resume) verifyR1Resume();
            else if (chatReopen) verifyChatReopen();
            else if (r2Link) verifyR2Link();
            else if (r2Import) verifyR2Import();
            else if (r2Accept) verifyR2Accept();
            else if (r2Receive) verifyR2Receive();
            else if (r2Verify) verifyR2Verify();
            else if (r2Sync) verifyR2Sync();
            else if (r2Replace) verifyR2Replace();
            else if (r2Hold) verifyR2Hold();
            else verify();
            report.putString("mestor_account_accessibility", "passed");
            finish(Activity.RESULT_OK, report);
        } catch (Exception | AssertionError failure) {
            report.putString("mestor_account_accessibility", failure.getMessage());
            finish(Activity.RESULT_CANCELED, report);
        }
    }

    private void verify() throws Exception {
        if (chatSetup) waitForChatConnection();
        AccessibilityNodeInfo signIn = waitFor("Sign in", true);
        require(signIn.isAccessibilityFocused() || signIn.performAction(ACTION_ACCESSIBILITY_FOCUS),
                "Cannot focus Sign in for reading");
        waitForNode(node -> labeled(node, "Sign in") && node.isAccessibilityFocused(),
                "Accessibility focus was not published");
        click("Sign in");
        waitFor("Username", true);
        AccessibilityNodeInfo password = waitFor("Password", true);
        require(password.isPassword(), "Password lacks protected semantics");
        require(password.performAction(ACTION_FOCUS), "Cannot focus password for editing");
        waitForNode(node -> labeled(node, "Password") && node.isFocused(),
                "Slint input did not receive focus");
        setText("Password", PASSWORD);
        SystemClock.sleep(300);
        require(empty(waitFor("Password", true).getText()), "Password value left the app");
        require(find(node -> containsSecret(node.getText()) || containsSecret(node.getContentDescription())) == null,
                "Password appeared in accessibility data");
        automation.injectInputEvent(new KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_BACK), true);
        automation.injectInputEvent(new KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_BACK), true);
        click("Back to welcome");
        waitFor("Welcome to Mestor", true);
        require(!password.refresh(), "Removed login field remains in the accessibility tree");
        if (smoke) return;

        click("Create an account");
        click("Operator grant");
        AccessibilityNodeInfo request = waitForNode(node -> labeled(node, "Operator request code")
                        && !empty(node.getText()),
                "Operator request code unavailable");
        require(!request.isEditable() && request.performAction(ACTION_COPY),
                "Cannot copy the read-only operator request code");
        String scope = request.getText().toString();
        require(scope.matches("[0-9a-f]{32} [0-9a-f]{64}"), "Malformed operator request code");
        Bundle status = new Bundle();
        status.putString("operator_scope", scope);
        sendStatus(1, status);
        String grant = receiveGrant();

        String username = "a9access_" + UUID.randomUUID().toString().substring(0, 8);
        setText("Username", username);
        setText("New password", PASSWORD);
        setText("Operator grant", grant);
        AccessibilityNodeInfo grantField = waitForNode(
                node -> labeled(node, "Operator grant") && node.isPassword(),
                "Grant is not a protected field");
        require(empty(grantField.getText()), "Grant leaked through the accessibility tree");
        click("Create verified account");
        waitFor("Account created. Sign in with your password.", true);
        setText("Password", PASSWORD);
        click("Sign in to account");
        waitFor("Account settings", true);
        if (recoveryReset) {
            verifyRecoveryReset(username);
            return;
        }
        if (chatSetup) {
            verifyChatSetup(username);
            return;
        }

        setText("Display name", "Accessibility qualification");
        click("Allow exact username discovery");
        waitForNode(node -> labeled(node, "Allow exact username discovery") && node.isChecked(),
                "Discovery checkbox did not expose its checked state");
        click("Save profile");
        waitFor("Profile is up to date.", true);
        click("Find an account");
        setText("Exact username", username);
        click("Search");
        waitFor("Accessibility qualification · @" + username, true);
        click("Back to settings");
        deleteAccount();
    }

    private void verifyRecoveryReset(String username) {
        String nextPassword = "Recovery qualification 🔐 new password";
        click("Security");
        scrollTo("Set up a recovery code");
        click("Set up a recovery code");
        waitForNode(node -> node.getText() != null
                        && node.getText().toString().startsWith("Enter your current password to create"),
                "Recovery setup form did not open");
        setText("Current password", PASSWORD);
        scrollTo("Generate recovery code");
        click("Generate recovery code");
        AccessibilityNodeInfo account = waitFor("Recovery account ID", true);
        String accountId = account.getText().toString();
        require(accountId.matches("[0-9a-f]{32}"), "Recovery account ID is malformed");
        AccessibilityNodeInfo generated = waitFor("Generated recovery code", true);
        require(generated.isPassword() && empty(generated.getText()), "Generated code exposed to accessibility");

        ClipboardManager clipboard = getTargetContext().getSystemService(ClipboardManager.class);
        AtomicReference<String> copied = new AtomicReference<>("");
        scrollTo("Copy recovery code");
        click("Copy recovery code");
        try {
            long deadline = SystemClock.uptimeMillis() + 5000;
            while (SystemClock.uptimeMillis() < deadline && !copied.get().matches("[0-9a-f]{64}")) {
                runOnMainSync(() -> {
                    ClipData clip = clipboard.getPrimaryClip();
                    if (clip != null && clip.getItemCount() == 1) {
                        CharSequence text = clip.getItemAt(0).getText();
                        if (text != null) copied.set(text.toString());
                    }
                });
                SystemClock.sleep(150);
            }
        } finally {
            runOnMainSync(() -> clipboard.setPrimaryClip(ClipData.newPlainText("", "")));
        }
        String code = copied.get();
        require(code.matches("[0-9a-f]{64}"), "Copy control did not supply a recovery code");
        scrollTo("I saved it. Activate recovery code");
        click("I saved it. Activate recovery code");
        waitFor("Recovery code activated.", true);
        scrollTo("Sign out");
        click("Sign out");

        click("Reset password with a recovery code");
        String wrongCode = (code.startsWith("0") ? "1" : "0") + code.substring(1);
        submitReset(accountId, wrongCode, nextPassword);
        waitForRecoveryRejection();
        submitReset(accountId, code, nextPassword);
        waitFor("Password reset and this device activated. Sign in with your new password.", true);

        setText("Password", PASSWORD);
        click("Sign in to account");
        waitFor("Sign-in failed. Check your username and password.", true);
        click("Reset password with a recovery code");
        submitReset(accountId, code, nextPassword);
        waitForRecoveryRejection();
        scrollTo("Back to sign in");
        click("Back to sign in");
        setText("Username", username);
        setText("Password", nextPassword);
        click("Sign in to account");
        waitFor("Account settings", true);
        waitFor("Account ID " + accountId, true);
        deleteAccount();
    }

    private void submitReset(String accountId, String code, String password) {
        setText("Recovery account ID", accountId);
        setText("Recovery code", code);
        AccessibilityNodeInfo secret = waitFor("Recovery code", true);
        require(secret.isPassword() && empty(secret.getText()), "Entered code exposed to accessibility");
        setText("New password", password);
        scrollTo("Confirm new password");
        setText("Confirm new password", password);
        scrollTo("Reset password and activate this device");
        click("Reset password and activate this device");
    }

    private void waitForRecoveryRejection() {
        waitForNode(node -> node.getText() != null
                        && node.getText().toString().startsWith("Recovery could not be confirmed."),
                "Expected recovery rejection was unavailable");
    }

    private void verifyChatSetup(String username) throws Exception {
        click("Conversations");
        waitFor("Enable chat on this device", false);
        setText("Account password", PASSWORD);
        click("Enable chat on this device");
        waitFor("Retry mailbox sync", true);
        click("Privacy");
        scrollTo("Send read receipts when I mark a message read");
        AccessibilityNodeInfo preference = waitFor("Send read receipts when I mark a message read", true);
        require(!preference.isChecked(), "Read receipts are enabled on first setup");
        click("Send read receipts when I mark a message read");
        waitForNode(node -> labeled(node, "Send read receipts when I mark a message read") && node.isChecked(),
                "Read receipt preference did not change");
        waitFor("Tor connected · mailbox synchronized", true);
        Files.write(chatUser().toPath(), username.getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyChatReopen() throws Exception {
        File saved = chatUser();
        String username = new String(Files.readAllBytes(saved.toPath()), StandardCharsets.US_ASCII).trim();
        require(username.matches("a9access_[0-9a-f]{8}"), "Invalid synthetic chat account");
        waitForChatConnection();
        signInExisting(username);
        verifyReopenedConversation();
        deleteAccount();
        Files.delete(saved.toPath());
    }

    private void signInExisting(String username) {
        click("Sign in");
        setText("Username", username);
        setText("Password", PASSWORD);
        click("Sign in to account");
        waitFor("Account settings", true);
    }

    private void verifyReopenedConversation() {
        click("Conversations");
        waitFor("Retry mailbox sync", true);
        click("Privacy");
        scrollTo("Send read receipts when I mark a message read");
        waitForNode(node -> labeled(node, "Send read receipts when I mark a message read") && node.isChecked(),
                "Protected chat state did not survive process restart");
        scrollTo("Back to account settings");
        click("Back to account settings");
    }

    private static final Set<String> R2_CONTROLS = new HashSet<>(Arrays.asList(
            "Conversations", "Retry mailbox sync", "Create my invitation link",
            "Save contact link", "Send contact request", "Back to account settings",
            "Send message", "Verify fingerprint", "Accept request", "Decline request",
            "Remove contact", "Block contact", "Check for a device change",
            "Earlier messages", "Latest", "Delete locally", "Mark read",
            "Check for earlier messages", "Resend to replacement device",
            "Send read receipts when I mark a message read",
            "Allow recovery checks and manual resends"));

    private void r2SignIn() {
        require(r2User != null && r2User.matches("a9access_[0-9a-f]{8}"), "Missing synthetic user");
        waitForChatConnection();
        signInExisting(r2User);
    }

    private String uiText() {
        StringBuilder text = new StringBuilder();
        collectText(automation.getRootInActiveWindow(), text);
        return text.toString();
    }

    private void collectText(AccessibilityNodeInfo node, StringBuilder text) {
        if (node == null) return;
        if (node.getText() != null && node.getText().length() > 0) {
            text.append(node.getText()).append('\n');
        }
        if (node.getContentDescription() != null && node.getContentDescription().length() > 0) {
            text.append(node.getContentDescription()).append('\n');
        }
        for (int i = 0; i < node.getChildCount(); i++) collectText(node.getChild(i), text);
    }

    private File r2Root() {
        return new File(getTargetContext().getFilesDir(), "mestor-account-qa");
    }

    private void openChat() {
        click("Conversations");
        long until = SystemClock.uptimeMillis() + 180000;
        while (SystemClock.uptimeMillis() < until) {
            if (find(node -> labeled(node, "Tor connected · mailbox synchronized")) != null) return;
            AccessibilityNodeInfo retry = find(node -> labeled(node, "Retry mailbox sync")
                    && node.isEnabled() && node.isClickable());
            if (retry != null) retry.performAction(ACTION_CLICK);
            SystemClock.sleep(1500);
        }
        try {
            Files.write(new File(r2Root(), "r2-openchat.txt").toPath(),
                    uiText().getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
        throw new AssertionError("Mailbox did not synchronize");
    }

    private void clickPeer() {
        if (find(node -> labeled(node, "Contacts") && node.isClickable()) != null) {
            click("Contacts");
        }
        long until = SystemClock.uptimeMillis() + 120000;
        while (SystemClock.uptimeMillis() < until) {
            AccessibilityNodeInfo peer = find(node -> {
                if (!node.isEnabled() || !node.isClickable() || node.isEditable()) return false;
                CharSequence text = node.getText();
                return text != null && text.toString().startsWith("Contact ");
            });
            if (peer != null) {
                require(peer.performAction(ACTION_CLICK),
                        "Contact selection was rejected: " + peer.getText());
                SystemClock.sleep(500);
                return;
            }
            SystemClock.sleep(500);
        }
        throw new AssertionError("Contact control did not appear");
    }

    private void waitControl(String label, long millis) {
        long until = SystemClock.uptimeMillis() + millis;
        while (SystemClock.uptimeMillis() < until) {
            if (find(node -> labeled(node, label) && node.isEnabled()) != null) return;
            AccessibilityNodeInfo scroll = find(AccessibilityNodeInfo::isScrollable);
            if (scroll != null && scroll.isEnabled()) scroll.performAction(ACTION_SCROLL_FORWARD);
            SystemClock.sleep(500);
        }
        throw new AssertionError("Control did not appear: " + label);
    }

    private void waitText(String label, long millis) {
        long until = SystemClock.uptimeMillis() + millis;
        while (SystemClock.uptimeMillis() < until) {
            if (find(node -> labeled(node, label) && !node.isEditable()) != null) return;
            AccessibilityNodeInfo scroll = find(AccessibilityNodeInfo::isScrollable);
            if (scroll != null && scroll.isEnabled()) scroll.performAction(ACTION_SCROLL_FORWARD);
            SystemClock.sleep(750);
        }
        throw new AssertionError("Text did not appear: " + label);
    }

    private void verifyR2Link() throws Exception {
        r2SignIn();
        openChat();
        click("Invitations");
        File marker = new File(r2Root(), "r2-export-invitation");
        File link = new File(r2Root(), "r2-invitation-link");
        Files.deleteIfExists(link.toPath());
        require(marker.createNewFile() || marker.isFile(), "Cannot create the export marker");
        try {
            setText("Password to create a signed link", PASSWORD);
            click("Create my invitation link");
            long until = SystemClock.uptimeMillis() + 60000;
            while (SystemClock.uptimeMillis() < until && (!link.isFile() || link.length() < 32)) {
                SystemClock.sleep(500);
            }
            require(link.isFile() && link.length() >= 32, "Invitation link was not exported");
        } finally {
            Files.deleteIfExists(marker.toPath());
        }
        Files.write(new File(r2Root(), "r2-link-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Import() throws Exception {
        r2SignIn();
        openChat();
        click("Invitations");
        File peer = new File(r2Root(), "r2-peer-link");
        require(peer.isFile(), "Peer invitation link is missing");
        String link = new String(Files.readAllBytes(peer.toPath()), StandardCharsets.US_ASCII).trim();
        require(link.startsWith("mestor://invite/v1/"), "Malformed peer invitation link");
        setText("Contact\u2019s invitation link", link);
        click("Save contact link");
        waitFor("Send contact request", true);
        click("Send contact request");
        click("Messages");
        waitForNode(node -> node.getText() != null
                && node.getText().toString().startsWith("Contact "),
                "Contact entry did not appear");
        Files.write(new File(r2Root(), "r2-import-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Accept() throws Exception {
        r2SignIn();
        openChat();
        clickPeer();
        try {
            scrollTo("Accept request");
            click("Accept request");
        } catch (AssertionError noRequest) {
            // A reciprocal or completed request may not show the control.
        }
        waitControl("Message", 120000);
        scrollTo("Message");
        setText("Message", "R2 alpha to beta");
        scrollTo("Send message");
        click("Send message");
        SystemClock.sleep(3000);
        Files.write(new File(r2Root(), "r2-send-ui.txt").toPath(),
                uiText().getBytes(StandardCharsets.UTF_8));
        waitText("R2 alpha to beta", 90000);
        Files.write(new File(r2Root(), "r2-accept-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Receive() throws Exception {
        r2SignIn();
        openChat();
        clickPeer();
        waitText("R2 alpha to beta", 180000);
        waitControl("Message", 120000);
        scrollTo("Message");
        setText("Message", "R2 beta to alpha");
        scrollTo("Send message");
        click("Send message");
        waitText("R2 beta to alpha", 90000);
        Files.write(new File(r2Root(), "r2-receive-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Hold() throws Exception {
        require(r2User != null && r2User.matches("a9access_[0-9a-f]{8}"), "Missing synthetic user");
        waitForChatConnection();
        signInExisting(r2User);
        SystemClock.sleep(90000);
        Files.write(new File(r2Root(), "r2-hold-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Replace() throws Exception {
        require(r2User != null && r2User.matches("a9access_[0-9a-f]{8}"), "Missing synthetic user");
        waitForChatConnection();
        click("Sign in");
        setText("Username", r2User);
        setText("Password", PASSWORD);
        click("Sign in to account");
        waitForNode(node -> labeled(node, "Replace the active device")
                && !node.isEditable(), "Device replacement screen did not appear");
        click("Confirm device replacement");
        waitFor("Device replaced. Sign in again to open the account.", true);
        setText("Username", r2User);
        setText("Password", PASSWORD);
        click("Sign in to account");
        waitFor("Account settings", true);
        Files.write(new File(r2Root(), "r2-replace-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyR2Sync() throws Exception {
        r2SignIn();
        openChat();
        SystemClock.sleep(45000);
        String network = "";
        AccessibilityNodeInfo status = find(node -> node.getText() != null
                && (node.getText().toString().startsWith("Tor connected")
                        || node.getText().toString().startsWith("Mailbox")));
        if (status != null) network = status.getText().toString();
        Files.write(new File(r2Root(), "r2-sync.txt").toPath(),
                network.getBytes(StandardCharsets.UTF_8));
    }

    private void verifyR2Verify() throws Exception {
        r2SignIn();
        openChat();
        clickPeer();
        waitText("R2 beta to alpha", 180000);
        Files.write(new File(r2Root(), "r2-verify-ok").toPath(),
                "ok".getBytes(StandardCharsets.US_ASCII));
    }

    private void verifyNotifications(Activity activity) {
        NotificationManager manager = activity.getSystemService(NotificationManager.class);
        MessageNotifications bridge = new MessageNotifications(activity);
        manager.cancelAll();
        try {
            require(bridge.post(), "Notification checkpoint was not handled");
            require(bridge.post(), "Duplicate platform notification was not handled");
            if (expectNotification) {
                long until = SystemClock.uptimeMillis() + 5000;
                StatusBarNotification[] alerts = manager.getActiveNotifications();
                while (alerts.length == 0 && SystemClock.uptimeMillis() < until) {
                    SystemClock.sleep(100);
                    alerts = manager.getActiveNotifications();
                }
                require(alerts.length == 1 && alerts[0].getId() == MessageNotifications.ALERT,
                        "Notification did not coalesce to a single local alert");
                Notification alert = alerts[0].getNotification();
                require(MessageNotifications.CHANNEL.equals(alert.getChannelId())
                                && alert.visibility == Notification.VISIBILITY_PRIVATE,
                        "Alert channel or lock-screen visibility was wrong");
                require("New messages are available.".contentEquals(
                                alert.extras.getCharSequence(Notification.EXTRA_TEXT)),
                        "Alert exposed anything beyond the generic text");
            } else {
                SystemClock.sleep(300);
                require(manager.getActiveNotifications().length == 0,
                        "A notification bypassed system denial");
            }
        } finally {
            manager.cancelAll();
        }
    }

    private void verifyR1Resume() throws Exception {
        File saved = chatUser();
        String username = new String(Files.readAllBytes(saved.toPath()), StandardCharsets.US_ASCII).trim();
        require(username.matches("a9access_[0-9a-f]{8}"), "Invalid synthetic chat account");
        waitForAutomaticConnection();
        signInExisting(username);
        waitFor("Tor connected · mailbox synchronized", true);
        waitFor("Message notifications", true);
        verifyReopenedConversation();

        boolean wifiWasEnabled = shell("cmd wifi status").startsWith("Wifi is enabled");
        shell("input keyevent KEYCODE_HOME");
        SystemClock.sleep(750);
        try {
            shell("dumpsys deviceidle force-idle");
            require(shell("dumpsys deviceidle get deep").trim().equals("IDLE"),
                    "Emulator did not enter deep Doze");
            shell("cmd connectivity airplane-mode enable");
            require(shell("cmd connectivity airplane-mode").trim().equals("enabled"),
                    "Airplane mode did not enable");
            shell("svc wifi disable");
            shell("dumpsys deviceidle unforce");
            // Bring the existing task forward without resetting its activity.
            shell("am start -W -f 0x30000000 -n org.mestor.probe/android.app.NativeActivity");
            waitFor("Welcome to Mestor", true);
            require(find(node -> labeled(node, "Account settings")) == null,
                    "The account remained visible after background lock");
            waitForNetworkLabel("Tor is offline", 120000);
        } finally {
            shell("cmd connectivity airplane-mode disable");
            if (wifiWasEnabled) shell("svc wifi enable");
            shell("dumpsys deviceidle unforce");
        }
        waitForAutomaticConnection();
        signInExisting(username);
        waitFor("Tor connected · mailbox synchronized", true);
        verifyReopenedConversation();
        deleteAccount();
        Files.delete(saved.toPath());
    }

    private String shell(String command) throws Exception {
        ParcelFileDescriptor output = automation.executeShellCommand(command);
        try (ParcelFileDescriptor.AutoCloseInputStream input =
                     new ParcelFileDescriptor.AutoCloseInputStream(output)) {
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private void waitForAutomaticConnection() {
        waitForNetworkLabel("Tor connected · service verified", 180000);
    }

    private void waitForNetworkLabel(String label, long timeout) {
        long until = SystemClock.uptimeMillis() + timeout;
        while (SystemClock.uptimeMillis() < until) {
            if (find(node -> labeled(node, label)) != null) return;
            SystemClock.sleep(500);
        }
        throw new AssertionError("Network state did not appear: " + label);
    }

    private void waitForChatConnection() {
        long until = SystemClock.uptimeMillis() + 180000;
        while (SystemClock.uptimeMillis() < until) {
            if (find(node -> labeled(node, "Tor connected · service verified")) != null) return;
            AccessibilityNodeInfo retry = find(node -> labeled(node, "Retry Tor")
                    && node.isEnabled() && node.isClickable());
            if (retry != null) retry.performAction(ACTION_CLICK);
            SystemClock.sleep(500);
        }
        throw new AssertionError("Tor did not verify the service for chat qualification");
    }
    private File chatUser() {
        return new File(getTargetContext().getFilesDir(), "m4-chat-qualification-user");
    }

    private void scrollTo(String label) {
        for (int i = 0; i < 8 && find(node -> labeled(node, label)) == null; i++) {
            AccessibilityNodeInfo scroll = waitForNode(node -> labeled(node, label) || node.isScrollable(),
                    "Page cannot be scrolled with accessibility");
            if (labeled(scroll, label)) return;
            require(scroll.performAction(ACTION_SCROLL_FORWARD), "Accessible scroll was rejected");
            SystemClock.sleep(450);
        }
    }

    private void deleteAccount() {
        click("Security");
        scrollTo("Delete account…");
        click("Delete account…");
        waitFor("Delete your account", true);
        click("Permanently delete account");
        waitFor("Account deleted.", true);
    }
    private String receiveGrant() throws Exception {
        File file = new File(getTargetContext().getFilesDir(), "a9-accessibility-grant");
        long until = SystemClock.uptimeMillis() + 90000;
        try {
            while (SystemClock.uptimeMillis() < until) {
                if (file.length() >= 64 && file.length() <= 68) {
                    String grant = new String(Files.readAllBytes(file.toPath()), StandardCharsets.US_ASCII).trim();
                    if (grant.matches("[0-9a-f]{64}")) return grant;
                }
                SystemClock.sleep(250);
            }
            throw new AssertionError("Timed out waiting for the synthetic operator grant");
        } finally {
            Files.deleteIfExists(file.toPath());
        }
    }

    private void click(String label) {
        AccessibilityNodeInfo button = waitForNode(
                node -> labeled(node, label) && node.isEnabled() && node.isClickable() && !node.isEditable(),
                "Clickable control unavailable: " + label);
        require(button.performAction(ACTION_CLICK), "Click rejected: " + label);
    }

    private void setText(String label, String value) {
        AccessibilityNodeInfo field = waitForNode(
                node -> labeled(node, label) && node.isEnabled() && node.isEditable(),
                "Editable field unavailable: " + label);
        Bundle args = new Bundle();
        args.putCharSequence(ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value);
        require(field.performAction(ACTION_SET_TEXT, args), "Text input rejected: " + label);
        SystemClock.sleep(300);
        if (!field.isPassword()) {
            waitForNode(node -> labeled(node, label) && node.getText() != null && value.contentEquals(node.getText()),
                    "Accessible value did not update: " + label);
        }
    }

    private AccessibilityNodeInfo waitFor(String label, boolean enabled) {
        return waitForNode(node -> labeled(node, label) && (!enabled || node.isEnabled()),
                "Missing accessibility label: " + label);
    }

    private AccessibilityNodeInfo waitForNode(Predicate<AccessibilityNodeInfo> predicate, String message) {
        long until = SystemClock.uptimeMillis() + 45000;
        while (SystemClock.uptimeMillis() < until) {
            AccessibilityNodeInfo node = find(predicate);
            if (node != null) return node;
            SystemClock.sleep(150);
        }
        throw new AssertionError(message);
    }

    private AccessibilityNodeInfo find(Predicate<AccessibilityNodeInfo> predicate) {
        for (AccessibilityWindowInfo window : automation.getWindows()) {
            if (window.getType() == AccessibilityWindowInfo.TYPE_APPLICATION) {
                AccessibilityNodeInfo found = find(window.getRoot(), predicate);
                if (found != null) return found;
            }
        }
        return find(automation.getRootInActiveWindow(), predicate);
    }

    private AccessibilityNodeInfo find(AccessibilityNodeInfo node, Predicate<AccessibilityNodeInfo> predicate) {
        if (node == null || node.getPackageName() == null
                || !getTargetContext().getPackageName().contentEquals(node.getPackageName())) return null;
        if (predicate.test(node)) return node;
        for (int i = 0; i < node.getChildCount(); i++) {
            AccessibilityNodeInfo match = find(node.getChild(i), predicate);
            if (match != null) return match;
        }
        return null;
    }

    private static boolean labeled(AccessibilityNodeInfo node, String label) {
        return (node.getText() != null && label.contentEquals(node.getText()))
                || (node.getContentDescription() != null && label.contentEquals(node.getContentDescription()));
    }

    private static boolean empty(CharSequence text) {
        return text == null || text.length() == 0;
    }

    private static boolean containsSecret(CharSequence text) {
        return text != null && text.toString().contains(PASSWORD);
    }

    private static void require(boolean pass, String message) {
        if (!pass) throw new AssertionError(message);
    }
}
