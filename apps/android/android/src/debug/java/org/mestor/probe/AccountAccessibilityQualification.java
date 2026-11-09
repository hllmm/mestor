package org.mestor.probe;

import android.app.Activity;
import android.app.Instrumentation;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.UiAutomation;
import android.content.Intent;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.service.notification.StatusBarNotification;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.UUID;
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

    @Override
    public void onCreate(Bundle args) {
        String mode = args.getString("mode");
        smoke = "smoke".equals(mode);
        chatSetup = "chat".equals(mode);
        chatReopen = "chat-reopen".equals(mode);
        r1Resume = "r1-resume".equals(mode);
        notificationCheck = "r1-notifications".equals(mode);
        expectNotification = "allow".equals(args.getString("permission"));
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

    private void verifyChatSetup(String username) throws Exception {
        click("Conversations");
        waitFor("Enable chat on this device", false);
        setText("Account password", PASSWORD);
        click("Enable chat on this device");
        waitFor("Retry mailbox sync", true);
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
        scrollTo("Send read receipts when I mark a message read");
        waitForNode(node -> labeled(node, "Send read receipts when I mark a message read") && node.isChecked(),
                "Protected chat state did not survive process restart");
        scrollTo("Back to account settings");
        click("Back to account settings");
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
