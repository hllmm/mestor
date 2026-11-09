package org.mestor.probe;

import android.Manifest;
import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;

/** Local delivery alerts. The native client supplies no account or message data. */
public final class MessageNotifications {
    static final String CHANNEL = "mestor.messages";
    static final int ALERT = 1;
    private static final int REQUEST_PERMISSION = 197;
    private final Activity activity;

    public MessageNotifications(Activity activity) {
        this.activity = activity;
    }

    private NotificationManager manager() {
        return activity.getSystemService(NotificationManager.class);
    }

    public void settings() {
        activity.runOnUiThread(() -> {
            if (activity.isFinishing() || activity.isDestroyed()) {
                return;
            }
            SharedPreferences preferences = activity.getSharedPreferences(
                    "mestor.notifications", Context.MODE_PRIVATE);
            if (Build.VERSION.SDK_INT >= 33
                    && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                            != PackageManager.PERMISSION_GRANTED
                    && (!preferences.getBoolean("asked", false)
                            || activity.shouldShowRequestPermissionRationale(
                                    Manifest.permission.POST_NOTIFICATIONS))) {
                preferences.edit().putBoolean("asked", true).apply();
                activity.requestPermissions(
                        new String[] { Manifest.permission.POST_NOTIFICATIONS }, REQUEST_PERMISSION);
                return;
            }
            Intent settings = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, activity.getPackageName());
            activity.startActivity(settings);
        });
    }

    /**
     * True means the checkpoint was handled, including when system settings
     * suppress delivery. The native client keeps the checkpoint on bridge failure.
     */
    public boolean post() {
        NotificationManager manager = manager();
        if (manager == null) {
            return false;
        }
        if (!manager.areNotificationsEnabled()
                || (Build.VERSION.SDK_INT >= 33
                        && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                                != PackageManager.PERMISSION_GRANTED)) {
            return true;
        }
        manager.createNotificationChannel(new NotificationChannel(
                CHANNEL, "Messages", NotificationManager.IMPORTANCE_DEFAULT));
        NotificationChannel channel = manager.getNotificationChannel(CHANNEL);
        if (channel == null) {
            return false;
        }
        if (channel.getImportance() == NotificationManager.IMPORTANCE_NONE) {
            return true;
        }

        Intent launch = activity.getPackageManager().getLaunchIntentForPackage(
                activity.getPackageName());
        Notification.Builder alert = new Notification.Builder(activity, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_chat)
                .setContentTitle("Mestor")
                .setContentText("New messages are available.")
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOnlyAlertOnce(true)
                .setAutoCancel(true);
        if (launch != null) {
            alert.setContentIntent(PendingIntent.getActivity(activity, ALERT, launch,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        }
        try {
            manager.notify(ALERT, alert.build());
            return true;
        } catch (SecurityException permissionChanged) {
            return true;
        }
    }
}
