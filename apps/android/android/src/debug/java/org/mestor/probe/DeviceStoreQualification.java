package org.mestor.probe;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.io.File;

public final class DeviceStoreQualification extends Instrumentation {
    private Bundle arguments;

    @Override
    public void onCreate(Bundle args) {
        arguments = args;
        start();
    }

    @Override
    public void onStart() {
        Bundle report = new Bundle();
        int result = 1;
        String phase = arguments.getString("phase", "");
        if (phase.equals("write") || phase.equals("reopen")) {
            File directory = new File(getTargetContext().getNoBackupFilesDir(), "a6-qualification");
            if (directory.isDirectory() || directory.mkdir()) {
                try {
                    System.loadLibrary("mestor_platform_probe");
                    result = verifyNative(KeystoreBridge.class, directory.getAbsolutePath(),
                            phase.equals("write"));
                } catch (LinkageError unavailable) {
                    result = 2;
                }
            }
        }
        report.putInt("mestor_device_storage", result);
        finish(result == 0 ? Activity.RESULT_OK : Activity.RESULT_CANCELED, report);
    }

    private static native int verifyNative(Class<?> bridge, String directory, boolean write);
}
