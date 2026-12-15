package com.baiz.capture;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Looper;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;

// Read labels from the device's own resources, including localized/split APK
// resources. No app is launched and no accessibility connection is created.
public final class AppCatalog {
    public static void main(String[] args) {
        Thread expiry = new Thread(() -> { SystemClock.sleep(15000); System.exit(124); }, "baiz-apps-expiry");
        expiry.setDaemon(true); expiry.start();
        try {
            if (Looper.myLooper() == null) Looper.prepareMainLooper();
            Class<?> thread = Class.forName("android.app.ActivityThread");
            Object main = thread.getMethod("systemMain").invoke(null);
            Context context = (Context)thread.getMethod("getSystemContext").invoke(main);
            PackageManager pm = context.getPackageManager();
            JSONArray apps = new JSONArray();
            for (ApplicationInfo app : pm.getInstalledApplications(0)) {
                if ((app.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                String name = app.packageName;
                try {
                    CharSequence label = pm.getApplicationLabel(app);
                    if (label != null && !label.toString().trim().isEmpty()) name = label.toString();
                } catch (Exception ignored) {}
                JSONObject row = new JSONObject();
                row.put("package", app.packageName); row.put("name", name); apps.put(row);
            }
            System.out.println("baiz_apps=" + apps.toString());
        } catch (Throwable error) {
            System.err.println("baiz_apps_unavailable:" + error.getClass().getSimpleName());
            System.exit(1);
        }
        System.exit(0);
    }
}
