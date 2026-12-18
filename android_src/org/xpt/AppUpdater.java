package org.xpt;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Bundled Android self-updater for FreeWifiForEveryone (FWFE1).
 * Uses Android's native HTTPS stack (system CA store) and PackageInstaller
 * Session API (no FileProvider XML or external packages required).
 * Never throws uncaught exceptions across JNI boundaries.
 */
public final class AppUpdater {
    private static final int CONNECT_TIMEOUT_MS = 12000;
    private static final int READ_TIMEOUT_MS = 60000;
    private static final int MAX_REDIRECTS = 6;
    private static final long MIN_APK_BYTES = 1024L * 1024L;

    private AppUpdater() {
    }

    public static boolean isAvailable() {
        return true;
    }

    public static boolean canInstallPackages(Context context) {
        if (context == null) {
            return false;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                return context.getPackageManager().canRequestPackageInstalls();
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean openInstallPermissionSettings(Context context) {
        if (context == null) {
            return false;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Intent intent = new Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + context.getPackageName())
                );
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(intent);
                return true;
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean openUrl(Context context, String urlStr) {
        if (context == null || urlStr == null || urlStr.isEmpty()) {
            return false;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(urlStr));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static String fetchText(String urlStr) {
        HttpURLConnection conn = null;
        try {
            conn = openFollowingRedirects(urlStr, "application/vnd.github+json");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                return "ERR:HTTP " + code;
            }
            try (InputStream in = new BufferedInputStream(conn.getInputStream());
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    if (out.size() > 2 * 1024 * 1024) {
                        return "ERR:Response too large";
                    }
                }
                return "OK:" + new String(out.toByteArray(), StandardCharsets.UTF_8);
            }
        } catch (Throwable t) {
            return "ERR:" + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName());
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public static String downloadAndInstallApk(Context context, String downloadUrl) {
        if (context == null) {
            return "ERR:Android context unavailable.";
        }
        if (downloadUrl == null || downloadUrl.isEmpty()) {
            return "ERR:Missing APK download URL.";
        }

        if (!canInstallPackages(context)) {
            openInstallPermissionSettings(context);
            return "NEED_PERM:Allow 'Install unknown apps' for FreeWifiForEveryone (FWFE1) in Settings, then return and tap UPDATE NOW again.";
        }

        File apkFile = new File(context.getCacheDir(), "xpt_update.apk");
        HttpURLConnection conn = null;
        try {
            if (apkFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                apkFile.delete();
            }
            conn = openFollowingRedirects(downloadUrl, "application/octet-stream");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                return "ERR:Download failed (HTTP " + code + ").";
            }
            long total = 0L;
            try (InputStream in = new BufferedInputStream(conn.getInputStream());
                 FileOutputStream fos = new FileOutputStream(apkFile)) {
                byte[] buf = new byte[32768];
                int n;
                while ((n = in.read(buf)) != -1) {
                    fos.write(buf, 0, n);
                    total += n;
                }
                fos.flush();
            }
            if (total < MIN_APK_BYTES) {
                //noinspection ResultOfMethodCallIgnored
                apkFile.delete();
                return "ERR:Downloaded APK is unexpectedly small (" + total + " bytes).";
            }
            try (FileInputStream check = new FileInputStream(apkFile)) {
                int b0 = check.read();
                int b1 = check.read();
                if (b0 != 'P' || b1 != 'K') {
                    //noinspection ResultOfMethodCallIgnored
                    apkFile.delete();
                    return "ERR:Downloaded file is not a valid APK archive.";
                }
            }

            return commitPackageInstallerSession(context.getApplicationContext(), apkFile);
        } catch (Throwable t) {
            try {
                if (apkFile.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    apkFile.delete();
                }
            } catch (Throwable ignored) {
            }
            return "ERR:" + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName());
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static String commitPackageInstallerSession(final Context appCtx, final File apkFile) {
        PackageInstaller.Session session = null;
        try {
            PackageInstaller installer = appCtx.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL
            );
            params.setAppPackageName(appCtx.getPackageName());
            params.setSize(apkFile.length());

            int sessionId = installer.createSession(params);
            session = installer.openSession(sessionId);

            try (InputStream in = new BufferedInputStream(new FileInputStream(apkFile));
                 OutputStream out = session.openWrite("xpt_update.apk", 0, apkFile.length())) {
                byte[] buf = new byte[32768];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                session.fsync(out);
            }

            final String action = appCtx.getPackageName() + ".XPT_INSTALL_STATUS_" + sessionId;
            BroadcastReceiver receiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context ctx, Intent intent) {
                    try {
                        int status = intent.getIntExtra(
                                PackageInstaller.EXTRA_STATUS,
                                PackageInstaller.STATUS_FAILURE
                        );
                        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                            Intent confirmIntent = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                            if (confirmIntent != null) {
                                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                                appCtx.startActivity(confirmIntent);
                            }
                            return;
                        }
                        try {
                            appCtx.unregisterReceiver(this);
                        } catch (Throwable ignored) {
                        }
                        try {
                            if (apkFile.exists()) {
                                //noinspection ResultOfMethodCallIgnored
                                apkFile.delete();
                            }
                        } catch (Throwable ignored) {
                        }
                    } catch (Throwable ignored) {
                    }
                }
            };

            IntentFilter filter = new IntentFilter(action);
            if (Build.VERSION.SDK_INT >= 33) {
                appCtx.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                appCtx.registerReceiver(receiver, filter);
            }

            Intent callbackIntent = new Intent(action);
            callbackIntent.setPackage(appCtx.getPackageName());
            int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                piFlags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pi = PendingIntent.getBroadcast(appCtx, sessionId, callbackIntent, piFlags);
            session.commit(pi.getIntentSender());
            return "STARTED";
        } catch (Throwable t) {
            if (session != null) {
                try {
                    session.abandon();
                } catch (Throwable ignored) {
                }
            }
            return "ERR:" + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName());
        } finally {
            if (session != null) {
                try {
                    session.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static HttpURLConnection openFollowingRedirects(String urlStr, String accept) throws Exception {
        String current = urlStr;
        for (int i = 0; i < MAX_REDIRECTS; i++) {
            URL url = new URL(current);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestProperty("User-Agent", "FWFE1");
            if (accept != null && !accept.isEmpty()) {
                conn.setRequestProperty("Accept", accept);
            }
            int code = conn.getResponseCode();
            if (code == HttpURLConnection.HTTP_MOVED_PERM
                    || code == HttpURLConnection.HTTP_MOVED_TEMP
                    || code == HttpURLConnection.HTTP_SEE_OTHER
                    || code == 307 || code == 308) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                if (location == null || location.isEmpty()) {
                    throw new RuntimeException("Redirect missing Location header");
                }
                current = new URL(url, location).toString();
                continue;
            }
            return conn;
        }
        throw new RuntimeException("Too many HTTP redirects");
    }
}
