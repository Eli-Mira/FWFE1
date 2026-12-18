package org.xpt;

import android.accessibilityservice.AccessibilityService;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import java.util.ArrayList;
import java.util.List;

/**
 * FWFE1 (FreeWifiForEveryone) non-root password reader.
 *
 * On Android 10+ saved Wi-Fi keys are hidden from third-party apps. This
 * service lets the app read password fields from screens the user opens
 * (e.g. Settings > Wi-Fi > network details) without root. The user enables
 * "FWFE1 Password Reader" once in Accessibility settings. Captured values
 * are held in memory only and exposed to the Python engine through
 * {@link #capturedPasswords()}.
 */
public class CredentialAccessibilityService extends AccessibilityService {

    /** One captured password: an SSID hint plus the password text. */
    public static class CapturedPassword {
        public final String ssid;
        public final String password;

        public CapturedPassword(String ssid, String password) {
            this.ssid = ssid;
            this.password = password;
        }
    }

    private static final List<CapturedPassword> CAPTURED = new ArrayList<>();
    private static final int MAX_CAPTURED = 200;

    /** Called from Python via pyjnius. Returns captured password entries. */
    public static synchronized List<CapturedPassword> capturedPasswords() {
        return new ArrayList<>(CAPTURED);
    }

    /** Clear captured passwords (called from Python via pyjnius). */
    public static synchronized void clearCaptured() {
        CAPTURED.clear();
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        try {
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) {
                return;
            }
            walk(root, new String[]{null});
            root.recycle();
        } catch (Throwable ignored) {
            // Never crash the host app because of a capture failure.
        }
    }

    @Override
    public void onInterrupt() {
        // Nothing to cancel.
    }

    /**
     * Depth-first walk. Remembers the most recent text label (candidate
     * SSID or field name) and records the text of every EditText as a
     * password candidate. This heuristic works on the Settings Wi-Fi
     * screens, where the network name is a TextView right above the
     * password field.
     */
    private void walk(AccessibilityNodeInfo node, String[] lastLabel) {
        if (node == null) {
            return;
        }
        String className = node.getClassName() == null
                ? "" : node.getClassName().toString();
        CharSequence text = node.getText();
        if (text != null && text.length() > 0 && !isPasswordClassName(className)) {
            lastLabel[0] = text.toString();
        }
        if (isPasswordClassName(className) && text != null && text.length() > 0) {
            String ssid = lastLabel[0] == null ? "(from screen)" : lastLabel[0];
            synchronized (CAPTURED) {
                if (CAPTURED.size() < MAX_CAPTURED) {
                    CAPTURED.add(new CapturedPassword(ssid, text.toString()));
                }
            }
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child != null) {
                walk(child, lastLabel);
                child.recycle();
            }
        }
    }

    private static boolean isPasswordClassName(String className) {
        return className.contains("EditText") || className.contains("Password");
    }
}
