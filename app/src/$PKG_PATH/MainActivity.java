package com.omniking.qmesh;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_REQ = 4091;
    private static final int NOTIF_PERM_REQ = 4092;

    private static volatile MainActivity activeInstance = null;
    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private volatile boolean inForeground = true;

    public boolean isInForeground() { return inForeground; }

    public static boolean isCurrentlyForeground() {
        MainActivity inst = activeInstance;
        return inst != null && inst.inForeground;
    }

    public static void notifyVaultChanged() {
        MainActivity inst = activeInstance;
        if (inst != null && inst.webView != null) {
            inst.runOnUiThread(() -> inst.webView.evaluateJavascript("window.onVaultUpdated && window.onVaultUpdated()", null));
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        NotifHelper.ensureChannel(this);
        java.util.List<String> perms = new java.util.ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            perms.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            perms.add(Manifest.permission.RECORD_AUDIO);
        }
        if (!perms.isEmpty()) {
            requestPermissions(perms.toArray(new String[0]), NOTIF_PERM_REQ);
        }

        activeInstance = this;
        QMeshWakeJob.schedule(this);
        QMeshBgService.startIfEnabled(getApplicationContext());

        VaultManager vault = new VaultManager(this);
        PqcBridge bridge = new PqcBridge(this, vault);

        applyScreenshotPolicy(bridge.isScreenshotsAllowedSync());
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false);
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);

        webView = new WebView(this);
        webView.setFilterTouchesWhenObscured(true);
        webView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
        if (Build.VERSION.SDK_INT >= 34) {
            webView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        }

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(false);
        ws.setDatabaseEnabled(false);
        ws.setAllowFileAccess(true);
        ws.setAllowFileAccessFromFileURLs(false);
        ws.setAllowUniversalAccessFromFileURLs(false);
        ws.setMediaPlaybackRequiresUserGesture(false);

        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(new String[]{ Manifest.permission.RECORD_AUDIO }, 4093);
                    }
                    request.grant(request.getResources());
                });
            }

            @Override
            public boolean onShowFileChooser(WebView wv, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) filePathCallback.onReceiveValue(null);
                filePathCallback = callback;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                try {
                    startActivityForResult(intent, FILE_CHOOSER_REQ);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }
        });

        webView.addJavascriptInterface(bridge, "PqcBridge");
        setContentView(webView);
        applySystemBars(bridge.isLightModeSync());
        webView.loadUrl("file:///android_asset/index.html");
    }

    public void applySystemBars(final boolean isLight) {
        runOnUiThread(() -> {
            int bg = Color.parseColor(isLight ? "#FFFFFF" : "#0B1014");
            getWindow().setStatusBarColor(bg);
            getWindow().setNavigationBarColor(bg);
            if (webView != null) webView.setBackgroundColor(bg);

            if (Build.VERSION.SDK_INT >= 30) {
                WindowInsetsController ctrl = getWindow().getInsetsController();
                if (ctrl != null) {
                    int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                             | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                    ctrl.setSystemBarsAppearance(isLight ? mask : 0, mask);
                }
            } else {
                int flags = getWindow().getDecorView().getSystemUiVisibility();
                if (isLight) {
                    flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                } else {
                    flags &= ~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
                }
                getWindow().getDecorView().setSystemUiVisibility(flags);
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        inForeground = true;
        if (webView != null) {
            webView.evaluateJavascript("window.onAppResume && window.onAppResume()", null);
        }
    }

    @Override
    protected void onPause() { super.onPause(); inForeground = false; }

    public void applyScreenshotPolicy(final boolean allowScreenshots) {
        runOnUiThread(() -> {
            if (allowScreenshots) {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            } else {
                getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
            }
        });
    }

    public void wipeWebViewAndExit() {
        runOnUiThread(() -> {
            try {
                if (webView != null) {
                    webView.clearCache(true);
                    webView.clearHistory();
                    webView.loadUrl("about:blank");
                }
            } catch (Exception ignored) {
            }
            QMeshBgService.stopServiceSafe(getApplicationContext());
            finishAndRemoveTask();
            System.exit(0);
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == FILE_CHOOSER_REQ && filePathCallback != null) {
            Uri[] result = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                result = new Uri[]{ data.getData() };
            }
            filePathCallback.onReceiveValue(result);
            filePathCallback = null;
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null) {
            webView.evaluateJavascript("window.handleAndroidBack && window.handleAndroidBack()", res -> {
                if (!"true".equals(res)) super.onBackPressed();
            });
        } else {
            super.onBackPressed();
        }
    }
}