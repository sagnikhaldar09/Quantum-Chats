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
    private static final int AUDIO_PERM_REQ = 4093;

    private static volatile MainActivity activeInstance = null;
    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private PermissionRequest pendingPermissionRequest;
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

    public static void triggerBgSyncTick() {
        MainActivity inst = activeInstance;
        if (inst != null && inst.webView != null) {
            inst.runOnUiThread(() -> inst.webView.evaluateJavascript("window.autoSyncTick && window.autoSyncTick()", null));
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
        QMeshFcmService.ensureRegisteredAsync(getApplicationContext());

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
        ws.setGeolocationEnabled(false);
        ws.setAllowContentAccess(false);
        ws.setAllowFileAccess(false);
        ws.setAllowFileAccessFromFileURLs(false);
        ws.setAllowUniversalAccessFromFileURLs(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        ws.setMediaPlaybackRequiresUserGesture(false);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, android.webkit.WebResourceRequest request) {
                Uri url = request != null ? request.getUrl() : null;
                if (url == null) return true;
                String s = url.toString();
                if (s.startsWith("file:///android_asset/")) {
                    return false;
                }
                // Never load external pages inside the privileged PqcBridge WebView
                return true;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return url == null || !url.startsWith("file:///android_asset/");
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    Uri origin = request.getOrigin();
                    String originStr = origin != null ? origin.toString() : "";
                    boolean isLocalAsset = originStr.startsWith("file://");
                    if (!isLocalAsset) {
                        request.deny();
                        return;
                    }
                    java.util.List<String> allowed = new java.util.ArrayList<>();
                    for (String res : request.getResources()) {
                        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) {
                            allowed.add(res);
                        }
                    }
                    if (allowed.isEmpty()) {
                        request.deny();
                        return;
                    }
                    if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                        request.grant(allowed.toArray(new String[0]));
                    } else {
                        if (pendingPermissionRequest != null) {
                            pendingPermissionRequest.deny();
                        }
                        pendingPermissionRequest = request;
                        requestPermissions(new String[]{ Manifest.permission.RECORD_AUDIO }, AUDIO_PERM_REQ);
                    }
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
        QMeshFcmService.ensureRegisteredAsync(getApplicationContext());
        if (webView != null) {
            webView.evaluateJavascript("window.onAppResume && window.onAppResume()", null);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        inForeground = false;
        if (webView != null && (QMeshBgService.isEnabledInSettings(getApplicationContext()) || PqcBridge.isTransferActive())) {
            webView.onResume();
            webView.resumeTimers();
        }
    }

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
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == AUDIO_PERM_REQ && pendingPermissionRequest != null) {
            PermissionRequest req = pendingPermissionRequest;
            pendingPermissionRequest = null;
            boolean granted = grantResults != null && grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (granted) {
                req.grant(new String[]{ PermissionRequest.RESOURCE_AUDIO_CAPTURE });
            } else {
                req.deny();
            }
        }
    }

    @Override
    protected void onDestroy() {
        if (pendingPermissionRequest != null) {
            pendingPermissionRequest.deny();
            pendingPermissionRequest = null;
        }
        if (activeInstance == this) {
            activeInstance = null;
        }
        super.onDestroy();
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