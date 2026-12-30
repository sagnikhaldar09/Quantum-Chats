package com.omniking.qmesh;

import android.content.Context;
import com.google.firebase.messaging.FirebaseMessaging;
import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;

public class QMeshFcmService extends FirebaseMessagingService {

    @Override
    public void onNewToken(String token) {
        super.onNewToken(token);
        if (token == null || token.trim().isEmpty()) return;
        Context appCtx = getApplicationContext();
        VaultManager vm = new VaultManager(appCtx);
        vm.writeString("fcm_token.enc", token.trim());
        registerTokenAsync(appCtx, token.trim());
    }

    @Override
    public void onMessageReceived(RemoteMessage remoteMessage) {
        // Blind zero-content wake ping: Google only sends {"w":"1"}.
        // Real message text is fetched from the HTTPS relay and decrypted locally with PQC keys.
        Context appCtx = getApplicationContext();
        int decrypted = pollAndDecryptNow(appCtx);
        if (decrypted == 0) {
            try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
            pollAndDecryptNow(appCtx);
        }
    }

    public static void ensureRegisteredAsync(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String settingsRaw = vm.readString("settings.enc");
            if (settingsRaw != null) {
                JSONObject s = new JSONObject(settingsRaw);
                if (!s.optBoolean("pushWake", true) || !s.optBoolean("offlineRelay", true)) {
                    return;
                }
            }
            FirebaseMessaging.getInstance().getToken().addOnCompleteListener(task -> {
                if (!task.isSuccessful()) return;
                String token = task.getResult();
                if (token == null || token.trim().isEmpty()) return;
                vm.writeString("fcm_token.enc", token.trim());
                registerTokenAsync(ctx.getApplicationContext(), token.trim());
            });
        } catch (Exception ignored) {
        }
    }

    public static void registerTokenAsync(Context ctx, String token) {
        new Thread(() -> {
            try {
                VaultManager vm = new VaultManager(ctx);
                String settingsRaw = vm.readString("settings.enc");
                if (settingsRaw != null) {
                    JSONObject s = new JSONObject(settingsRaw);
                    if (!s.optBoolean("pushWake", true) || !s.optBoolean("offlineRelay", true)) {
                        return;
                    }
                }
                String topic = vm.readString("wake_topic.enc");
                if (topic == null || topic.trim().isEmpty()) return;
                String pushUrl = PqcBridge.getWakePushUrl(ctx);
                if (pushUrl.isEmpty()) return;

                JSONObject payload = new JSONObject();
                payload.put("wakeTopic", topic.trim().toLowerCase());
                payload.put("token", token.trim());
                postJson(ctx, pushUrl + "/register", payload.toString());
            } catch (Exception ignored) {
            }
        }, "QMeshFcmReg").start();
    }

    public static void unregisterAsync(Context ctx, String wakeTopic) {
        if (wakeTopic == null || wakeTopic.trim().isEmpty()) return;
        new Thread(() -> {
            try {
                String pushUrl = PqcBridge.getWakePushUrl(ctx);
                if (pushUrl.isEmpty()) return;
                JSONObject payload = new JSONObject();
                payload.put("wakeTopic", wakeTopic.trim().toLowerCase());
                postJson(ctx, pushUrl + "/unregister", payload.toString());
            } catch (Exception ignored) {
            }
        }, "QMeshFcmUnreg").start();
    }

    public static void sendBlindWakePing(Context ctx, String peerWakeTopic) {
        if (peerWakeTopic == null || peerWakeTopic.trim().isEmpty()) return;
        try {
            VaultManager vm = new VaultManager(ctx);
            String settingsRaw = vm.readString("settings.enc");
            if (settingsRaw != null) {
                JSONObject s = new JSONObject(settingsRaw);
                if (!s.optBoolean("pushWake", true) || !s.optBoolean("offlineRelay", true)) {
                    return;
                }
            }
            String pushUrl = PqcBridge.getWakePushUrl(ctx);
            if (pushUrl.isEmpty()) return;
            JSONObject payload = new JSONObject();
            payload.put("wakeTopic", peerWakeTopic.trim().toLowerCase());
            postJson(ctx, pushUrl + "/wake", payload.toString());
        } catch (Exception ignored) {
        }
    }

    private static void postJson(Context ctx, String urlStr, String jsonBody) {
        try {
            HttpURLConnection conn = PqcBridge.openRelayConnection(ctx, urlStr);
            byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(bytes);
                os.flush();
            }
            conn.getResponseCode();
            conn.disconnect();
        } catch (Exception ignored) {
        }
    }

    private static int pollAndDecryptNow(Context appCtx) {
        int count = 0;
        try {
            VaultManager vm = new VaultManager(appCtx);
            String settingsRaw = vm.readString("settings.enc");
            if (settingsRaw != null) {
                JSONObject s = new JSONObject(settingsRaw);
                if (!s.optBoolean("offlineRelay", true)) return 0;
            }
            String topic = vm.readString("wake_topic.enc");
            if (topic == null || topic.trim().isEmpty()) return 0;
            String baseUrl = PqcBridge.getRelayBaseUrl(appCtx);
            HttpURLConnection conn = PqcBridge.openRelayConnection(appCtx, baseUrl + "/" + topic.trim() + "/json?poll=1&since=12h");
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(15000);
            if (conn.getResponseCode() == 200) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        if (!line.contains("\"event\":\"message\"")) continue;
                        try {
                            JSONObject ev = new JSONObject(line);
                            String ntfyId = ev.optString("id", "");
                            if (!ntfyId.isEmpty() && PqcBridge.isDropProcessed(appCtx, ntfyId)) continue;
                            String msg = ev.optString("message", "").trim();
                            if (msg.startsWith("QM45:")) {
                                boolean ok = PqcBridge.handleNativeSealedDrop(appCtx, msg.substring(5));
                                if (ok) {
                                    count++;
                                    if (!ntfyId.isEmpty()) PqcBridge.markDropProcessed(appCtx, ntfyId);
                                }
                            } else if (ev.has("attachment")) {
                                JSONObject att = ev.optJSONObject("attachment");
                                String attUrl = (att != null) ? att.optString("url", "") : "";
                                if (attUrl.startsWith("https://")) {
                                    String rawBlob = PqcBridge.downloadTextStatic(appCtx, attUrl);
                                    if (rawBlob != null && rawBlob.startsWith("QM45:")) {
                                        boolean ok = PqcBridge.handleNativeSealedDrop(appCtx, rawBlob.substring(5));
                                        if (ok) {
                                            count++;
                                            if (!ntfyId.isEmpty()) PqcBridge.markDropProcessed(appCtx, ntfyId);
                                        }
                                    }
                                }
                            }
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
            conn.disconnect();
        } catch (Exception ignored) {
        }
        return count;
    }
}
