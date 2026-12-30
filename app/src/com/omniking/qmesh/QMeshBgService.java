package com.omniking.qmesh;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;

/**
 * Optional foreground service (OFF by default in v6.8).
 * Works in BOTH Hybrid (P2P + Relay) and Pure P2P-Only mode:
 *  - Hybrid mode: keeps instant encrypted relay stream open + pings P2P outbox retry loop.
 *  - P2P-Only mode: zero relay connections; keeps process alive and pings P2P outbox retry loop.
 */
public class QMeshBgService extends Service {
    private static final String BG_CHANNEL_ID = "qmesh_bg_link";
    private static final int BG_NOTIF_ID = 7745;

    private volatile boolean running = false;
    private Thread relayWorker;
    private Thread p2pWorker;
    private volatile HttpURLConnection activeConn;
    private static volatile android.os.PowerManager.WakeLock transferWakeLock;

    public static synchronized void updateTransferWakeLock(Context ctx, boolean active) {
        try {
            if (active) {
                if (transferWakeLock == null) {
                    android.os.PowerManager pm = (android.os.PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
                    if (pm != null) {
                        transferWakeLock = pm.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK, "qmesh:xfer");
                        transferWakeLock.setReferenceCounted(false);
                    }
                }
                if (transferWakeLock != null && !transferWakeLock.isHeld()) {
                    transferWakeLock.acquire(30 * 60 * 1000L); // Safety cap: 30 min max
                }
            } else {
                if (transferWakeLock != null && transferWakeLock.isHeld()) {
                    transferWakeLock.release();
                }
            }
        } catch (Exception ignored) {
        }
    }

    public static boolean isEnabledInSettings(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String raw = vm.readString("settings.enc");
            if (raw != null) {
                JSONObject s = new JSONObject(raw);
                return s.optBoolean("bgService", false);
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    public static boolean isOfflineRelayEnabled(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String raw = vm.readString("settings.enc");
            if (raw != null) {
                JSONObject s = new JSONObject(raw);
                return s.optBoolean("offlineRelay", true);
            }
        } catch (Exception ignored) {
        }
        return true;
    }

    public static void startIfEnabled(Context ctx) {
        try {
            if (!isEnabledInSettings(ctx)) {
                stopServiceSafe(ctx);
                return;
            }
            Intent i = new Intent(ctx, QMeshBgService.class);
            if (Build.VERSION.SDK_INT >= 26) {
                ctx.startForegroundService(i);
            } else {
                ctx.startService(i);
            }
        } catch (Exception ignored) {
        }
    }

    public static void stopServiceSafe(Context ctx) {
        try {
            ctx.stopService(new Intent(ctx, QMeshBgService.class));
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        promoteForeground();
        startLoops();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (!isEnabledInSettings(getApplicationContext()) && !PqcBridge.isTransferActive()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        promoteForeground();
        if (!running) startLoops();
        return START_STICKY;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // Keep running when user swipes away from Recents (if enabled)
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        running = false;
        updateTransferWakeLock(getApplicationContext(), false);
        try { if (activeConn != null) activeConn.disconnect(); } catch (Exception ignored) {}
        if (relayWorker != null) relayWorker.interrupt();
        if (p2pWorker != null) p2pWorker.interrupt();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void promoteForeground() {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
                if (nm != null && nm.getNotificationChannel(BG_CHANNEL_ID) == null) {
                    NotificationChannel ch = new NotificationChannel(
                            BG_CHANNEL_ID, "QMesh Background Link", NotificationManager.IMPORTANCE_MIN
                    );
                    ch.setShowBadge(false);
                    ch.setSound(null, null);
                    ch.setDescription("Optional background service for P2P outbox retries and instant relay delivery");
                    nm.createNotificationChannel(ch);
                }
            }

            boolean relayOn = isOfflineRelayEnabled(getApplicationContext());
            Intent openIntent = new Intent(this, MainActivity.class);
            openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 23) flags |= PendingIntent.FLAG_IMMUTABLE;
            PendingIntent pi = PendingIntent.getActivity(this, 1002, openIntent, flags);

            Notification.Builder b = (Build.VERSION.SDK_INT >= 26)
                    ? new Notification.Builder(this, BG_CHANNEL_ID)
                    : new Notification.Builder(this);

            b.setSmallIcon(R.drawable.ic_notif)
             .setContentTitle("Quantum Chats")
             .setContentText(relayOn
                     ? "Background P2P + relay sync active"
                     : "P2P background retry active (zero relay)")
             .setOngoing(true)
             .setContentIntent(pi);

            if (Build.VERSION.SDK_INT >= 31) {
                b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_DEFERRED);
            }

            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(BG_NOTIF_ID, b.build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING);
            } else {
                startForeground(BG_NOTIF_ID, b.build());
            }
        } catch (Exception ignored) {
        }
    }

    private void startLoops() {
        running = true;

        // Loop 1: Keeps P2P outbox retrying every 5s in BOTH Hybrid and P2P-Only modes
        p2pWorker = new Thread(() -> {
            while (running) {
                try {
                    if (!isEnabledInSettings(getApplicationContext())) {
                        stopSelf();
                        break;
                    }
                    MainActivity.triggerBgSyncTick();
                    Thread.sleep(5000);
                } catch (InterruptedException e) {
                    break;
                } catch (Exception ignored) {
                }
            }
        }, "QMeshBgP2P");
        p2pWorker.start();

        // Loop 2: Streaming encrypted relay listener (ONLY when Hybrid/Relay mode is ON)
        relayWorker = new Thread(() -> {
            Context appCtx = getApplicationContext();
            VaultManager vm = new VaultManager(appCtx);
            while (running) {
                try {
                    if (!isEnabledInSettings(appCtx)) {
                        break;
                    }
                    if (!isOfflineRelayEnabled(appCtx)) {
                        // Pure P2P-Only mode: NEVER contact ntfy relay
                        Thread.sleep(5000);
                        continue;
                    }
                    String topic = vm.readString("wake_topic.enc");
                    if (topic == null || topic.trim().isEmpty()) {
                        Thread.sleep(4000);
                        continue;
                    }
                    String baseUrl = PqcBridge.getRelayBaseUrl(appCtx);
                    HttpURLConnection conn = PqcBridge.openRelayConnection(appCtx, baseUrl + "/" + topic.trim() + "/json?since=10m");
                    activeConn = conn;
                    conn.setConnectTimeout(15000);
                    conn.setReadTimeout(0); // Streaming keep-alive
                    conn.setRequestProperty("Accept", "application/x-ndjson");

                    if (conn.getResponseCode() == 200) {
                        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                            String line;
                            while (running && isOfflineRelayEnabled(appCtx) && (line = br.readLine()) != null) {
                                if (!line.contains("\"event\":\"message\"")) continue;
                                try {
                                    JSONObject ev = new JSONObject(line);
                                    String ntfyId = ev.optString("id", "");
                                    if (!ntfyId.isEmpty() && PqcBridge.isDropProcessed(appCtx, ntfyId)) continue;
                                    String msg = ev.optString("message", "").trim();
                                    if (msg.startsWith("QM45:")) {
                                        boolean ok = PqcBridge.handleNativeSealedDrop(appCtx, msg.substring(5));
                                        if (ok && !ntfyId.isEmpty()) PqcBridge.markDropProcessed(appCtx, ntfyId);
                                    } else if (ev.has("attachment")) {
                                        JSONObject att = ev.optJSONObject("attachment");
                                        String attUrl = (att != null) ? att.optString("url", "") : "";
                                        if (attUrl.startsWith("https://")) {
                                            String rawBlob = PqcBridge.downloadTextStatic(appCtx, attUrl);
                                            if (rawBlob != null && rawBlob.startsWith("QM45:")) {
                                                boolean ok = PqcBridge.handleNativeSealedDrop(appCtx, rawBlob.substring(5));
                                                if (ok && !ntfyId.isEmpty()) PqcBridge.markDropProcessed(appCtx, ntfyId);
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
                if (running) {
                    try { Thread.sleep(3000); } catch (InterruptedException e) { break; }
                }
            }
        }, "QMeshBgStream");
        relayWorker.start();
    }
}