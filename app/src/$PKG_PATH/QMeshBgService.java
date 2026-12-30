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

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

public class QMeshBgService extends Service {
    private static final String BG_CHANNEL_ID = "qmesh_bg_link";
    private static final int BG_NOTIF_ID = 7745;

    private volatile boolean running = false;
    private Thread worker;
    private volatile HttpURLConnection activeConn;

    public static void startIfEnabled(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String raw = vm.readString("settings.enc");
            boolean enabled = false; // OFF by default in v6.2
            if (raw != null) {
                JSONObject s = new JSONObject(raw);
                enabled = s.optBoolean("bgService", false) && s.optBoolean("offlineRelay", true);
            }
            if (!enabled) {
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
        startStreamLoop();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        promoteForeground();
        if (!running) startStreamLoop();
        return START_STICKY;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // Keep running even after user swipes QMesh away from Recents
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        running = false;
        try { if (activeConn != null) activeConn.disconnect(); } catch (Exception ignored) {}
        if (worker != null) worker.interrupt();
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
                    ch.setDescription("Keeps encrypted PQC receiver active when closed from Recents");
                    nm.createNotificationChannel(ch);
                }
            }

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
             .setContentText("Listening for encrypted messages")
             .setOngoing(true)
             .setContentIntent(pi);

            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(BG_NOTIF_ID, b.build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING);
            } else {
                startForeground(BG_NOTIF_ID, b.build());
            }
        } catch (Exception ignored) {
        }
    }

    private void startStreamLoop() {
        running = true;
        worker = new Thread(() -> {
            VaultManager vm = new VaultManager(getApplicationContext());
            while (running) {
                try {
                    String topic = vm.readString("wake_topic.enc");
                    if (topic == null || topic.trim().isEmpty()) {
                        Thread.sleep(4000);
                        continue;
                    }
                    URL url = new URL("https://ntfy.sh/" + topic.trim() + "/json?since=10m");
                    HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                    activeConn = conn;
                    conn.setConnectTimeout(10000);
                    conn.setReadTimeout(0); // Streaming keep-alive
                    conn.setRequestProperty("Accept", "application/x-ndjson");

                    if (conn.getResponseCode() == 200) {
                        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                            String line;
                            while (running && (line = br.readLine()) != null) {
                                if (!line.contains("\"event\":\"message\"")) continue;
                                try {
                                    JSONObject ev = new JSONObject(line);
                                    String msg = ev.optString("message", "").trim();
                                    if (msg.startsWith("QM45:")) {
                                        PqcBridge.handleNativeSealedDrop(getApplicationContext(), msg.substring(5));
                                    } else if (ev.has("attachment")) {
                                        JSONObject att = ev.optJSONObject("attachment");
                                        String attUrl = (att != null) ? att.optString("url", "") : "";
                                        if (!attUrl.isEmpty()) {
                                            String rawBlob = PqcBridge.downloadTextStatic(attUrl);
                                            if (rawBlob != null && rawBlob.startsWith("QM45:")) {
                                                PqcBridge.handleNativeSealedDrop(getApplicationContext(), rawBlob.substring(5));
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
        worker.start();
    }
}