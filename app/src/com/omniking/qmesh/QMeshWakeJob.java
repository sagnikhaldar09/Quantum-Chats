package com.omniking.qmesh;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

public class QMeshWakeJob extends JobService {
    private static final int JOB_ID = 7735;
    private static final int FAST_JOB_ID = 7736;
    private static final long FAST_INTERVAL_MS = 60 * 1000L; // Best-effort 1 min (Android Doze may throttle)

    public static void schedule(Context ctx) {
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) return;
        ComponentName cn = new ComponentName(ctx, QMeshWakeJob.class);

        // 15-minute periodic safety net (Android enforces 15m minimum for setPeriodic)
        JobInfo periodic = new JobInfo.Builder(JOB_ID, cn)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(15 * 60 * 1000L)
                .setPersisted(true)
                .build();
        js.schedule(periodic);

        // Best-effort 1-minute self-rescheduling check (zero Foreground Service / zero Active apps)
        scheduleFastCheck(ctx);
    }

    public static void scheduleFastCheck(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String settingsRaw = vm.readString("settings.enc");
            if (settingsRaw != null) {
                org.json.JSONObject s = new org.json.JSONObject(settingsRaw);
                if (!s.optBoolean("offlineRelay", true)) return;
            }
            JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js == null) return;
            ComponentName cn = new ComponentName(ctx, QMeshWakeJob.class);
            JobInfo fast = new JobInfo.Builder(FAST_JOB_ID, cn)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setMinimumLatency(FAST_INTERVAL_MS)
                    .setPersisted(true)
                    .build();
            js.schedule(fast);
        } catch (Exception ignored) {
        }
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        new Thread(() -> {
            android.content.Context appCtx = getApplicationContext();
            try {
                VaultManager vm = new VaultManager(appCtx);
                String settingsRaw = vm.readString("settings.enc");
                if (settingsRaw != null) {
                    org.json.JSONObject s = new org.json.JSONObject(settingsRaw);
                    if (!s.optBoolean("offlineRelay", true)) return;
                }
                String raw = vm.readString("wake_topic.enc");
                if (raw != null && !raw.trim().isEmpty()) {
                    String topic = raw.trim();
                    String baseUrl = PqcBridge.getRelayBaseUrl(appCtx);
                    HttpURLConnection conn = PqcBridge.openRelayConnection(appCtx, baseUrl + "/" + topic + "/json?poll=1&since=12h");
                    conn.setConnectTimeout(15000);
                    conn.setReadTimeout(15000);
                    if (conn.getResponseCode() == 200) {
                        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                            String line;
                            while ((line = br.readLine()) != null) {
                                if (!line.contains("\"event\":\"message\"")) continue;
                                try {
                                    org.json.JSONObject ev = new org.json.JSONObject(line);
                                    String ntfyId = ev.optString("id", "");
                                    if (!ntfyId.isEmpty() && PqcBridge.isDropProcessed(appCtx, ntfyId)) continue;
                                    String msg = ev.optString("message", "").trim();
                                    if (msg.startsWith("QM45:")) {
                                        boolean ok = PqcBridge.handleNativeSealedDrop(appCtx, msg.substring(5));
                                        if (ok && !ntfyId.isEmpty()) PqcBridge.markDropProcessed(appCtx, ntfyId);
                                    } else if (ev.has("attachment")) {
                                        org.json.JSONObject att = ev.optJSONObject("attachment");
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
                }
            } catch (Exception ignored) {
            } finally {
                scheduleFastCheck(appCtx);
                jobFinished(params, false);
            }
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}