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

    public static void schedule(Context ctx) {
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) return;
        ComponentName cn = new ComponentName(ctx, QMeshWakeJob.class);
        JobInfo info = new JobInfo.Builder(JOB_ID, cn)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(15 * 60 * 1000L)
                .setPersisted(true)
                .build();
        js.schedule(info);
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        new Thread(() -> {
            try {
                VaultManager vm = new VaultManager(getApplicationContext());
                String raw = vm.readString("wake_topic.enc");
                if (raw != null && !raw.trim().isEmpty()) {
                    String topic = raw.trim();
                    URL url = new URL("https://ntfy.sh/" + topic + "/json?poll=1&since=16m");
                    HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                    conn.setConnectTimeout(5000);
                    conn.setReadTimeout(5000);
                    if (conn.getResponseCode() == 200) {
                        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                            String line = br.readLine();
                            if (line != null && line.contains("\"event\":\"message\"")) {
                                NotifHelper.notifyIncoming(
                                        getApplicationContext(),
                                        "QMesh",
                                        "New encrypted message or group sync waiting"
                                );
                            }
                        }
                    }
                    conn.disconnect();
                }
            } catch (Exception ignored) {
            } finally {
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