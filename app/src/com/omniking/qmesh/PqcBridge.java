package com.omniking.qmesh;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.webkit.JavascriptInterface;

import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import android.content.Intent;
import android.os.PowerManager;
import android.provider.Settings;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Set;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class PqcBridge {
    private static final String IDENTITY_FILE = "identity.enc";
    private static final String SETTINGS_FILE = "settings.enc";
    private static final String PINS_FILE = "pins.enc";
    private static final String PEER_KEYS_FILE = "peer_keys.enc";
    private static final String WAKE_FILE = "wake_topic.enc";
    private static final String PROCESSED_DROPS_FILE = "processed_drops.enc";
    public static final String DEFAULT_RELAY_URL = "https://ntfy.sh";
    public static final String DEFAULT_WAKE_PUSH_URL = "https://qmesh-wake-relay-134690331487.asia-south1.run.app";
    private static final int MAX_PROCESSED_DROPS = 500;
    private static final int MAX_SKIPPED_KEYS = 32;

    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final SecureRandom RNG = new SecureRandom();

    private final MainActivity activity;
    private final VaultManager vault;

    private KeyPair mlkemKeyPair;
    private KeyPair x25519KeyPair;
    private KeyPair ed25519KeyPair;
    private String username = "";

    private JSONObject pinnedKeys = new JSONObject();
    private JSONObject peerBundles = new JSONObject();

    private static class RatchetSession {
        byte[] sendChain;
        byte[] recvChain;
        long sendSeq = 0;
        long recvSeq = 0;
        final Map<Long, byte[]> skippedKeys = new java.util.HashMap<>();
        KeyPair pendingDhKeyPair;
        String safetyNumber;
    }
    private final Map<String, RatchetSession> sessions = new ConcurrentHashMap<>();
    private static class StreamSink {
        OutputStream os;
        String path;
        String uriStr;
    }
    private final Map<String, StreamSink> openStreams = new ConcurrentHashMap<>();
    private static final Set<String> processedDrops = ConcurrentHashMap.newKeySet();
    private static volatile boolean dropsLoaded = false;
    private static volatile boolean transferActive = false;

    public static boolean isTransferActive() { return transferActive; }

    @JavascriptInterface
    public void setTransferActive(boolean active) {
        transferActive = active;
        QMeshBgService.updateTransferWakeLock(activity.getApplicationContext(), active);
    }

    public PqcBridge(MainActivity activity, VaultManager vault) {
        this.activity = activity;
        this.vault = vault;
        ensureIdentityKeys();
        loadPins();
    }

    private synchronized void ensureIdentityKeys() {
        try {
            String raw = vault.readString(IDENTITY_FILE);
            if (raw != null) {
                JSONObject j = new JSONObject(raw);
                username = j.optString("username", "");

                KeyFactory kemKf = KeyFactory.getInstance("ML-KEM", BC);
                mlkemKeyPair = new KeyPair(
                        kemKf.generatePublic(new X509EncodedKeySpec(b64d(j.getString("kem_pub")))),
                        kemKf.generatePrivate(new PKCS8EncodedKeySpec(b64d(j.getString("kem_priv"))))
                );

                KeyFactory xKf = KeyFactory.getInstance("X25519", BC);
                x25519KeyPair = new KeyPair(
                        xKf.generatePublic(new X509EncodedKeySpec(b64d(j.getString("x_pub")))),
                        xKf.generatePrivate(new PKCS8EncodedKeySpec(b64d(j.getString("x_priv"))))
                );

                KeyFactory edKf = KeyFactory.getInstance("Ed25519", BC);
                ed25519KeyPair = new KeyPair(
                        edKf.generatePublic(new X509EncodedKeySpec(b64d(j.getString("ed_pub")))),
                        edKf.generatePrivate(new PKCS8EncodedKeySpec(b64d(j.getString("ed_priv"))))
                );
            } else {
                KeyPairGenerator kemKpg = KeyPairGenerator.getInstance("ML-KEM", BC);
                kemKpg.initialize(MLKEMParameterSpec.ml_kem_768, RNG);
                mlkemKeyPair = kemKpg.generateKeyPair();

                KeyPairGenerator xKpg = KeyPairGenerator.getInstance("X25519", BC);
                x25519KeyPair = xKpg.generateKeyPair();

                KeyPairGenerator edKpg = KeyPairGenerator.getInstance("Ed25519", BC);
                ed25519KeyPair = edKpg.generateKeyPair();

                persistIdentity();
            }
        } catch (Exception e) {
            throw new RuntimeException("PQC Key Init Failed: " + e.getMessage(), e);
        }
    }

    private void persistIdentity() throws Exception {
        JSONObject j = new JSONObject();
        j.put("username", username);
        j.put("kem_pub", b64e(mlkemKeyPair.getPublic().getEncoded()));
        j.put("kem_priv", b64e(mlkemKeyPair.getPrivate().getEncoded()));
        j.put("x_pub", b64e(x25519KeyPair.getPublic().getEncoded()));
        j.put("x_priv", b64e(x25519KeyPair.getPrivate().getEncoded()));
        j.put("ed_pub", b64e(ed25519KeyPair.getPublic().getEncoded()));
        j.put("ed_priv", b64e(ed25519KeyPair.getPrivate().getEncoded()));
        vault.writeString(IDENTITY_FILE, j.toString());
    }

    private void loadPins() {
        try {
            String raw = vault.readString(PINS_FILE);
            if (raw != null) pinnedKeys = new JSONObject(raw);
        } catch (Exception e) {
            pinnedKeys = new JSONObject();
        }
        try {
            String rawPk = vault.readString(PEER_KEYS_FILE);
            if (rawPk != null) peerBundles = new JSONObject(rawPk);
        } catch (Exception e) {
            peerBundles = new JSONObject();
        }
    }

    private void savePins() { vault.writeString(PINS_FILE, pinnedKeys.toString()); }

    @JavascriptInterface
    public synchronized void cachePeerBundle(String peerHandle, String kemPub, String xPub, String edPub) {
        try {
            if (peerHandle == null || kemPub == null || xPub == null || kemPub.isEmpty() || xPub.isEmpty()) return;
            String key = peerHandle.toLowerCase();
            JSONObject b = new JSONObject();
            b.put("kemPub", kemPub);
            b.put("xPub", xPub);
            if (edPub != null && !edPub.isEmpty()) b.put("edPub", edPub);
            peerBundles.put(key, b);
            vault.writeString(PEER_KEYS_FILE, peerBundles.toString());
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public synchronized String getPeerBundleJson(String peerHandle) {
        if (peerHandle == null) return "";
        JSONObject b = peerBundles.optJSONObject(peerHandle.toLowerCase());
        return b != null ? b.toString() : "";
    }

    /**
     * Seals an offline P2P message using ML-KEM-768 + Ephemeral X25519 + Ed25519 + AES-256-GCM
     * so the receiver's native background receiver can decrypt it even when closed from Recents.
     */
    @JavascriptInterface
    public String sealOfflinePacket(String peerHandle, String plaintextJson) {
        try {
            JSONObject b = peerBundles.optJSONObject(peerHandle.toLowerCase());
            if (b == null) return "";
            String peerKemPubB64 = b.optString("kemPub", "");
            String peerXPubB64 = b.optString("xPub", "");
            if (peerKemPubB64.isEmpty() || peerXPubB64.isEmpty()) return "";
            String payloadToEncrypt = plaintextJson;

            // 1. ML-KEM-768 Encapsulation
            KeyFactory kemKf = KeyFactory.getInstance("ML-KEM", BC);
            PublicKey peerKemPub = kemKf.generatePublic(new X509EncodedKeySpec(b64d(peerKemPubB64)));
            KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", BC);
            kg.init(new KEMGenerateSpec(peerKemPub, "AES", 256), RNG);
            SecretKeyWithEncapsulation kemRes = (SecretKeyWithEncapsulation) kg.generateKey();
            byte[] pqSecret = kemRes.getEncoded();
            byte[] kemCt = kemRes.getEncapsulation();

            // 2. Fresh Ephemeral X25519 ECDH (per-message forward secrecy)
            KeyPairGenerator xKpg = KeyPairGenerator.getInstance("X25519", BC);
            KeyPair ephX = xKpg.generateKeyPair();
            PublicKey peerXPub = KeyFactory.getInstance("X25519", BC)
                    .generatePublic(new X509EncodedKeySpec(b64d(peerXPubB64)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
            ka.init(ephX.getPrivate());
            ka.doPhase(peerXPub, true);
            byte[] classicalSecret = ka.generateSecret();

            // 3. Derive one-time AES-256-GCM key via HKDF-SHA256
            byte[] key = hkdfSha256(pqSecret, classicalSecret, "QMESH-SEALED-V45");
            Arrays.fill(pqSecret, (byte) 0);
            Arrays.fill(classicalSecret, (byte) 0);

            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = cipher.doFinal(payloadToEncrypt.getBytes(StandardCharsets.UTF_8));
            Arrays.fill(key, (byte) 0);

            // 4. Sign envelope with Ed25519
            JSONObject idObj = new JSONObject(getIdentity());
            JSONObject bodyObj = new JSONObject();
            bodyObj.put("from", idObj.getString("handle"));
            bodyObj.put("edPub", idObj.getString("edPub"));
            bodyObj.put("ts", System.currentTimeMillis());
            bodyObj.put("kemCt", b64e(kemCt));
            bodyObj.put("ephX", b64e(ephX.getPublic().getEncoded()));
            bodyObj.put("iv", b64e(iv));
            bodyObj.put("ct", b64e(ct));
            String bodyStr = bodyObj.toString();

            JSONObject env = new JSONObject();
            env.put("body", bodyStr);
            env.put("sig", signPayload(bodyStr));
            return "QM45:" + b64e(env.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public boolean processSealedDrop(String rawMsg) {
        if (rawMsg == null || !rawMsg.startsWith("QM45:")) return false;
        return handleNativeSealedDrop(activity.getApplicationContext(), rawMsg.substring(5));
    }

    /**
     * Native Java HTTP POST to built-in public ntfy.sh relay (bypasses WebView CORS).
     * Only ever transmits PQC-sealed ciphertext (ML-KEM-768 + Ephemeral X25519 + Ed25519 + AES-256-GCM).
     */
    public static HttpURLConnection openRelayConnection(Context ctx, String urlStr) throws Exception {
        URL url = new URL(urlStr);
        if (ctx != null) {
            try {
                VaultManager vm = new VaultManager(ctx);
                String raw = vm.readString(SETTINGS_FILE);
                if (raw != null) {
                    JSONObject s = new JSONObject(raw);
                    if (s.optBoolean("proxyEnabled", false)) {
                        String hp = s.optString("socksProxy", "127.0.0.1:9050").trim();
                        if (hp.isEmpty()) hp = "127.0.0.1:9050";
                        int colon = hp.lastIndexOf(':');
                        String host = (colon > 0) ? hp.substring(0, colon).trim() : hp;
                        int port = 9050;
                        if (colon > 0 && colon < hp.length() - 1) {
                            port = Integer.parseInt(hp.substring(colon + 1).trim());
                        }
                        if (!host.isEmpty() && port > 0 && port <= 65535) {
                            java.net.Proxy proxy = new java.net.Proxy(
                                    java.net.Proxy.Type.SOCKS,
                                    java.net.InetSocketAddress.createUnresolved(host, port)
                            );
                            return (HttpURLConnection) url.openConnection(proxy);
                        }
                    }
                }
            } catch (Exception ignored) {
                // Fall back to direct connection only if proxy settings cannot be parsed
            }
        }
        return (HttpURLConnection) url.openConnection();
    }

    public static String downloadTextStatic(String urlStr) {
        return downloadTextStatic(null, urlStr);
    }

    public static String downloadTextStatic(Context ctx, String urlStr) {
        try {
            HttpURLConnection conn = openRelayConnection(ctx, urlStr);
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(25000);
            if (conn.getResponseCode() == 200) {
                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    char[] buf = new char[8192];
                    int n;
                    while ((n = br.read(buf)) != -1) sb.append(buf, 0, n);
                }
                conn.disconnect();
                return sb.toString().trim();
            }
            conn.disconnect();
        } catch (Exception ignored) {
        }
        return null;
    }

    public static String getRelayBaseUrl(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String raw = vm.readString(SETTINGS_FILE);
            if (raw != null) {
                JSONObject s = new JSONObject(raw);
                String u = s.optString("relayUrl", DEFAULT_RELAY_URL).trim();
                while (u.endsWith("/")) u = u.substring(0, u.length() - 1);
                if (u.startsWith("https://")) return u;
            }
        } catch (Exception ignored) {
        }
        return DEFAULT_RELAY_URL;
    }

    public static String getWakePushUrl(Context ctx) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String raw = vm.readString(SETTINGS_FILE);
            if (raw != null) {
                JSONObject s = new JSONObject(raw);
                String u = s.optString("wakePushUrl", DEFAULT_WAKE_PUSH_URL).trim();
                while (u.endsWith("/")) u = u.substring(0, u.length() - 1);
                if (u.startsWith("https://")) return u;
            }
        } catch (Exception ignored) {
        }
        return DEFAULT_WAKE_PUSH_URL;
    }

    private static synchronized void loadProcessedDropsIfNeeded(VaultManager vm) {
        if (dropsLoaded) return;
        dropsLoaded = true;
        try {
            String raw = vm.readString(PROCESSED_DROPS_FILE);
            if (raw != null) {
                JSONArray arr = new JSONArray(raw);
                for (int i = 0; i < arr.length(); i++) {
                    String id = arr.optString(i, "");
                    if (!id.isEmpty()) processedDrops.add(id);
                }
            }
        } catch (Exception ignored) {
        }
    }

    public static synchronized boolean isDropProcessed(Context ctx, String dropId) {
        if (dropId == null || dropId.isEmpty()) return false;
        loadProcessedDropsIfNeeded(new VaultManager(ctx));
        return processedDrops.contains(dropId);
    }

    public static synchronized void markDropProcessed(Context ctx, String dropId) {
        if (dropId == null || dropId.isEmpty()) return;
        try {
            VaultManager vm = new VaultManager(ctx);
            loadProcessedDropsIfNeeded(vm);
            if (!processedDrops.add(dropId)) return;
            JSONArray arr = new JSONArray();
            int start = Math.max(0, processedDrops.size() - MAX_PROCESSED_DROPS);
            int idx = 0;
            for (String id : processedDrops) {
                if (idx >= start) arr.put(id);
                idx++;
            }
            if (processedDrops.size() > MAX_PROCESSED_DROPS) {
                processedDrops.clear();
                for (int i = 0; i < arr.length(); i++) {
                    String id = arr.optString(i, "");
                    if (!id.isEmpty()) processedDrops.add(id);
                }
            }
            vm.writeString(PROCESSED_DROPS_FILE, arr.toString());
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public void postSealedDropNative(final String peerHandle, final String plaintextJson) {
        if (!loadSettingsObj().optBoolean("offlineRelay", true)) return;
        new Thread(() -> {
            try {
                String sealed = sealOfflinePacket(peerHandle, plaintextJson);
                if (sealed == null || !sealed.startsWith("QM45:")) return;
                String topic = wakeTopicFor(peerHandle);
                Context appCtx = activity.getApplicationContext();
                String baseUrl = getRelayBaseUrl(appCtx);
                HttpURLConnection conn = openRelayConnection(appCtx, baseUrl + "/" + topic);
                byte[] bytes = sealed.getBytes(StandardCharsets.UTF_8);
                boolean isLarge = bytes.length > 3800;
                conn.setRequestMethod(isLarge ? "PUT" : "POST");
                conn.setDoOutput(true);
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(25000);
                conn.setRequestProperty("Content-Type", isLarge ? "application/octet-stream" : "text/plain; charset=utf-8");
                conn.setRequestProperty("Cache", "yes");
                if (isLarge) {
                    conn.setRequestProperty("Filename", "drop.qm45");
                }
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                    os.flush();
                }
                int code = conn.getResponseCode();
                conn.disconnect();
                if (code >= 200 && code < 300) {
                    QMeshFcmService.sendBlindWakePing(appCtx, topic);
                }
            } catch (Exception ignored) {
            }
        }, "QMeshDropPost").start();
    }

    /**
     * Native Java HTTP GET poll of configured HTTPS ntfy-compatible relay (12h cache).
     * Deduplicates persistently via processed_drops.enc so cached messages are only processed once.
     */
    @JavascriptInterface
    public void pollSealedInboxNative() {
        if (!loadSettingsObj().optBoolean("offlineRelay", true)) return;
        new Thread(() -> {
            try {
                String topic = vault.readString(WAKE_FILE);
                if (topic == null || topic.trim().isEmpty()) return;
                Context appCtx = activity.getApplicationContext();
                String baseUrl = getRelayBaseUrl(appCtx);
                HttpURLConnection conn = openRelayConnection(appCtx, baseUrl + "/" + topic.trim() + "/json?poll=1&since=12h");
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
                                if (!ntfyId.isEmpty() && isDropProcessed(appCtx, ntfyId)) continue;
                                String msg = ev.optString("message", "").trim();
                                if (msg.startsWith("QM45:")) {
                                    boolean ok = handleNativeSealedDrop(appCtx, msg.substring(5));
                                    if (ok && !ntfyId.isEmpty()) markDropProcessed(appCtx, ntfyId);
                                } else if (ev.has("attachment")) {
                                    JSONObject att = ev.optJSONObject("attachment");
                                    String attUrl = (att != null) ? att.optString("url", "") : "";
                                    if (attUrl.startsWith("https://")) {
                                        String rawBlob = downloadTextStatic(appCtx, attUrl);
                                        if (rawBlob != null && rawBlob.startsWith("QM45:")) {
                                            boolean ok = handleNativeSealedDrop(appCtx, rawBlob.substring(5));
                                            if (ok && !ntfyId.isEmpty()) markDropProcessed(appCtx, ntfyId);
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
        }, "QMeshDropPoll").start();
    }

    /**
     * Static native unsealer called by QMeshBgService (works with ZERO WebView open!).
     * Verifies Ed25519 pin, decapsulates ML-KEM-768 + Ephemeral X25519, decrypts AES-256-GCM,
     * writes into encrypted history.enc, and triggers notification + live UI refresh.
     */
    private static boolean verifyEdSigStatic(String edPubB64, String data, String sigB64) {
        try {
            if (edPubB64 == null || edPubB64.isEmpty() || sigB64 == null || sigB64.isEmpty()) return false;
            PublicKey pub = KeyFactory.getInstance("Ed25519", BC)
                    .generatePublic(new X509EncodedKeySpec(Base64.decode(edPubB64, Base64.DEFAULT)));
            Signature sig = Signature.getInstance("Ed25519", BC);
            sig.initVerify(pub);
            sig.update(data.getBytes(StandardCharsets.UTF_8));
            return sig.verify(Base64.decode(sigB64, Base64.DEFAULT));
        } catch (Exception e) {
            return false;
        }
    }

    private static void recomputeGovNative(JSONObject g) {
        try {
            String owner = g.optString("owner", "").toLowerCase();
            JSONObject members = g.optJSONObject("members");
            if (owner.isEmpty() && members != null && members.length() > 0) {
                owner = members.keys().next().toLowerCase();
                g.put("owner", owner);
            }
            JSONObject ops = new JSONObject();
            if (!owner.isEmpty()) ops.put(owner, true);
            JSONObject banned = new JSONObject();

            JSONArray adminOps = g.optJSONArray("adminOps");
            if (adminOps != null) {
                List<JSONObject> list = new ArrayList<>();
                for (int i = 0; i < adminOps.length(); i++) {
                    JSONObject op = adminOps.optJSONObject(i);
                    if (op != null) list.add(op);
                }
                Collections.sort(list, (a, b) -> {
                    int cmp = Long.compare(a.optLong("ts", 0), b.optLong("ts", 0));
                    if (cmp != 0) return cmp;
                    return a.optString("id", "").compareTo(b.optString("id", ""));
                });
                String gid = g.optString("id", "");
                for (JSONObject op : list) {
                    String actor = op.optString("actor", "").toLowerCase();
                    String target = op.optString("target", "").toLowerCase();
                    String action = op.optString("action", "");
                    String opId = op.optString("id", "");
                    long ts = op.optLong("ts", 0);
                    String sigB64 = op.optString("sig", "");

                    String actorPub = "";
                    if (actor.equals(owner) && !g.optString("ownerPub", "").isEmpty()) {
                        actorPub = g.optString("ownerPub", "");
                    } else if (members != null) {
                        actorPub = members.optString(actor, "");
                    }
                    String canonical = "OP|" + opId + "|" + gid + "|" + action + "|" + target + "|" + actor + "|" + ts;
                    if (!verifyEdSigStatic(actorPub, canonical, sigB64)) continue;

                    if (!ops.optBoolean(actor, false) || banned.has(actor)) continue;
                    if (target.isEmpty() || target.equals(owner)) continue;

                    if ("op_add".equals(action)) {
                        if (!banned.has(target)) ops.put(target, true);
                    } else if ("op_rem".equals(action)) {
                        if (actor.equals(owner) || actor.equals(target)) ops.remove(target);
                    } else if ("ban".equals(action)) {
                        if (ops.optBoolean(target, false) && !actor.equals(owner)) continue;
                        JSONObject bInfo = new JSONObject();
                        bInfo.put("by", actor);
                        bInfo.put("ts", ts);
                        banned.put(target, bInfo);
                        ops.remove(target);
                    } else if ("unban".equals(action)) {
                        banned.remove(target);
                    }
                }
            }
            g.put("operators", ops);
            g.put("banned", banned);
        } catch (Exception ignored) {
        }
    }

    /**
     * Static native unsealer called by QMeshBgService & pollSealedInboxNative (works with ZERO WebView open!).
     * Verifies Ed25519 pin (or joinCode for brand-new group_join), decapsulates ML-KEM-768 + Ephemeral X25519,
     * decrypts AES-256-GCM, updates encrypted history.enc / groups.enc, and triggers notification + live UI refresh.
     */
    public static synchronized boolean handleNativeSealedDrop(Context ctx, String envB64) {
        try {
            VaultManager vm = new VaultManager(ctx);
            String idRaw = vm.readString(IDENTITY_FILE);
            String pinsRaw = vm.readString(PINS_FILE);
            if (idRaw == null) return false;

            JSONObject idJson = new JSONObject(idRaw);
            JSONObject pins = (pinsRaw != null) ? new JSONObject(pinsRaw) : new JSONObject();

            String envStr = new String(Base64.decode(envB64, Base64.DEFAULT), StandardCharsets.UTF_8);
            JSONObject env = new JSONObject(envStr);
            String bodyStr = env.getString("body");
            String sigB64 = env.getString("sig");
            JSONObject body = new JSONObject(bodyStr);
            String sender = body.getString("from").toLowerCase();
            String bodyEdPub = body.optString("edPub", "");
            long envTs = body.optLong("ts", 0);
            if (envTs <= 0 || Math.abs(System.currentTimeMillis() - envTs) > 24L * 60L * 60L * 1000L) {
                return false; // Reject missing or stale (>24h) sealed envelopes
            }

            // 1. Verify Ed25519 signature: strict pin for all known peers; allow unpinned ONLY for joinCode-verified group_join
            String pinnedEdPub = pins.optString(sender, "");
            boolean isUnpinnedJoinCandidate = false;
            String verifyPub = pinnedEdPub;
            if (verifyPub.isEmpty()) {
                if (bodyEdPub.isEmpty()) return false;
                verifyPub = bodyEdPub;
                isUnpinnedJoinCandidate = true;
            } else if (!bodyEdPub.isEmpty() && !pinnedEdPub.equals(bodyEdPub)) {
                return false; // MITM key mismatch!
            }
            if (!verifyEdSigStatic(verifyPub, bodyStr, sigB64)) return false;

            // 2. Decapsulate ML-KEM-768
            java.security.PrivateKey myKemPriv = KeyFactory.getInstance("ML-KEM", BC)
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.decode(idJson.getString("kem_priv"), Base64.DEFAULT)));
            KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", BC);
            kg.init(new KEMExtractSpec(myKemPriv, Base64.decode(body.getString("kemCt"), Base64.DEFAULT), "AES", 256));
            byte[] pqSecret = kg.generateKey().getEncoded();

            // 3. Ephemeral X25519 ECDH
            java.security.PrivateKey myXPriv = KeyFactory.getInstance("X25519", BC)
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.decode(idJson.getString("x_priv"), Base64.DEFAULT)));
            PublicKey ephXPub = KeyFactory.getInstance("X25519", BC)
                    .generatePublic(new X509EncodedKeySpec(Base64.decode(body.getString("ephX"), Base64.DEFAULT)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
            ka.init(myXPriv);
            ka.doPhase(ephXPub, true);
            byte[] classicalSecret = ka.generateSecret();

            // 4. HKDF-SHA256 + AES-256-GCM decrypt
            byte[] ikm = new byte[pqSecret.length + classicalSecret.length];
            System.arraycopy(pqSecret, 0, ikm, 0, pqSecret.length);
            System.arraycopy(classicalSecret, 0, ikm, pqSecret.length, classicalSecret.length);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update("QMESH-SEALED-V45".getBytes(StandardCharsets.UTF_8));
            mac.update((byte) 0x01);
            byte[] key = mac.doFinal();
            Arrays.fill(pqSecret, (byte) 0);
            Arrays.fill(classicalSecret, (byte) 0);
            Arrays.fill(ikm, (byte) 0);
            Arrays.fill(prk, (byte) 0);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, Base64.decode(body.getString("iv"), Base64.DEFAULT)));
            byte[] pt = cipher.doFinal(Base64.decode(body.getString("ct"), Base64.DEFAULT));
            Arrays.fill(key, (byte) 0);

            JSONObject inner = new JSONObject(new String(pt, StandardCharsets.UTF_8));
            String kind = inner.optString("kind", "");

            // Block any unpinned packet EXCEPT joinCode-authenticated group_join
            if (isUnpinnedJoinCandidate && !"group_join".equals(kind)) {
                return false;
            }

            if ("group_join".equals(kind)) {
                String gid = inner.optString("groupId", "");
                String joinCode = inner.optString("joinCode", "");
                String jHandle = inner.optString("handle", "").toLowerCase();
                String jEdPub = inner.optString("edPub", "");
                String jKemPub = inner.optString("kemPub", "");
                String jXPub = inner.optString("xPub", "");
                long jTs = inner.optLong("ts", 0);
                String jSig = inner.optString("sig", "");

                if (gid.isEmpty() || jHandle.isEmpty() || !jHandle.equals(sender) || jEdPub.isEmpty()) return false;
                String grpsRaw = vm.readString("groups.enc");
                JSONObject grps = (grpsRaw != null) ? new JSONObject(grpsRaw) : new JSONObject();
                JSONObject g = grps.optJSONObject(gid);
                if (g == null) return false;

                recomputeGovNative(g);
                JSONObject banned = g.optJSONObject("banned");
                if (banned != null && banned.has(jHandle)) return false; // Banned user cannot rejoin!

                String expectedCode = g.optString("joinCode", "");
                if (expectedCode.isEmpty() || joinCode.isEmpty()) return false;
                if (!MessageDigest.isEqual(
                        expectedCode.getBytes(StandardCharsets.UTF_8),
                        joinCode.getBytes(StandardCharsets.UTF_8))) return false;

                String canonical = "JOIN|" + gid + "|" + jHandle + "|" + jTs;
                if (!verifyEdSigStatic(jEdPub, canonical, jSig)) return false;

                JSONObject members = g.optJSONObject("members");
                if (members == null) { members = new JSONObject(); g.put("members", members); }
                if (!members.has(jHandle)) {
                    members.put(jHandle, jEdPub);
                    if (!pins.has(jHandle)) {
                        pins.put(jHandle, jEdPub);
                        vm.writeString(PINS_FILE, pins.toString());
                    }
                    if (!jKemPub.isEmpty() && !jXPub.isEmpty()) {
                        String pkRaw = vm.readString(PEER_KEYS_FILE);
                        JSONObject pk = (pkRaw != null) ? new JSONObject(pkRaw) : new JSONObject();
                        JSONObject b = new JSONObject();
                        b.put("kemPub", jKemPub);
                        b.put("xPub", jXPub);
                        b.put("edPub", jEdPub);
                        pk.put(jHandle, b);
                        vm.writeString(PEER_KEYS_FILE, pk.toString());
                    }
                    vm.writeString("groups.enc", grps.toString());
                    MainActivity.notifyVaultChanged();
                    return true;
                }
                return false;
            }

            if ("group_ev".equals(kind)) {
                String gid = inner.optString("groupId", "");
                JSONObject evObj = inner.optJSONObject("ev");
                if (!gid.isEmpty() && evObj != null) {
                    String grpsRaw = vm.readString("groups.enc");
                    JSONObject grps = (grpsRaw != null) ? new JSONObject(grpsRaw) : new JSONObject();
                    JSONObject g = grps.optJSONObject(gid);
                    if (g != null) {
                        recomputeGovNative(g);
                        String author = evObj.optString("author", "").toLowerCase();
                        JSONObject banned = g.optJSONObject("banned");
                        if (banned != null && banned.has(author)) return false; // Drop banned author's msg!

                        JSONArray evs = g.optJSONArray("events");
                        if (evs == null) { evs = new JSONArray(); g.put("events", evs); }
                        String evId = evObj.optString("id", "");
                        boolean exists = false;
                        for (int i = 0; i < evs.length(); i++) {
                            if (evId.equals(evs.getJSONObject(i).optString("id", ""))) { exists = true; break; }
                        }
                        JSONObject tombs = g.optJSONObject("tombstones");
                        boolean isTomb = (tombs != null && tombs.has(evId));
                        if (!exists && !isTomb) {
                            JSONObject members = g.optJSONObject("members");
                            String authorPubB64 = (members != null) ? members.optString(author, "") : "";
                            if (authorPubB64.isEmpty() && author.equals(sender)) authorPubB64 = verifyPub;
                            String canonical = evId + "|" + gid + "|" + author + "|" + evObj.optLong("ts", 0) + "|" + evObj.optString("text", "");
                            if (verifyEdSigStatic(authorPubB64, canonical, evObj.optString("sig", ""))) {
                                String dUrl = evObj.optString("dataUrl", "");
                                if (!dUrl.isEmpty()) {
                                    String safeId = evId.replaceAll("[^a-zA-Z0-9_-]", "");
                                    vm.writeString("media_" + safeId + ".enc", dUrl);
                                    evObj.remove("dataUrl");
                                    evObj.put("mediaRef", safeId);
                                }
                                evs.put(evObj);
                                g.put("unread", g.optInt("unread", 0) + 1);
                                vm.writeString("groups.enc", grps.toString());
                                if (!MainActivity.isCurrentlyForeground()) {
                                    NotifHelper.notifyIncoming(ctx, g.optString("name", "Quantum Chats"), "New encrypted group message");
                                }
                                MainActivity.notifyVaultChanged();
                                return true;
                            }
                        }
                    }
                }
                return false;
            }

            if ("group_file".equals(kind)) {
                String gid = inner.optString("groupId", "");
                JSONObject evObj = inner.optJSONObject("ev");
                if (!gid.isEmpty() && evObj != null) {
                    String grpsRaw = vm.readString("groups.enc");
                    JSONObject grps = (grpsRaw != null) ? new JSONObject(grpsRaw) : new JSONObject();
                    JSONObject g = grps.optJSONObject(gid);
                    if (g != null) {
                        recomputeGovNative(g);
                        String author = evObj.optString("author", "").toLowerCase();
                        JSONObject banned = g.optJSONObject("banned");
                        if (banned != null && banned.has(author)) return false;

                        JSONArray evs = g.optJSONArray("events");
                        if (evs == null) { evs = new JSONArray(); g.put("events", evs); }
                        String evId = evObj.optString("id", "");
                        boolean exists = false;
                        for (int i = 0; i < evs.length(); i++) {
                            if (evId.equals(evs.getJSONObject(i).optString("id", ""))) { exists = true; break; }
                        }
                        JSONObject tombs = g.optJSONObject("tombstones");
                        boolean isTomb = (tombs != null && tombs.has(evId));
                        if (!exists && !isTomb) {
                            JSONObject members = g.optJSONObject("members");
                            String authorPubB64 = (members != null) ? members.optString(author, "") : "";
                            if (authorPubB64.isEmpty() && author.equals(sender)) authorPubB64 = verifyPub;
                            String canonical = "F|" + evId + "|" + gid + "|" + author + "|" + evObj.optLong("ts", 0) + "|" + evObj.optString("name", "") + "|" + evObj.optLong("size", 0);
                            if (verifyEdSigStatic(authorPubB64, canonical, evObj.optString("sig", ""))) {
                                evs.put(evObj);
                                g.put("unread", g.optInt("unread", 0) + 1);
                                vm.writeString("groups.enc", grps.toString());
                                if (!MainActivity.isCurrentlyForeground()) {
                                    NotifHelper.notifyIncoming(ctx, g.optString("name", "Quantum Chats"), "New encrypted group file");
                                }
                                MainActivity.notifyVaultChanged();
                                return true;
                            }
                        }
                    }
                }
                return false;
            }

            if ("group_tomb".equals(kind)) {
                String gid = inner.optString("groupId", "");
                JSONObject tb = inner.optJSONObject("tomb");
                if (!gid.isEmpty() && tb != null) {
                    String grpsRaw = vm.readString("groups.enc");
                    JSONObject grps = (grpsRaw != null) ? new JSONObject(grpsRaw) : new JSONObject();
                    JSONObject g = grps.optJSONObject(gid);
                    if (g != null) {
                        recomputeGovNative(g);
                        String tbId = tb.optString("id", "");
                        String tbActor = tb.optString("author", "").toLowerCase();
                        long tbTs = tb.optLong("ts", 0);
                        String tbSig = tb.optString("sig", "");

                        JSONObject members = g.optJSONObject("members");
                        String actorPub = tbActor.equals(g.optString("owner", "").toLowerCase()) && !g.optString("ownerPub", "").isEmpty()
                                ? g.optString("ownerPub", "")
                                : (members != null ? members.optString(tbActor, "") : "");
                        if (actorPub.isEmpty() && tbActor.equals(sender)) actorPub = verifyPub;

                        String canonical = "DEL|" + tbId + "|" + gid + "|" + tbActor + "|" + tbTs;
                        if (!verifyEdSigStatic(actorPub, canonical, tbSig)) return false;

                        JSONObject ops = g.optJSONObject("operators");
                        JSONObject banned = g.optJSONObject("banned");
                        boolean isOp = (ops != null && ops.optBoolean(tbActor, false)) && (banned == null || !banned.has(tbActor));

                        JSONArray evs = g.optJSONArray("events");
                        String origAuthor = "";
                        if (evs != null) {
                            for (int i = 0; i < evs.length(); i++) {
                                JSONObject eo = evs.getJSONObject(i);
                                if (tbId.equals(eo.optString("id", ""))) {
                                    origAuthor = eo.optString("author", "").toLowerCase();
                                    break;
                                }
                            }
                        }
                        // Allow if verified Operator OR original author
                        if (!isOp && !origAuthor.isEmpty() && !origAuthor.equals(tbActor)) return false;

                        JSONObject tombs = g.optJSONObject("tombstones");
                        if (tombs == null) { tombs = new JSONObject(); g.put("tombstones", tombs); }
                        if (!tombs.has(tbId)) {
                            tombs.put(tbId, tb);
                            if (evs != null) {
                                JSONArray filtered = new JSONArray();
                                for (int i = 0; i < evs.length(); i++) {
                                    if (!tbId.equals(evs.getJSONObject(i).optString("id", ""))) {
                                        filtered.put(evs.getJSONObject(i));
                                    }
                                }
                                g.put("events", filtered);
                            }
                            vm.writeString("groups.enc", grps.toString());
                            MainActivity.notifyVaultChanged();
                            return true;
                        }
                    }
                }
                return false;
            }

            if ("group_admin".equals(kind)) {
                String gid = inner.optString("groupId", "");
                JSONObject op = inner.optJSONObject("op");
                if (!gid.isEmpty() && op != null) {
                    String grpsRaw = vm.readString("groups.enc");
                    JSONObject grps = (grpsRaw != null) ? new JSONObject(grpsRaw) : new JSONObject();
                    JSONObject g = grps.optJSONObject(gid);
                    if (g != null) {
                        String opId = op.optString("id", "");
                        String actor = op.optString("actor", "").toLowerCase();
                        String target = op.optString("target", "").toLowerCase();
                        String action = op.optString("action", "");
                        long ts = op.optLong("ts", 0);
                        String opSig = op.optString("sig", "");

                        JSONObject members = g.optJSONObject("members");
                        String actorPub = actor.equals(g.optString("owner", "").toLowerCase()) && !g.optString("ownerPub", "").isEmpty()
                                ? g.optString("ownerPub", "")
                                : (members != null ? members.optString(actor, "") : "");
                        if (actorPub.isEmpty() && actor.equals(sender)) actorPub = verifyPub;

                        String canonical = "OP|" + opId + "|" + gid + "|" + action + "|" + target + "|" + actor + "|" + ts;
                        if (!verifyEdSigStatic(actorPub, canonical, opSig)) return false;

                        JSONArray adminOps = g.optJSONArray("adminOps");
                        if (adminOps == null) { adminOps = new JSONArray(); g.put("adminOps", adminOps); }
                        boolean exists = false;
                        for (int i = 0; i < adminOps.length(); i++) {
                            if (opId.equals(adminOps.getJSONObject(i).optString("id", ""))) { exists = true; break; }
                        }
                        if (!exists) {
                            adminOps.put(op);
                            recomputeGovNative(g);
                            vm.writeString("groups.enc", grps.toString());
                            MainActivity.notifyVaultChanged();
                            return true;
                        }
                    }
                }
                return false;
            }

            // 5. Direct messages ("text" / "del_msg") -> encrypted history.enc
            String histRaw = vm.readString("history.enc");
            JSONObject hist = (histRaw != null) ? new JSONObject(histRaw) : new JSONObject();
            JSONObject thread = hist.optJSONObject(sender);
            if (thread == null) {
                thread = new JSONObject();
                thread.put("lastTs", System.currentTimeMillis());
                thread.put("lastPreview", "");
                thread.put("unread", 0);
                thread.put("messages", new JSONArray());
                hist.put(sender, thread);
            }
            JSONArray msgs = thread.optJSONArray("messages");
            if (msgs == null) { msgs = new JSONArray(); thread.put("messages", msgs); }

            boolean changed = false;
            if ("text".equals(kind)) {
                String mid = inner.optString("id", "");
                boolean exists = false;
                for (int i = 0; i < msgs.length(); i++) {
                    if (mid.equals(msgs.getJSONObject(i).optString("id", ""))) { exists = true; break; }
                }
                if (!exists) {
                    JSONObject m = new JSONObject();
                    m.put("id", mid);
                    m.put("side", "peer");
                    m.put("kind", "text");
                    m.put("text", inner.optString("text", ""));
                    m.put("ts", inner.optLong("ts", System.currentTimeMillis()));
                    msgs.put(m);
                    thread.put("lastTs", m.getLong("ts"));
                    thread.put("lastPreview", m.getString("text"));
                    thread.put("unread", thread.optInt("unread", 0) + 1);
                    changed = true;
                    if (!MainActivity.isCurrentlyForeground()) {
                        NotifHelper.notifyIncoming(ctx, "Quantum Chats · " + sender, "New encrypted message");
                    }
                }
            } else if ("del_msg".equals(kind)) {
                String delId = inner.optString("id", "");
                JSONArray filtered = new JSONArray();
                for (int i = 0; i < msgs.length(); i++) {
                    JSONObject mo = msgs.getJSONObject(i);
                    if (!delId.equals(mo.optString("id", ""))) filtered.put(mo);
                    else changed = true;
                }
                if (changed) {
                    thread.put("messages", filtered);
                    if (filtered.length() > 0) {
                        JSONObject last = filtered.getJSONObject(filtered.length() - 1);
                        thread.put("lastPreview", "file".equals(last.optString("kind")) ? ("📎 " + last.optString("name")) : last.optString("text", ""));
                    } else {
                        thread.put("lastPreview", "Message deleted");
                    }
                }
            }

            if (changed) {
                vm.writeString("history.enc", hist.toString());
                MainActivity.notifyVaultChanged();
            }
            return changed;
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String getIdentity() {
        try {
            byte[] edPubBytes = ed25519KeyPair.getPublic().getEncoded();
            byte[] kemPubBytes = mlkemKeyPair.getPublic().getEncoded();
            byte[] xPubBytes = x25519KeyPair.getPublic().getEncoded();

            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(edPubBytes);
            sha.update(kemPubBytes);
            byte[] hash = sha.digest();
            String fp = String.format("%02x%02x", hash[0], hash[1]);
            String handle = username.isEmpty() ? "" : (username + "#" + fp);

            if (!handle.isEmpty()) {
                vault.writeString(WAKE_FILE, wakeTopicFor(handle));
                QMeshFcmService.ensureRegisteredAsync(activity.getApplicationContext());
            }
            String invite = handle.isEmpty() ? "" : ("qmesh://" + handle + "/" + b64e(edPubBytes));

            JSONObject obj = new JSONObject();
            obj.put("username", username);
            obj.put("fingerprint", fp);
            obj.put("handle", handle);
            obj.put("inviteToken", invite);
            obj.put("edPub", b64e(edPubBytes));
            obj.put("kemPub", b64e(kemPubBytes));
            obj.put("xPub", b64e(xPubBytes));
            return obj.toString();
        } catch (Exception e) {
            return "{\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String setUsername(String rawName) {
        try {
            String clean = rawName.trim().toLowerCase().replaceAll("[^a-z0-9._-]", "");
            if (clean.length() < 2) clean = "user";
            if (clean.length() > 20) clean = clean.substring(0, 20);
            this.username = clean;
            persistIdentity();
            return getIdentity();
        } catch (Exception e) {
            return "{\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String hashedTopicFor(String handle) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] h = sha.digest(("QMESH-V3-TOPIC:" + handle.trim().toLowerCase()).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder("qmesh/v3/");
            for (int i = 0; i < 16; i++) sb.append(String.format("%02x", h[i]));
            return sb.toString();
        } catch (Exception e) {
            return "qmesh/v3/err";
        }
    }

    @JavascriptInterface
    public String wakeTopicFor(String handle) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] h = sha.digest(("QMESH-WAKE-V35:" + handle.trim().toLowerCase()).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder("qm_");
            for (int i = 0; i < 12; i++) sb.append(String.format("%02x", h[i]));
            return sb.toString();
        } catch (Exception e) {
            return "qm_err";
        }
    }

    @JavascriptInterface
    public String importInviteToken(String token) {
        try {
            String t = token.trim();
            if (!t.startsWith("qmesh://")) return "{\"ok\":false,\"error\":\"Invalid invite format\"}";
            String body = t.substring("qmesh://".length());
            int slash = body.indexOf('/');
            if (slash <= 0) return "{\"ok\":false,\"error\":\"Missing key\"}";
            String peerHandle = body.substring(0, slash).toLowerCase();
            String edPub = body.substring(slash + 1);
            KeyFactory.getInstance("Ed25519", BC).generatePublic(new X509EncodedKeySpec(b64d(edPub)));
            pinnedKeys.put(peerHandle, edPub);
            savePins();
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("handle", peerHandle);
            return out.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"Corrupt invite token\"}";
        }
    }

    @JavascriptInterface
    public void pinPeerKey(String peerHandle, String edPub) {
        try {
            if (peerHandle == null || edPub == null || edPub.isEmpty()) return;
            KeyFactory.getInstance("Ed25519", BC).generatePublic(new X509EncodedKeySpec(b64d(edPub)));
            if (!pinnedKeys.has(peerHandle.toLowerCase())) {
                pinnedKeys.put(peerHandle.toLowerCase(), edPub);
                savePins();
            }
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public String getPeerEdPub(String peerHandle) {
        if (peerHandle == null) return "";
        return pinnedKeys.optString(peerHandle.toLowerCase(), "");
    }

    @JavascriptInterface
    public String signPayload(String data) {
        try {
            Signature sig = Signature.getInstance("Ed25519", BC);
            sig.initSign(ed25519KeyPair.getPrivate());
            sig.update(data.getBytes(StandardCharsets.UTF_8));
            return b64e(sig.sign());
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public boolean verifyRawSig(String edPubB64, String data, String sigB64) {
        try {
            PublicKey pub = KeyFactory.getInstance("Ed25519", BC)
                    .generatePublic(new X509EncodedKeySpec(b64d(edPubB64)));
            Signature sig = Signature.getInstance("Ed25519", BC);
            sig.initVerify(pub);
            sig.update(data.getBytes(StandardCharsets.UTF_8));
            return sig.verify(b64d(sigB64));
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String verifyAndPinPeer(String peerHandle, String peerEdPubB64, String data, String sigB64, long ts) {
        try {
            if (Math.abs(System.currentTimeMillis() - ts) > 60000L) {
                return "{\"ok\":false,\"reason\":\"STALE_OR_REPLAYED_OFFER\"}";
            }
            if (!verifyRawSig(peerEdPubB64, data, sigB64)) {
                return "{\"ok\":false,\"reason\":\"INVALID_SIGNATURE\"}";
            }
            String peerKey = peerHandle != null ? peerHandle.toLowerCase() : "";
            String existingPin = pinnedKeys.optString(peerKey, "");
            if (!existingPin.isEmpty() && !existingPin.equals(peerEdPubB64)) {
                return "{\"ok\":false,\"reason\":\"MITM_KEY_CHANGED\"}";
            }
            if (existingPin.isEmpty() && !peerKey.isEmpty()) {
                pinnedKeys.put(peerKey, peerEdPubB64);
                savePins();
            }
            String safetyNum = computeSafetyNumber(b64e(ed25519KeyPair.getPublic().getEncoded()), peerEdPubB64);
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("safetyNumber", safetyNum);
            return out.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"reason\":\"VERIFY_ERROR\"}";
        }
    }

    @JavascriptInterface
    public void resetPeerPin(String peerHandle) {
        if (peerHandle == null) return;
        pinnedKeys.remove(peerHandle.toLowerCase());
        savePins();
    }

    @JavascriptInterface
    public String getSafetyNumber(String peerHandle) {
        RatchetSession s = sessions.get(peerHandle);
        if (s != null && s.safetyNumber != null) return s.safetyNumber;
        String pin = peerHandle != null ? pinnedKeys.optString(peerHandle.toLowerCase(), "") : "";
        if (pin.isEmpty()) return "Not verified yet";
        try {
            return computeSafetyNumber(b64e(ed25519KeyPair.getPublic().getEncoded()), pin);
        } catch (Exception e) {
            return "Unavailable";
        }
    }

    private String computeSafetyNumber(String edPubA, String edPubB) throws Exception {
        String first = edPubA.compareTo(edPubB) <= 0 ? edPubA : edPubB;
        String second = edPubA.compareTo(edPubB) <= 0 ? edPubB : edPubA;
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] h = sha.digest(("QMESH-SAFETY-V3:" + first + ":" + second).getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            sb.append((h[i] & 0xFF) % 10);
            if (i == 3 || i == 7) sb.append(" ");
        }
        return sb.toString();
    }

    /* ================= NATIVE SAVE TO DEVICE (MediaStore — Zero Storage Perms on API 29+) ================= */
    @JavascriptInterface
    public String openFileStream(String streamId, String filename, String mime) {
        try {
            if (streamId == null || streamId.isEmpty()) return "{\"ok\":false,\"error\":\"Invalid streamId\"}";
            String safeName = (filename == null || filename.trim().isEmpty())
                    ? ("qchat_" + System.currentTimeMillis())
                    : filename.replaceAll("[^a-zA-Z0-9._ -]", "_");
            String safeMime = (mime == null || mime.trim().isEmpty()) ? "application/octet-stream" : mime;
            boolean isImage = safeMime.startsWith("image/");
            boolean isVideo = safeMime.startsWith("video/");
            OutputStream os;
            String destPath;
            String uriStr = "";
            if (Build.VERSION.SDK_INT >= 29) {
                ContentResolver resolver = activity.getContentResolver();
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName);
                values.put(MediaStore.MediaColumns.MIME_TYPE, safeMime);
                Uri collection;
                if (isImage) {
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/QuantumChats");
                    collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI;
                    destPath = "Pictures/QuantumChats/" + safeName;
                } else if (isVideo) {
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_MOVIES + "/QuantumChats");
                    collection = MediaStore.Video.Media.EXTERNAL_CONTENT_URI;
                    destPath = "Movies/QuantumChats/" + safeName;
                } else {
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/QuantumChats");
                    collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
                    destPath = "Download/QuantumChats/" + safeName;
                }
                Uri itemUri = resolver.insert(collection, values);
                if (itemUri == null) return "{\"ok\":false,\"error\":\"MediaStore insert failed\"}";
                uriStr = itemUri.toString();
                os = resolver.openOutputStream(itemUri);
                if (os == null) return "{\"ok\":false,\"error\":\"Cannot open output stream\"}";
            } else {
                File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "QuantumChats");
                if (!dir.exists()) dir.mkdirs();
                File out = new File(dir, safeName);
                os = new FileOutputStream(out);
                destPath = "Download/QuantumChats/" + safeName;
                uriStr = Uri.fromFile(out).toString();
            }
            StreamSink sink = new StreamSink();
            sink.os = os;
            sink.path = destPath;
            sink.uriStr = uriStr;
            openStreams.put(streamId, sink);
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("path", destPath);
            res.put("uri", uriStr);
            return res.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public boolean writeFileStreamChunk(String streamId, String b64Chunk) {
        try {
            StreamSink sink = openStreams.get(streamId);
            if (sink == null || sink.os == null) return false;
            byte[] bytes = Base64.decode(b64Chunk, Base64.DEFAULT);
            sink.os.write(bytes);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String closeFileStream(String streamId) {
        try {
            StreamSink sink = openStreams.remove(streamId);
            if (sink == null) return "{\"ok\":false,\"error\":\"No open stream\"}";
            if (sink.os != null) {
                sink.os.flush();
                sink.os.close();
            }
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("path", sink.path);
            res.put("uri", sink.uriStr != null ? sink.uriStr : "");
            return res.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public void abortFileStream(String streamId) {
        try {
            StreamSink sink = openStreams.remove(streamId);
            if (sink != null && sink.os != null) sink.os.close();
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public boolean openSavedUri(String uriStr, String mime) {
        try {
            if (uriStr == null || uriStr.isEmpty()) return false;
            Uri uri = Uri.parse(uriStr);
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(uri, (mime != null && !mime.isEmpty()) ? mime : "*/*");
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(Intent.createChooser(i, "Open with"));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String saveFileToDevice(String filename, String mime, String dataUrlOrB64) {
        try {
            String safeName = (filename == null || filename.trim().isEmpty())
                    ? ("qmesh_" + System.currentTimeMillis())
                    : filename.replaceAll("[^a-zA-Z0-9._ -]", "_");
            String safeMime = (mime == null || mime.trim().isEmpty()) ? "application/octet-stream" : mime;
            String b64 = dataUrlOrB64;
            int comma = b64.indexOf(',');
            if (comma >= 0) b64 = b64.substring(comma + 1);
            byte[] bytes = Base64.decode(b64, Base64.DEFAULT);

            boolean isImage = safeMime.startsWith("image/");
            if (Build.VERSION.SDK_INT >= 29) {
                ContentResolver resolver = activity.getContentResolver();
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName);
                values.put(MediaStore.MediaColumns.MIME_TYPE, safeMime);
                Uri collection;
                String destLabel;
                if (isImage) {
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/QMesh");
                    collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI;
                    destLabel = "Pictures/QMesh";
                } else {
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/QMesh");
                    collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
                    destLabel = "Download/QMesh";
                }
                Uri itemUri = resolver.insert(collection, values);
                if (itemUri == null) return "{\"ok\":false,\"error\":\"MediaStore insert failed\"}";
                try (OutputStream os = resolver.openOutputStream(itemUri)) {
                    if (os == null) return "{\"ok\":false,\"error\":\"Cannot open output stream\"}";
                    os.write(bytes);
                    os.flush();
                }
                return "{\"ok\":true,\"path\":\"" + destLabel + "/" + safeName + "\"}";
            } else {
                File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "QMesh");
                if (!dir.exists()) dir.mkdirs();
                File out = new File(dir, safeName);
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(bytes);
                    fos.flush();
                }
                return "{\"ok\":true,\"path\":\"Download/QMesh/" + safeName + "\"}";
            }
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    /* ================= HYBRID PQC + EPHEMERAL DH RATCHET ================= */
    @JavascriptInterface
    public String initiateHybridHandshake(String peerId, String peerKemPubB64, String peerXPubB64, String peerEdPubB64) {
        try {
            KeyFactory kemKf = KeyFactory.getInstance("ML-KEM", BC);
            PublicKey peerKemPub = kemKf.generatePublic(new X509EncodedKeySpec(b64d(peerKemPubB64)));
            KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", BC);
            kg.init(new KEMGenerateSpec(peerKemPub, "AES", 256), RNG);
            SecretKeyWithEncapsulation kemResult = (SecretKeyWithEncapsulation) kg.generateKey();
            byte[] pqSecret = kemResult.getEncoded();
            byte[] kemCiphertext = kemResult.getEncapsulation();

            KeyFactory xKf = KeyFactory.getInstance("X25519", BC);
            PublicKey peerXPub = xKf.generatePublic(new X509EncodedKeySpec(b64d(peerXPubB64)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
            ka.init(x25519KeyPair.getPrivate());
            ka.doPhase(peerXPub, true);
            byte[] classicalSecret = ka.generateSecret();

            byte[] masterKey = hkdfSha256(pqSecret, classicalSecret, "QMESH-HYBRID-PQC-V35");
            Arrays.fill(pqSecret, (byte) 0);
            Arrays.fill(classicalSecret, (byte) 0);

            RatchetSession rs = new RatchetSession();
            rs.sendChain = hmacSha256(masterKey, "CHAIN-R2I");
            rs.recvChain = hmacSha256(masterKey, "CHAIN-I2R");
            rs.safetyNumber = computeSafetyNumber(b64e(ed25519KeyPair.getPublic().getEncoded()), peerEdPubB64);
            Arrays.fill(masterKey, (byte) 0);
            sessions.put(peerId, rs);

            JSONObject out = new JSONObject();
            out.put("kemCt", b64e(kemCiphertext));
            out.put("xPub", b64e(x25519KeyPair.getPublic().getEncoded()));
            out.put("ok", true);
            return out.toString();
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String completeHybridHandshake(String peerId, String kemCtB64, String peerXPubB64, String peerEdPubB64) {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("ML-KEM", BC);
            kg.init(new KEMExtractSpec(mlkemKeyPair.getPrivate(), b64d(kemCtB64), "AES", 256));
            byte[] pqSecret = kg.generateKey().getEncoded();

            KeyFactory xKf = KeyFactory.getInstance("X25519", BC);
            PublicKey peerXPub = xKf.generatePublic(new X509EncodedKeySpec(b64d(peerXPubB64)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
            ka.init(x25519KeyPair.getPrivate());
            ka.doPhase(peerXPub, true);
            byte[] classicalSecret = ka.generateSecret();

            byte[] masterKey = hkdfSha256(pqSecret, classicalSecret, "QMESH-HYBRID-PQC-V35");
            Arrays.fill(pqSecret, (byte) 0);
            Arrays.fill(classicalSecret, (byte) 0);

            RatchetSession rs = new RatchetSession();
            rs.sendChain = hmacSha256(masterKey, "CHAIN-I2R");
            rs.recvChain = hmacSha256(masterKey, "CHAIN-R2I");
            rs.safetyNumber = computeSafetyNumber(b64e(ed25519KeyPair.getPublic().getEncoded()), peerEdPubB64);
            Arrays.fill(masterKey, (byte) 0);
            sessions.put(peerId, rs);

            return "{\"ok\":true}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String startDhRekey(String peerId) {
        try {
            RatchetSession rs = sessions.get(peerId);
            if (rs == null) return "";
            KeyPairGenerator xKpg = KeyPairGenerator.getInstance("X25519", BC);
            rs.pendingDhKeyPair = xKpg.generateKeyPair();
            return b64e(rs.pendingDhKeyPair.getPublic().getEncoded());
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public String respondDhRekey(String peerId, String peerEphPubB64) {
        try {
            RatchetSession rs = sessions.get(peerId);
            if (rs == null) return "";
            synchronized (rs) {
                KeyPairGenerator xKpg = KeyPairGenerator.getInstance("X25519", BC);
                KeyPair myEph = xKpg.generateKeyPair();
                PublicKey peerPub = KeyFactory.getInstance("X25519", BC)
                        .generatePublic(new X509EncodedKeySpec(b64d(peerEphPubB64)));
                KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
                ka.init(myEph.getPrivate());
                ka.doPhase(peerPub, true);
                byte[] dhSecret = ka.generateSecret();

                byte[] newSend = hkdfSha256(rs.sendChain, dhSecret, "DH-RATCHET-R2I");
                byte[] newRecv = hkdfSha256(rs.recvChain, dhSecret, "DH-RATCHET-I2R");
                Arrays.fill(rs.sendChain, (byte) 0);
                Arrays.fill(rs.recvChain, (byte) 0);
                Arrays.fill(dhSecret, (byte) 0);
                rs.sendChain = newSend;
                rs.recvChain = newRecv;
                return b64e(myEph.getPublic().getEncoded());
            }
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public boolean finishDhRekey(String peerId, String peerEphPubB64) {
        try {
            RatchetSession rs = sessions.get(peerId);
            if (rs == null || rs.pendingDhKeyPair == null) return false;
            synchronized (rs) {
                PublicKey peerPub = KeyFactory.getInstance("X25519", BC)
                        .generatePublic(new X509EncodedKeySpec(b64d(peerEphPubB64)));
                KeyAgreement ka = KeyAgreement.getInstance("X25519", BC);
                ka.init(rs.pendingDhKeyPair.getPrivate());
                ka.doPhase(peerPub, true);
                byte[] dhSecret = ka.generateSecret();
                rs.pendingDhKeyPair = null;

                byte[] newSend = hkdfSha256(rs.sendChain, dhSecret, "DH-RATCHET-I2R");
                byte[] newRecv = hkdfSha256(rs.recvChain, dhSecret, "DH-RATCHET-R2I");
                Arrays.fill(rs.sendChain, (byte) 0);
                Arrays.fill(rs.recvChain, (byte) 0);
                Arrays.fill(dhSecret, (byte) 0);
                rs.sendChain = newSend;
                rs.recvChain = newRecv;
                return true;
            }
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public String encryptMessage(String peerId, String plaintext) {
        try {
            RatchetSession rs = sessions.get(peerId);
            if (rs == null) return "{\"ok\":false,\"error\":\"No PQC session\"}";
            synchronized (rs) {
                long seq = rs.sendSeq++;
                byte[] msgKey = hmacSha256(rs.sendChain, "MSG:" + seq);
                byte[] nextChain = hmacSha256(rs.sendChain, "NEXT:" + seq);
                Arrays.fill(rs.sendChain, (byte) 0);
                rs.sendChain = nextChain;

                byte[] iv = new byte[12];
                RNG.nextBytes(iv);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(msgKey, "AES"), new GCMParameterSpec(128, iv));
                cipher.updateAAD(("QMESH-V35:" + seq).getBytes(StandardCharsets.UTF_8));
                byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
                Arrays.fill(msgKey, (byte) 0);

                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("seq", seq);
                out.put("iv", b64e(iv));
                out.put("ct", b64e(ct));
                return out.toString();
            }
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + e.getMessage() + "\"}";
        }
    }

    @JavascriptInterface
    public String decryptMessage(String peerId, long seq, String ivB64, String ctB64) {
        try {
            RatchetSession rs = sessions.get(peerId);
            if (rs == null) return "{\"ok\":false,\"error\":\"No PQC session\"}";
            synchronized (rs) {
                byte[] msgKey;
                boolean usedSkipped = false;
                if (rs.skippedKeys.containsKey(seq)) {
                    msgKey = rs.skippedKeys.remove(seq);
                    usedSkipped = true;
                } else {
                    if (seq < rs.recvSeq || seq - rs.recvSeq > MAX_SKIPPED_KEYS) {
                        return "{\"ok\":false,\"error\":\"REPLAY_OR_OUT_OF_ORDER\"}";
                    }
                    // Advance chain temporarily; only commit state after AES-GCM authentication succeeds
                    byte[] tempChain = Arrays.copyOf(rs.recvChain, rs.recvChain.length);
                    long tempSeq = rs.recvSeq;
                    java.util.List<java.util.Map.Entry<Long, byte[]>> pendingSkipped = new ArrayList<>();
                    while (tempSeq < seq) {
                        byte[] sk = hmacSha256(tempChain, "MSG:" + tempSeq);
                        byte[] nextC = hmacSha256(tempChain, "NEXT:" + tempSeq);
                        Arrays.fill(tempChain, (byte) 0);
                        tempChain = nextC;
                        pendingSkipped.add(new java.util.AbstractMap.SimpleEntry<>(tempSeq, sk));
                        tempSeq++;
                    }
                    msgKey = hmacSha256(tempChain, "MSG:" + seq);
                    byte[] nextChain = hmacSha256(tempChain, "NEXT:" + seq);
                    Arrays.fill(tempChain, (byte) 0);

                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(msgKey, "AES"), new GCMParameterSpec(128, b64d(ivB64)));
                    cipher.updateAAD(("QMESH-V35:" + seq).getBytes(StandardCharsets.UTF_8));
                    byte[] pt;
                    try {
                        pt = cipher.doFinal(b64d(ctB64));
                    } catch (Exception authEx) {
                        Arrays.fill(msgKey, (byte) 0);
                        Arrays.fill(nextChain, (byte) 0);
                        for (java.util.Map.Entry<Long, byte[]> e : pendingSkipped) Arrays.fill(e.getValue(), (byte) 0);
                        return "{\"ok\":false,\"error\":\"DECRYPT_OR_AUTH_FAILED\"}";
                    }
                    Arrays.fill(msgKey, (byte) 0);

                    // Commit skipped keys and new chain state only after GCM tag verified
                    for (java.util.Map.Entry<Long, byte[]> e : pendingSkipped) {
                        if (rs.skippedKeys.size() >= MAX_SKIPPED_KEYS) {
                            java.util.Iterator<Map.Entry<Long, byte[]>> it = rs.skippedKeys.entrySet().iterator();
                            if (it.hasNext()) {
                                Arrays.fill(it.next().getValue(), (byte) 0);
                                it.remove();
                            }
                        }
                        rs.skippedKeys.put(e.getKey(), e.getValue());
                    }
                    Arrays.fill(rs.recvChain, (byte) 0);
                    rs.recvChain = nextChain;
                    rs.recvSeq = seq + 1;

                    JSONObject out = new JSONObject();
                    out.put("ok", true);
                    out.put("text", new String(pt, StandardCharsets.UTF_8));
                    return out.toString();
                }

                // Decrypting with a previously skipped key
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(msgKey, "AES"), new GCMParameterSpec(128, b64d(ivB64)));
                cipher.updateAAD(("QMESH-V35:" + seq).getBytes(StandardCharsets.UTF_8));
                byte[] pt = cipher.doFinal(b64d(ctB64));
                Arrays.fill(msgKey, (byte) 0);

                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("text", new String(pt, StandardCharsets.UTF_8));
                return out.toString();
            }
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"DECRYPT_OR_AUTH_FAILED\"}";
        }
    }

    @JavascriptInterface
    public void notifyIfBackground(String title, String body) {
        if (!activity.isInForeground()) {
            NotifHelper.notifyIncoming(activity, title, body);
        }
    }

    /* ================= VAULT JSON HELPERS & SETTINGS ================= */
    @JavascriptInterface
    public void saveVaultMedia(String mediaId, String dataUrl) {
        try {
            if (mediaId == null || dataUrl == null || dataUrl.isEmpty()) return;
            String safe = mediaId.replaceAll("[^a-zA-Z0-9_-]", "");
            if (safe.isEmpty()) return;
            vault.writeString("media_" + safe + ".enc", dataUrl);
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public String loadVaultMedia(String mediaId) {
        try {
            if (mediaId == null || mediaId.isEmpty()) return "";
            String safe = mediaId.replaceAll("[^a-zA-Z0-9_-]", "");
            if (safe.isEmpty()) return "";
            String raw = vault.readString("media_" + safe + ".enc");
            return raw != null ? raw : "";
        } catch (Exception e) {
            return "";
        }
    }

    @JavascriptInterface
    public String loadVaultJson(String name) {
        String safe = name.replaceAll("[^a-zA-Z0-9_]", "");
        String raw = vault.readString(safe + ".enc");
        return raw != null ? raw : "{}";
    }

    @JavascriptInterface
    public void saveVaultJson(String name, String jsonStr) {
        try {
            String safe = name.replaceAll("[^a-zA-Z0-9_]", "");
            new JSONObject(jsonStr);
            vault.writeString(safe + ".enc", jsonStr);
        } catch (Exception ignored) {
        }
    }

    public JSONObject loadSettingsObj() {
        try {
            String raw = vault.readString(SETTINGS_FILE);
            if (raw != null) return new JSONObject(raw);
        } catch (Exception ignored) {
        }
        return new JSONObject();
    }

    public boolean isScreenshotsAllowedSync() {
        return loadSettingsObj().optBoolean("allowScreenshots", false);
    }

    public boolean isLightModeSync() {
        return "light".equals(loadSettingsObj().optString("theme", "dark"));
    }

    @JavascriptInterface
    public String getSettings() {
        try {
            JSONObject s = loadSettingsObj();
            if (!s.has("allowScreenshots")) s.put("allowScreenshots", false);
            if (!s.has("bgService")) s.put("bgService", false);
            if (!s.has("offlineRelay")) s.put("offlineRelay", true);
            if (!s.has("theme")) s.put("theme", "dark");
            if (!s.has("brokerUrl")) s.put("brokerUrl", "wss://broker.emqx.io:8084/mqtt");
            if (!s.has("relayUrl")) s.put("relayUrl", DEFAULT_RELAY_URL);
            if (!s.has("pushWake")) s.put("pushWake", true);
            if (!s.has("wakePushUrl")) s.put("wakePushUrl", DEFAULT_WAKE_PUSH_URL);
            if (!s.has("proxyEnabled")) s.put("proxyEnabled", false);
            if (!s.has("socksProxy")) s.put("socksProxy", "127.0.0.1:9050");
            if (!s.has("forceRelay")) s.put("forceRelay", false);
            if (!s.has("turnUrl")) s.put("turnUrl", "");
            if (!s.has("turnUser")) s.put("turnUser", "");
            if (!s.has("turnPass")) s.put("turnPass", "");
            return s.toString();
        } catch (Exception e) {
            return "{\"allowScreenshots\":false,\"bgService\":false,\"theme\":\"dark\",\"brokerUrl\":\"wss://broker.emqx.io:8084/mqtt\",\"relayUrl\":\"" + DEFAULT_RELAY_URL + "\",\"pushWake\":true,\"wakePushUrl\":\"" + DEFAULT_WAKE_PUSH_URL + "\"}";
        }
    }

    @JavascriptInterface
    public void saveSettings(String jsonStr) {
        try {
            JSONObject s = new JSONObject(jsonStr);
            String relay = s.optString("relayUrl", DEFAULT_RELAY_URL).trim();
            while (relay.endsWith("/")) relay = relay.substring(0, relay.length() - 1);
            if (!relay.isEmpty() && !relay.startsWith("https://")) {
                relay = DEFAULT_RELAY_URL;
            }
            s.put("relayUrl", relay.isEmpty() ? DEFAULT_RELAY_URL : relay);

            String wpu = s.optString("wakePushUrl", DEFAULT_WAKE_PUSH_URL).trim();
            while (wpu.endsWith("/")) wpu = wpu.substring(0, wpu.length() - 1);
            if (!wpu.isEmpty() && !wpu.startsWith("https://")) {
                wpu = DEFAULT_WAKE_PUSH_URL;
            }
            s.put("wakePushUrl", wpu.isEmpty() ? DEFAULT_WAKE_PUSH_URL : wpu);

            vault.writeString(SETTINGS_FILE, s.toString());
            activity.applyScreenshotPolicy(s.optBoolean("allowScreenshots", false));
            activity.applySystemBars("light".equals(s.optString("theme", "dark")));
            if (s.optBoolean("bgService", false)) {
                QMeshBgService.startIfEnabled(activity.getApplicationContext());
            } else {
                QMeshBgService.stopServiceSafe(activity.getApplicationContext());
            }
            if (s.optBoolean("pushWake", true) && s.optBoolean("offlineRelay", true)) {
                QMeshFcmService.ensureRegisteredAsync(activity.getApplicationContext());
            } else {
                QMeshFcmService.unregisterAsync(activity.getApplicationContext(), vault.readString(WAKE_FILE));
            }
        } catch (Exception ignored) {
        }
    }

    @JavascriptInterface
    public void panicWipeAndExit() {
        QMeshFcmService.unregisterAsync(activity.getApplicationContext(), vault.readString(WAKE_FILE));
        for (RatchetSession rs : sessions.values()) {
            synchronized (rs) {
                if (rs.sendChain != null) Arrays.fill(rs.sendChain, (byte) 0);
                if (rs.recvChain != null) Arrays.fill(rs.recvChain, (byte) 0);
                for (byte[] sk : rs.skippedKeys.values()) {
                    if (sk != null) Arrays.fill(sk, (byte) 0);
                }
                rs.skippedKeys.clear();
            }
        }
        sessions.clear();
        processedDrops.clear();
        dropsLoaded = false;
        vault.panicWipe();
        activity.wipeWebViewAndExit();
    }

    @JavascriptInterface
    public boolean isBackgroundActivityAllowed() {
        try {
            if (Build.VERSION.SDK_INT >= 23) {
                PowerManager pm = (PowerManager) activity.getSystemService(Context.POWER_SERVICE);
                return pm != null && pm.isIgnoringBatteryOptimizations(activity.getPackageName());
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @JavascriptInterface
    public void requestBackgroundActivity() {
        activity.runOnUiThread(() -> {
            try {
                if (Build.VERSION.SDK_INT >= 23) {
                    Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                    i.setData(Uri.parse("package:" + activity.getPackageName()));
                    activity.startActivity(i);
                }
            } catch (Exception e) {
                try {
                    Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                    i.setData(Uri.parse("package:" + activity.getPackageName()));
                    activity.startActivity(i);
                } catch (Exception ignored) {}
            }
        });
    }

    @JavascriptInterface
    public void copyText(String text) {
        ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("QMesh", text));
    }

    private byte[] hmacSha256(byte[] key, String info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(info.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] hkdfSha256(byte[] s1, byte[] s2, String info) throws Exception {
        byte[] ikm = new byte[s1.length + s2.length];
        System.arraycopy(s1, 0, ikm, 0, s1.length);
        System.arraycopy(s2, 0, ikm, s1.length, s2.length);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        Arrays.fill(ikm, (byte) 0);

        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info.getBytes(StandardCharsets.UTF_8));
        mac.update((byte) 0x01);
        byte[] okm = mac.doFinal();
        Arrays.fill(prk, (byte) 0);
        return okm;
    }

    private String b64e(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }
    private byte[] b64d(String s) { return Base64.decode(s, Base64.DEFAULT); }
}