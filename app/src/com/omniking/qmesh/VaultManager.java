package com.omniking.qmesh;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class VaultManager {
    private static final String KEY_ALIAS = "qmesh_vault_master_v3";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private final File vaultDir;
    private final SecureRandom rng = new SecureRandom();

    public VaultManager(Context context) {
        this.vaultDir = new File(context.getNoBackupFilesDir(), "qmesh_vault_v3");
        if (!vaultDir.exists()) vaultDir.mkdirs();
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return (SecretKey) ks.getKey(KEY_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private File resolveVaultFile(String filename) throws Exception {
        if (filename == null || filename.trim().isEmpty()) {
            throw new IllegalArgumentException("Empty vault filename");
        }
        File base = vaultDir.getCanonicalFile();
        File target = new File(base, filename).getCanonicalFile();
        String basePath = base.getPath() + File.separator;
        if (!target.getPath().startsWith(basePath)) {
            throw new SecurityException("Blocked vault path traversal");
        }
        return target;
    }

    public synchronized void writeString(String filename, String content) {
        try {
            if (!vaultDir.exists()) vaultDir.mkdirs();
            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(content.getBytes(StandardCharsets.UTF_8));

            File out = resolveVaultFile(filename);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(iv.length);
                fos.write(iv);
                fos.write(ct);
                fos.getFD().sync();
            }
        } catch (Exception e) {
            throw new RuntimeException("Vault write failed: " + e.getMessage(), e);
        }
    }

    public synchronized String readString(String filename) {
        try {
            File f = resolveVaultFile(filename);
            if (!f.exists()) return null;
            byte[] raw;
            try (FileInputStream fis = new FileInputStream(f);
                 ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = fis.read(buf)) != -1) bos.write(buf, 0, n);
                raw = bos.toByteArray();
            }
            if (raw.length < 14) return null;
            int ivLen = raw[0] & 0xFF;
            byte[] iv = new byte[ivLen];
            System.arraycopy(raw, 1, iv, 0, ivLen);
            byte[] ct = new byte[raw.length - 1 - ivLen];
            System.arraycopy(raw, 1 + ivLen, ct, 0, ct.length);

            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] pt = cipher.doFinal(ct);
            return new String(pt, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    public synchronized void panicWipe() {
        try {
            if (vaultDir.exists()) {
                File[] files = vaultDir.listFiles();
                if (files != null) {
                    for (File f : files) shredFile(f);
                }
                vaultDir.delete();
            }
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
        } catch (Exception ignored) {
        }
    }

    private void shredFile(File f) {
        try {
            if (f.isDirectory()) {
                File[] children = f.listFiles();
                if (children != null) {
                    for (File c : children) shredFile(c);
                }
                f.delete();
                return;
            }
            long len = f.length();
            if (len > 0) {
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    byte[] noise = new byte[(int) Math.min(len, 8192)];
                    long remaining = len;
                    while (remaining > 0) {
                        rng.nextBytes(noise);
                        int w = (int) Math.min(remaining, noise.length);
                        fos.write(noise, 0, w);
                        remaining -= w;
                    }
                    fos.getFD().sync();
                }
            }
            f.delete();
        } catch (Exception ignored) {
            f.delete();
        }
    }
}