# Quantum-Chats

Account-less, username-only P2P & encrypted-relay Android messenger with hybrid post-quantum encryption.

> **Core Principle:** No phone number, no email, no login, no central user database. Your identity is just a local username paired with locally generated cryptographic keys (`ML-KEM-768`, `X25519`, `Ed25519`).

---

## What's New in v6.9

- **Hybrid (P2P + Relay) & P2P-Only Modes:** Direct P2P WebRTC when both phones are open; encrypted HTTPS relay fallback when the other phone is closed. Switch to **P2P-Only** for zero offline relay traffic.
- **Optional Background Service (OFF by default):** Works in **both** Hybrid and P2P-Only modes — keeps the P2P outbox retry loop (`autoSyncTick`) alive every 5 seconds (and keeps the relay stream open in Hybrid mode). Uses `FOREGROUND_SERVICE_DEFERRED` on Android 12+ to minimize the status notification.
- **Background File Uploads + Cancel Button:** Holds a `PARTIAL_WAKE_LOCK` (`qmesh:xfer`, 30-min safety cap) and keeps `WebView` JS timers alive during active transfers, plus a red **Cancel** button on the progress bar (`stream_cancel`) that stops transfers and cleans up partial files on both phones.
- **Silent Background Checks (`QMeshWakeJob` + `BootReceiver`):** Best-effort self-rescheduling 1-minute check alongside a 15-minute periodic safety net (zero `"Active apps"` warning when Background Service is off; restarts automatically after reboot).
- **Privacy & Anonymity Controls:**
  - Configurable **Offline Relay URL** (HTTPS-only, ntfy-compatible)
  - **Tor / Orbot SOCKS5 Proxy** with remote DNS resolution (`InetSocketAddress.createUnresolved`)
  - **Hide IP from Peers (TURN-Only)** mode (`iceTransportPolicy: "relay"`, omits public STUN servers)
- **Optional Blind Zero-Content Wake Relay (`wake-relay/`):** Stateless Node.js service for 1-byte (`{"w":"1"}`) wake pings via Firebase Cloud Messaging — zero message text, zero usernames, zero request logs. *(Optional: requires your own Firebase project + `google-services.json` and FCM Admin permissions on your server.)*

---

## Architecture

- **Identity (Local Only):** Generates `ML-KEM-768` (post-quantum KEM), `X25519` (classical ECDH), and `Ed25519` (signing) keys on-device. Handles use `username#<4-hex-tag>` and invite tokens use `qmesh://<handle>/<edPub>`.
- **Live P2P Mode (WebRTC):** Direct peer-to-peer data channels signaled via hashed MQTT WSS topics (`qmesh/v3/<sha256>`), encrypted with a hybrid `ML-KEM-768` + `X25519` → `HKDF-SHA256` → `AES-256-GCM` chain ratchet with periodic DH rekeying and a bounded skipped-key cache.
- **Offline Sealed Relay Mode (`QM45:`):** Wraps a fresh `ML-KEM-768` encapsulation + **ephemeral** `X25519` key + `Ed25519` signature + `AES-256-GCM`, posted to an HTTPS `ntfy`-compatible relay on a SHA-256 hashed wake topic (`qm_<sha256>`).
- **Encrypted Local Vault:** Keys, pins, settings, history, processed drop IDs, and cached media are stored inside `getNoBackupFilesDir()` encrypted with a 256-bit `AES-GCM` master key in `AndroidKeyStore`, with canonical path confinement.
- **Android & WebView Hardening:**
  - `allowBackup="false"`, `FLAG_SECURE` (optional screenshot toggle), `setRecentsScreenshotEnabled(false)`, `setHideOverlayWindows(true)`, `setFilterTouchesWhenObscured(true)`, `ACCESSIBILITY_DATA_SENSITIVE_YES`
  - WebView locked to `file:///android_asset/` with `setAllowFileAccess(false)`, `setAllowContentAccess(false)`, `setGeolocationEnabled(false)`, `MIXED_CONTENT_NEVER_ALLOW`, and external navigation blocked
  - WebView permission requests restricted strictly to `RESOURCE_AUDIO_CAPTURE` from local assets after runtime `RECORD_AUDIO` approval
  - Strict Content-Security-Policy (`connect-src wss:;`) and safe DOM event binding for chats, invites, and media bubbles
  - Panic wipe zeros in-memory ratchet/skipped keys, deletes the vault, and removes the `AndroidKeyStore` master key

---

## Honest Threat Model

### Protects well against
- **Eavesdropping on message contents:** Hybrid post-quantum (`ML-KEM-768`) + classical (`X25519`) encryption protects against passive eavesdropping and "harvest now, decrypt later" attacks.
- **Casual device inspection:** Encrypted vault at rest + Recents/screenshot blocking + instant crypto-shred panic wipe.
- **Account correlation:** No phone number, email, OAuth, or central identity registry.
- **Tampering & replay:** Ed25519 signatures with case-normalized key pinning, constant-time `joinCode` verification for groups, 24h sealed-drop freshness window, and persistent encrypted drop deduplication.

### Limitations to keep in mind
- **Metadata:** In Hybrid/Relay Mode, public relays (`ntfy.sh`, `broker.emqx.io`) cannot read message contents, but can observe IP addresses, timestamps, message sizes, and hashed topic activity. Direct WebRTC P2P exposes your IP to your peer unless **TURN-Only** or a VPN/Tor is used.
- **Unverified first contact (TOFU):** Always verify the 12-digit Safety Number out-of-band or exchange `qmesh://` invite tokens directly.
- **High-stakes threats:** Custom apps have not undergone independent cryptographic audits. For critical real-world safety, pair or prefer audited tools such as **Signal**, **Briar**, or **SimpleX**.

---

## Building from Source (Gradle)

Requires JDK 11+, Android SDK (API 34), and Gradle 8.8+:

```bash
# Place your own app/google-services.json if enabling FCM blind wake push
gradle :app:assembleRelease --no-daemon
```

Signed APKs are published under **GitHub Releases**.

---

## License

See [LICENSE](LICENSE).
