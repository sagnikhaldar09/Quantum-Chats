const http = require("http");
const admin = require("firebase-admin");
const { getFirestore } = require("firebase-admin/firestore");

const PROJECT_ID = "original-messenger-x3zd3";
const FIRESTORE_DB = process.env.FIRESTORE_DB || "qmesh-wake-store";

admin.initializeApp({
  credential: admin.credential.applicationDefault(),
  projectId: PROJECT_ID,
});

const PORT = process.env.PORT || 8080;
const TOPIC_RE = /^qm_[0-9a-f]{24}$/;
const MAX_BODY = 2048;

// Blind mapping: hashed wakeTopic -> { token, updatedAt }
// Zero usernames, zero sender IDs, zero message bodies, zero IP logs.
const tokenMap = new Map();
const rateMap = new Map(); // wakeTopic -> lastWakeMs

let db = null;
try {
  db = getFirestore(admin.app(), FIRESTORE_DB);
} catch (err) {
  console.error("FIRESTORE_INIT_ERR", err && err.code ? err.code : String(err));
  db = null;
}

async function setToken(topic, token) {
  tokenMap.set(topic, { token, updatedAt: Date.now() });
  if (db) {
    try {
      await db.collection("wake_tokens").doc(topic).set({
        t: token,
        u: Date.now(),
      });
    } catch (err) {
      console.error("FS_SET_ERR", err && err.code ? err.code : "err");
    }
  }
}

async function getToken(topic) {
  if (db) {
    try {
      const snap = await db.collection("wake_tokens").doc(topic).get();
      if (snap.exists) {
        const data = snap.data() || {};
        if (typeof data.t === "string" && data.t.length > 10) {
          tokenMap.set(topic, { token: data.t, updatedAt: data.u || Date.now() });
          return data.t;
        }
      }
    } catch (err) {
      console.error("FS_GET_ERR", err && err.code ? err.code : "err");
    }
  }
  const mem = tokenMap.get(topic);
  return mem && mem.token ? mem.token : null;
}

async function deleteToken(topic) {
  tokenMap.delete(topic);
  if (db) {
    try {
      await db.collection("wake_tokens").doc(topic).delete();
    } catch (err) {
      console.error("FS_DEL_ERR", err && err.code ? err.code : "err");
    }
  }
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch (e) {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const path = (req.url || "/").split("?")[0];

  if (req.method === "GET" && path === "/health") {
    let dbOk = false;
    let dbErr = "";
    let fcmStatus = "unknown";
    let fcmMsg = "";
    if (db) {
      try {
        await db.collection("_health").doc("ping").get();
        dbOk = true;
      } catch (err) {
        dbErr = err && err.code ? String(err.code) : String(err && err.message ? err.message : "err");
      }
    }
    try {
      await admin.messaging().send(
        {
          token: "invalid_dry_run_check_token",
          data: { w: "1" },
          android: { priority: "HIGH" },
        },
        true
      );
      fcmStatus = "ok";
    } catch (err) {
      fcmStatus = err && err.code ? err.code : "unknown";
      fcmMsg = err && err.message ? String(err.message).slice(0, 140) : "";
    }
    return sendJson(res, 200, {
      ok: true,
      mode: "blind-fcm-wake",
      project: PROJECT_ID,
      dbOk,
      dbErr,
      fcmStatus,
      fcmMsg,
    });
  }

  if (req.method !== "POST") {
    return sendJson(res, 405, { ok: false });
  }

  let body;
  try {
    body = await readJson(req);
  } catch (e) {
    return sendJson(res, 400, { ok: false });
  }

  const wakeTopic = typeof body.wakeTopic === "string" ? body.wakeTopic.trim().toLowerCase() : "";
  if (!TOPIC_RE.test(wakeTopic)) {
    return sendJson(res, 400, { ok: false });
  }

  if (path === "/register") {
    const token = typeof body.token === "string" ? body.token.trim() : "";
    if (token.length < 20 || token.length > 512) {
      return sendJson(res, 400, { ok: false });
    }
    await setToken(wakeTopic, token);
    return sendJson(res, 200, { ok: true });
  }

  if (path === "/unregister") {
    await deleteToken(wakeTopic);
    return sendJson(res, 200, { ok: true });
  }

  if (path === "/wake") {
    const now = Date.now();
    const last = rateMap.get(wakeTopic) || 0;
    if (now - last < 800) {
      return sendJson(res, 200, { ok: true });
    }
    rateMap.set(wakeTopic, now);

    const token = await getToken(wakeTopic);
    if (!token) {
      console.error("WAKE_NO_TOKEN");
      return sendJson(res, 200, { ok: true });
    }

    try {
      await admin.messaging().send({
        token,
        data: { w: "1" },
        android: {
          priority: "HIGH",
          ttl: 3600 * 1000,
        },
      });
    } catch (err) {
      const code = err && err.code ? err.code : "unknown";
      console.error("FCM_SEND_ERR", code);
      if (
        code === "messaging/registration-token-not-registered" ||
        code === "messaging/invalid-registration-token"
      ) {
        await deleteToken(wakeTopic);
      }
    }
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { ok: false });
});

server.listen(PORT, () => {
  console.log("qmesh-wake-relay listening on", PORT, "db:", FIRESTORE_DB, "project:", PROJECT_ID);
});
