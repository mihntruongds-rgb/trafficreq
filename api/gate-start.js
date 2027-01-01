import crypto from "crypto";

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "aether-mihntruong";
const SESSIONS_COL = "gate_sessions";
const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;

function getIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.length) return xff.split(",")[0].trim();
  return req.headers["x-real-ip"] || "0.0.0.0";
}

function sha(v) {
  return crypto.createHash("sha256").update(`${SALT}:${v}`).digest("hex");
}

function sign(payload) {
  return crypto.createHmac("sha256", SIGN_SECRET).update(payload).digest("hex").slice(0, 24);
}

const docUrl = (col, id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST" && req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      body = {};
    }
  }

  const rawSlug = req.method === "GET" ? req.query?.slug : body?.slug;
  const slug = String(rawSlug || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "");

  if (!slug) {
    return res.status(400).json({ error: "Thiếu slug" });
  }

  const now = Date.now();
  const exp = now + 15 * 60 * 1000;
  const sid = crypto.randomBytes(12).toString("hex");
  const ipHash = sha(getIp(req)).slice(0, 32);
  const sig = sign(`${sid}.${slug}.${exp}.${ipHash}`);

  try {
    const createRes = await fetch(`${docUrl(SESSIONS_COL, sid)}?currentDocument.exists=false`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          slug: { stringValue: slug },
          status: { stringValue: "pending" },
          used: { booleanValue: false },
          ipHash: { stringValue: ipHash },
          createdAt: { integerValue: String(now) },
          expiresAt: { integerValue: String(exp) },
        },
      }),
    });

    if (!createRes.ok) {
      const rawErr = await createRes.text().catch(() => "");
      return res.status(500).json({
        error: "Không tạo được phiên",
        firestoreStatus: createRes.status,
        detail: rawErr.slice(0, 400),
      });
    }

    const targetQuery = `sid=${encodeURIComponent(sid)}&slug=${encodeURIComponent(slug)}&exp=${exp}&sig=${sig}`;
    return res.status(200).json({
      ok: true,
      sid,
      slug,
      exp,
      sig,
      gateUrl: `/v.html?${targetQuery}`,
    });
  } catch (err) {
    return res.status(500).json({
      error: "Không tạo được phiên",
      detail: err?.message || "Network error",
    });
  }
}
