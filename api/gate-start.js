import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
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

const docUrl = (id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${SESSIONS_COL}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const slug = String(req.body?.slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  if (!slug) return res.status(400).json({ error: "Thiếu slug" });

  const now = Date.now();
  const sid = crypto.randomBytes(16).toString("hex");
  const ipHash = sha(getIp(req)).slice(0, 32);
  const uaHash = sha(req.headers["user-agent"] || "").slice(0, 32);
  const expiresAt = now + 15 * 60 * 1000;
  const sig = sign(`${sid}.${slug}.${expiresAt}.${ipHash}`);

  const writeRes = await fetch(docUrl(sid), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: {
        slug: { stringValue: slug },
        ipHash: { stringValue: ipHash },
        uaHash: { stringValue: uaHash },
        createdAt: { integerValue: String(now) },
        expiresAt: { integerValue: String(expiresAt) },
        status: { stringValue: "pending" },
        sig: { stringValue: sig },
      },
    }),
  });

  if (!writeRes.ok) return res.status(500).json({ error: "Không tạo được phiên cổng" });

  const host = req.headers["x-forwarded-host"] || req.headers.host;
  const proto = req.headers["x-forwarded-proto"] || "https";
  const gateUrl = `${proto}://${host}/v?sid=${sid}&slug=${encodeURIComponent(slug)}&exp=${expiresAt}&sig=${sig}`;

  return res.status(201).json({ sid, gateUrl, expiresInSeconds: 900 });
}
