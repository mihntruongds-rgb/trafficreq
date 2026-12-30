import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const FILES_COL = "gated_files";
const SESSIONS_COL = "gate_sessions";
const TICKETS_COL = "download_tickets";
const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;
const MIN_DWELL_MS = 8000; // Bắt buộc ở trang đích ít nhất 8s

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

function isMediafire(url) {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === "mediafire.com" || h.endsWith(".mediafire.com");
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const { sid, slug, exp, sig, honeypot, elapsedMs } = req.body || {};
  if (honeypot) return res.status(403).json({ error: "Phát hiện bot/bypass" });

  const cleanSid = String(sid || "").replace(/[^a-f0-9]/gi, "");
  const cleanSlug = String(slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  if (!cleanSid || !cleanSlug) return res.status(400).json({ error: "Thiếu tham số phiên" });

  const ipHash = sha(getIp(req)).slice(0, 32);
  const uaHash = sha(req.headers["user-agent"] || "").slice(0, 32);
  const expectedSig = sign(`${cleanSid}.${cleanSlug}.${exp}.${ipHash}`);
  if (String(sig || "") !== expectedSig) {
    return res.status(403).json({ error: "Chữ ký phiên không khớp IP/thiết bị" });
  }

  const sRes = await fetch(docUrl(SESSIONS_COL, cleanSid));
  if (!sRes.ok) return res.status(403).json({ error: "Phiên không tồn tại" });
  const sf = (await sRes.json()).fields || {};

  const status = sf.status?.stringValue || "pending";
  const expiresAt = Number(sf.expiresAt?.integerValue || 0);
  const createdAt = Number(sf.createdAt?.integerValue || 0);

  if (status === "used") return res.status(403).json({ error: "Phiên đã sử dụng" });
  if (Date.now() > expiresAt) return res.status(410).json({ error: "Phiên đã hết hạn" });
  if (sf.ipHash?.stringValue !== ipHash || sf.uaHash?.stringValue !== uaHash) {
    return res.status(403).json({ error: "Sai IP hoặc thiết bị so với lúc tạo link" });
  }
  if (Date.now() - createdAt < MIN_DWELL_MS || Number(elapsedMs || 0) < MIN_DWELL_MS) {
    return res.status(429).json({ error: "Chưa duyệt đủ thời gian trên trang đích" });
  }

  const fRes = await fetch(docUrl(FILES_COL, cleanSlug));
  if (!fRes.ok) return res.status(404).json({ error: "Thiếu file trong Firestore gated_files" });
  const fileUrl = (await fRes.json()).fields?.fileUrl?.stringValue || "";
  if (!fileUrl) return res.status(404).json({ error: "Thiếu fileUrl" });

  // Đánh dấu phiên đã dùng (chống replay)
  await fetch(`${docUrl(SESSIONS_COL, cleanSid)}?updateMask.fieldPaths=status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ fields: { status: { stringValue: "used" } } }),
  });

  const token = crypto.randomBytes(18).toString("hex");
  const mediafire = isMediafire(fileUrl);

  await fetch(docUrl(TICKETS_COL, token), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: {
        fileUrl: { stringValue: fileUrl },
        isMediafire: { booleanValue: mediafire },
        ipHash: { stringValue: ipHash },
        uaHash: { stringValue: uaHash },
        expiresAt: { integerValue: String(Date.now() + 2 * 60 * 1000) },
        usedCount: { integerValue: "0" },
        maxUses: { integerValue: "1" },
      },
    }),
  });

  const host = req.headers["x-forwarded-host"] || req.headers.host;
  const proto = req.headers["x-forwarded-proto"] || "https";

  return res.status(200).json({
    ok: true,
    isMediafire: mediafire,
    notice: mediafire
      ? "Phát hiện link MediaFire: hệ thống khóa chuyển hướng trực tiếp, chỉ mở thông báo tải về trong phiên này."
      : "Đã cấp link tải khóa IP/thiết bị (hết hạn sau 120s).",
    downloadUrl: `${proto}://${host}/api/dl?t=${token}`,
  });
}
