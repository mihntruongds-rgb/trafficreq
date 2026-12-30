import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const TICKETS_COL = "download_tickets";
const SALT = process.env.TOKEN_SALT || "change_me_salt";

function getIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.length) return xff.split(",")[0].trim();
  return req.headers["x-real-ip"] || "0.0.0.0";
}

function hash(v) {
  return crypto.createHash("sha256").update(`${SALT}:${v}`).digest("hex").slice(0, 32);
}

function isMediafire(url) {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === "mediafire.com" || h.endsWith(".mediafire.com");
  } catch {
    return false;
  }
}

const docUrl = (id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${TICKETS_COL}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const token = String(req.query?.t || "").replace(/[^a-f0-9]/gi, "");
  const infoOnly = req.query?.info === "1";
  if (!token) return res.status(403).json({ error: "Thiếu token" });

  const r = await fetch(docUrl(token));
  if (!r.ok) return res.status(403).json({ error: "Ticket không hợp lệ hoặc đã hết hạn" });

  const f = (await r.json()).fields || {};
  const fileUrl = f.fileUrl?.stringValue || "";
  const ipHash = f.ipHash?.stringValue || "";
  const uaHash = f.uaHash?.stringValue || "";
  const expiresAt = Number(f.expiresAt?.integerValue || 0);
  const usedCount = Number(f.usedCount?.integerValue || 0);
  const maxUses = Number(f.maxUses?.integerValue || 1);
  const mediafire = Boolean(f.isMediafire?.booleanValue) || isMediafire(fileUrl);

  if (!fileUrl || Date.now() > expiresAt) {
    await fetch(docUrl(token), { method: "DELETE" }).catch(() => {});
    return res.status(410).json({ error: "Ticket đã hết hạn" });
  }

  if (usedCount >= maxUses) {
    return res.status(403).json({ error: "Ticket đã dùng hết lượt" });
  }

  const curIpHash = hash(getIp(req));
  const curUaHash = hash(req.headers["user-agent"] || "");
  if (curIpHash !== ipHash || curUaHash !== uaHash) {
    return res.status(403).json({ error: "Sai IP hoặc thiết bị đã vượt" });
  }

  // Cho giao diện /dl kiểm tra trước khi bấm nút tải (không tốn lượt)
  if (infoOnly) {
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({
      ok: true,
      source: mediafire ? "MediaFire" : "Direct / IPA",
      isMediafire: mediafire,
      remainingUses: Math.max(0, maxUses - usedCount),
      expiresInSec: Math.max(0, Math.floor((expiresAt - Date.now()) / 1000)),
    });
  }

  // Bấm nút tải -> cộng usedCount rồi mới chuyển hướng
  await fetch(`${docUrl(token)}?updateMask.fieldPaths=usedCount`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: { usedCount: { integerValue: String(usedCount + 1) } },
    }),
  }).catch(() => {});

  res.writeHead(302, {
    Location: fileUrl,
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "X-Robots-Tag": "noindex, nofollow",
  });
  res.end();
}
