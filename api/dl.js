import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const TICKETS_COL = "download_tickets";
const SALT = "mihntruong_gate_salt_v1";

function getClientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.length) {
    return xff.split(",")[0].trim();
  }
  return req.headers["x-real-ip"] || req.socket?.remoteAddress || "0.0.0.0";
}

function hashValue(val) {
  return crypto.createHash("sha256").update(`${SALT}:${val}`).digest("hex").slice(0, 32);
}

function docUrl(col, id) {
  return `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`;
}

export default async function handler(req, res) {
  const token = String(req.query.t || "").replace(/[^a-f0-9]/gi, "");
  if (!token) return res.status(403).send("Thiếu token");

  const url = docUrl(TICKETS_COL, token);
  const r = await fetch(url);
  if (!r.ok) return res.status(403).send("Token không hợp lệ hoặc đã hết hạn");

  const data = await r.json();
  const f = data.fields || {};
  const fileUrl = f.fileUrl?.stringValue || "";
  const ipHash = f.ipHash?.stringValue || "";
  const uaHash = f.uaHash?.stringValue || "";
  const expiresAt = Number(f.expiresAt?.integerValue || 0);
  const usedCount = Number(f.usedCount?.integerValue || 0);
  const maxUses = Number(f.maxUses?.integerValue || 2);

  const now = Date.now();
  if (!fileUrl || now > expiresAt) {
    await fetch(url, { method: "DELETE" }).catch(() => {});
    return res.status(410).send("Link tải đã hết hạn");
  }

  if (usedCount >= maxUses) {
    return res.status(403).send("Link tải đã vượt quá số lần cho phép");
  }

  const currentIpHash = hashValue(getClientIp(req));
  const currentUaHash = hashValue(req.headers["user-agent"] || "");

  if (currentIpHash !== ipHash || currentUaHash !== uaHash) {
    return res.status(403).send("Từ chối: Link chỉ có hiệu lực cho IP và thiết bị đã vượt URL");
  }

  await fetch(`${url}?updateMask.fieldPaths=usedCount`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: { usedCount: { integerValue: String(usedCount + 1) } },
    }),
  }).catch(() => {});

  res.writeHead(302, {
    Location: fileUrl,
    "Cache-Control": "no-store, no-cache, must-revalidate",
  });
  res.end();
}
