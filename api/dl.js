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

function mediafireNoticeHtml(ticketId) {
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Thông báo tải về</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100svh;
      display: grid;
      place-items: center;
      padding: 20px;
      background: radial-gradient(circle at 25% 20%, rgba(56,189,248,.22), transparent 45%), #040611;
      color: #f5f7ff;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", sans-serif;
    }
    .card {
      width: 100%;
      max-width: 430px;
      padding: 26px;
      border-radius: 26px;
      background: rgba(255,255,255,.07);
      border: 1px solid rgba(255,255,255,.18);
      backdrop-filter: blur(24px);
      text-align: center;
    }
    .badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 700;
      padding: 5px 10px;
      border-radius: 999px;
      background: rgba(52,211,153,.16);
      color: #6ee7b7;
      margin-bottom: 12px;
    }
    h1 { font-size: 20px; letter-spacing: -.02em; margin-bottom: 8px; }
    p { font-size: 13.5px; line-height: 1.55; color: rgba(232,240,255,.78); }
    .meta {
      margin-top: 16px;
      font-size: 11.5px;
      color: rgba(186,230,253,.75);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      word-break: break-all;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">MEDIAFIRE PROTECTED</div>
    <h1>Đã xác nhận • Sẵn sàng tải về</h1>
    <p>Link MediaFire đã bị chặn chuyển hướng trực tiếp để chống rò rỉ và chia sẻ lại. Phiên của bạn đã được ghi nhận trên đúng IP &amp; thiết bị này.</p>
    <div class="meta">Ticket: ${ticketId.slice(0, 12)}...</div>
  </div>
</body>
</html>`;
}

const docUrl = (id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${TICKETS_COL}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return res.status(405).send("Method not allowed");
  }

  const token = String(req.query?.t || "").replace(/[^a-f0-9]/gi, "");
  if (!token) return res.status(403).send("Thiếu token");

  const r = await fetch(docUrl(token));
  if (!r.ok) return res.status(403).send("Link không hợp lệ hoặc đã hết hạn");

  const f = (await r.json()).fields || {};
  const fileUrl = f.fileUrl?.stringValue || "";
  const ipHash = f.ipHash?.stringValue || "";
  const uaHash = f.uaHash?.stringValue || "";
  const expiresAt = Number(f.expiresAt?.integerValue || 0);
  const usedCount = Number(f.usedCount?.integerValue || 0);
  const maxUses = Number(f.maxUses?.integerValue || 1);
  const flaggedMediafire = Boolean(f.isMediafire?.booleanValue) || isMediafire(fileUrl);

  if (!fileUrl || Date.now() > expiresAt) {
    await fetch(docUrl(token), { method: "DELETE" }).catch(() => {});
    return res.status(410).send("Link tải đã hết hạn");
  }

  if (usedCount >= maxUses) {
    return res.status(403).send("Link đã dùng hết lượt");
  }

  const curIpHash = hash(getIp(req));
  const curUaHash = hash(req.headers["user-agent"] || "");
  if (curIpHash !== ipHash || curUaHash !== uaHash) {
    return res.status(403).send("Chặn: Link chỉ mở được trên IP và thiết bị đã vượt");
  }

  await fetch(`${docUrl(token)}?updateMask.fieldPaths=usedCount`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: { usedCount: { integerValue: String(usedCount + 1) } },
    }),
  }).catch(() => {});

  if (flaggedMediafire) {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
    res.setHeader("X-Robots-Tag", "noindex, nofollow");
    return res.status(200).send(mediafireNoticeHtml(token));
  }

  res.writeHead(302, {
    Location: fileUrl,
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "X-Robots-Tag": "noindex, nofollow",
  });
  res.end();
}
