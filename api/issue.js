import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const FILES_COL = "gated_files";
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
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const { slug, fileUrl } = req.body || {};
  const cleanSlug = String(slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  if (!cleanSlug) return res.status(400).json({ error: "Thiếu slug" });

  // Nếu có fileUrl gửi lên lần đầu (tạo gate) thì lưu kèm TTL 30 ngày
  const now = Date.now();
  const ttl30d = now + 30 * 24 * 60 * 60 * 1000;

  let resolvedFileUrl = "";
  const existingRes = await fetch(docUrl(FILES_COL, cleanSlug));
  if (existingRes.ok) {
    const existingData = await existingRes.json();
    const exp = Number(existingData.fields?.expiresAt?.integerValue || 0);
    if (exp && now > exp) {
      await fetch(docUrl(FILES_COL, cleanSlug), { method: "DELETE" }).catch(() => {});
      return res.status(410).json({ error: "File gate đã hết hạn 30 ngày" });
    }
    resolvedFileUrl = existingData.fields?.fileUrl?.stringValue || "";
  }

  if (!resolvedFileUrl) {
    if (!fileUrl || !/^https?:\/\//i.test(fileUrl)) {
      return res.status(400).json({ error: "Cần fileUrl hợp lệ" });
    }
    resolvedFileUrl = fileUrl.trim();
    await fetch(docUrl(FILES_COL, cleanSlug), {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          slug: { stringValue: cleanSlug },
          fileUrl: { stringValue: resolvedFileUrl },
          createdAt: { integerValue: String(now) },
          expiresAt: { integerValue: String(ttl30d) },
        },
      }),
    });
  }

  const ip = getClientIp(req);
  const ua = req.headers["user-agent"] || "";
  const ipHash = hashValue(ip);
  const uaHash = hashValue(ua);
  const token = crypto.randomBytes(18).toString("hex");
  const ticketExpiresAt = now + 5 * 60 * 1000; // 5 phút để bấm tải

  const ticketRes = await fetch(docUrl(TICKETS_COL, token), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: {
        slug: { stringValue: cleanSlug },
        fileUrl: { stringValue: resolvedFileUrl },
        ipHash: { stringValue: ipHash },
        uaHash: { stringValue: uaHash },
        expiresAt: { integerValue: String(ticketExpiresAt) },
        usedCount: { integerValue: "0" },
        maxUses: { integerValue: "2" },
      },
    }),
  });

  if (!ticketRes.ok) {
    return res.status(500).json({ error: "Không tạo được ticket trên Firestore" });
  }

  const host = req.headers["x-forwarded-host"] || req.headers.host;
  const proto = req.headers["x-forwarded-proto"] || "https";
  return res.status(201).json({
    downloadUrl: `${proto}://${host}/api/dl?t=${token}`,
    expiresInSeconds: 300,
    boundToCurrentIp: true,
  });
}
