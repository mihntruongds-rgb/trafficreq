import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const FILES_COL = "gated_files";
const SESSIONS_COL = "gate_sessions";
const TICKETS_COL = "download_tickets";

const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;
const MIN_DWELL_MS = Number(process.env.GATE_MIN_DWELL_MS || 8000);
const TICKET_TTL_MS = Number(process.env.GATE_TICKET_TTL_MS || 2 * 60 * 1000);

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

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function isMediafire(url) {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === "mediafire.com" || h.endsWith(".mediafire.com");
  } catch {
    return false;
  }
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return req.body;
}

const docUrl = (col, id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("X-Robots-Tag", "noindex, nofollow");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const { sid, slug, exp, sig, honeypot, elapsedMs } = parseBody(req);
    if (honeypot) return res.status(403).json({ error: "Phát hiện bot/bypass" });

    const cleanSid = String(sid || "").replace(/[^a-f0-9]/gi, "");
    const cleanSlug = String(slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
    const expNum = Number(exp || 0);

    if (!cleanSid || !cleanSlug || !expNum || !sig) {
      return res.status(400).json({ error: "Thiếu tham số phiên" });
    }
    if (Date.now() > expNum) {
      return res.status(410).json({ error: "Chữ ký phiên đã hết hạn" });
    }

    const ipHash = sha(getIp(req)).slice(0, 32);
    const uaHash = sha(req.headers["user-agent"] || "").slice(0, 32);
    const expectedSig = sign(`${cleanSid}.${cleanSlug}.${expNum}.${ipHash}`);

    if (!timingSafeEqualStr(String(sig), expectedSig)) {
      return res.status(403).json({ error: "Chữ ký phiên không khớp IP/thiết bị" });
    }

    const sRes = await fetch(docUrl(SESSIONS_COL, cleanSid));
    if (!sRes.ok) return res.status(403).json({ error: "Phiên không tồn tại" });

    const sf = (await sRes.json()).fields || {};
    const sessionSlug = sf.slug?.stringValue || "";
    const status = sf.status?.stringValue || "pending";
    const expiresAt = Number(sf.expiresAt?.integerValue || 0);
    const createdAt = Number(sf.createdAt?.integerValue || 0);

    if (sessionSlug !== cleanSlug) return res.status(403).json({ error: "Slug không khớp phiên" });
    if (status === "used") return res.status(403).json({ error: "Phiên đã sử dụng" });
    if (Date.now() > expiresAt) return res.status(410).json({ error: "Phiên đã hết hạn" });
    if (sf.ipHash?.stringValue !== ipHash || sf.uaHash?.stringValue !== uaHash) {
      return res.status(403).json({ error: "Sai IP hoặc thiết bị so với lúc tạo link" });
    }

    const elapsedNum = Number(elapsedMs || 0);
    if (Date.now() - createdAt < MIN_DWELL_MS || elapsedNum < MIN_DWELL_MS) {
      return res.status(429).json({ error: "Chưa duyệt đủ thời gian trên trang đích" });
    }

    const fRes = await fetch(docUrl(FILES_COL, cleanSlug));
    if (!fRes.ok) return res.status(404).json({ error: "Thiếu file trong Firestore gated_files" });

    const fileUrl = (await fRes.json()).fields?.fileUrl?.stringValue || "";
    if (!fileUrl) return res.status(404).json({ error: "Thiếu fileUrl trong gated_files" });

    const markUsedRes = await fetch(
      `${docUrl(SESSIONS_COL, cleanSid)}?updateMask.fieldPaths=status&updateMask.fieldPaths=verifiedAt`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fields: {
            status: { stringValue: "used" },
            verifiedAt: { integerValue: String(Date.now()) }
          }
        })
      }
    );
    if (!markUsedRes.ok) return res.status(500).json({ error: "Không cập nhật được trạng thái phiên" });

    const token = crypto.randomBytes(18).toString("hex");
    const mediafire = isMediafire(fileUrl);
    const ticketExpiresAt = Date.now() + TICKET_TTL_MS;

    const ticketRes = await fetch(docUrl(TICKETS_COL, token), {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          slug: { stringValue: cleanSlug },
          fileUrl: { stringValue: fileUrl },
          isMediafire: { booleanValue: mediafire },
          ipHash: { stringValue: ipHash },
          uaHash: { stringValue: uaHash },
          createdAt: { integerValue: String(Date.now()) },
          expiresAt: { integerValue: String(ticketExpiresAt) },
          usedCount: { integerValue: "0" },
          maxUses: { integerValue: "1" }
        }
      })
    });
    if (!ticketRes.ok) return res.status(500).json({ error: "Không cấp được ticket tải về" });

    const host = req.headers["x-forwarded-host"] || req.headers.host;
    const proto = req.headers["x-forwarded-proto"] || "https";
    const downloadUrl = `${proto}://${host}/api/dl?t=${token}`;
    const downloadPageUrl = `${proto}://${host}/dl?t=${token}`;

    return res.status(200).json({
      ok: true,
      slug: cleanSlug,
      isMediafire: mediafire,
      mode: mediafire ? "mediafire" : "direct",
      expiresInSeconds: Math.floor(TICKET_TTL_MS / 1000),
      downloadUrl,
      downloadPageUrl
    });
  } catch (err) {
    return res.status(500).json({ error: `Server crash: ${err?.message || "unknown"}` });
  }
}
