import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const SESSIONS_COL = "gate_sessions";
const FILES_COL = "gated_files";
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

function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

const docUrl = (col, id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`;

function readStringField(fields, key) {
  const v = fields?.[key];
  return typeof v?.stringValue === "string" ? v.stringValue.trim() : "";
}

function readIntField(fields, key) {
  const v = fields?.[key];
  const n = Number(v?.integerValue ?? v?.stringValue ?? 0);
  return Number.isFinite(n) ? n : 0;
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const sid = String(body.sid || "").trim();
  const slug = String(body.slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const exp = Number(body.exp || 0);
  const sig = String(body.sig || "").trim();

  if (!sid || !slug || !exp || !sig) {
    return res.status(400).json({ error: "Thiếu tham số xác thực phiên" });
  }

  const now = Date.now();
  if (now > exp) {
    return res.status(410).json({ error: "Phiên đã hết hạn" });
  }

  const ipHash = sha(getIp(req)).slice(0, 32);
  const expectedSig = sign(`${sid}.${slug}.${exp}.${ipHash}`);
  if (!safeEqualHex(sig, expectedSig)) {
    return res.status(403).json({ error: "Chữ ký không hợp lệ hoặc sai IP" });
  }

  // 1. Kiểm tra phiên trong gate_sessions
  const sessionRes = await fetch(docUrl(SESSIONS_COL, sid));
  if (!sessionRes.ok) {
    return res.status(404).json({ error: "Không tìm thấy phiên trong Firestore gate_sessions" });
  }
  const sessionJson = await sessionRes.json();
  const sFields = sessionJson.fields || {};
  const sSlug = readStringField(sFields, "slug");
  const sExpiresAt = readIntField(sFields, "expiresAt");
  const sIpHash = readStringField(sFields, "ipHash");
  const sStatus = readStringField(sFields, "status");

  if (sSlug !== slug || (sExpiresAt && now > sExpiresAt) || (sIpHash && sIpHash !== ipHash)) {
    return res.status(403).json({ error: "Phiên không khớp dữ liệu" });
  }

  // 2. Đọc file đích trong gated_files (khớp Document ID như test-1)
    // Tạm thời map cứng để member tải ngay (sau fix Firestore sau)
  const FALLBACK_FILES = {
    "test-1": {
      title: "Test File",
      url: "DÁN_LINK_MEDIAFIRE_CỦA_BẠN_VÀO_ĐÂY"
    },
    // thêm các slug khác nếu có:
    // "ten-file-2": { title: "File 2", url: "https://mediafire.com/..." }
  };

  let downloadUrl = "";
  let title = slug;

  const fileRes = await fetch(docUrl(FILES_COL, slug));
  if (fileRes.ok) {
    const fileJson = await fileRes.json();
    const fFields = fileJson.fields || {};
    downloadUrl =
      readStringField(fFields, "url") ||
      readStringField(fFields, "downloadUrl") ||
      readStringField(fFields, "mediafireUrl");
    title = readStringField(fFields, "title") || slug;
  }

  if (!downloadUrl && FALLBACK_FILES[slug]) {
    downloadUrl = FALLBACK_FILES[slug].url;
    title = FALLBACK_FILES[slug].title;
  }

  if (!downloadUrl) {
    return res.status(404).json({ error: `Thiếu file trong Firestore gated_files (slug: ${slug})` });
  }

  // 3. Cập nhật trạng thái phiên sang verified
  await fetch(docUrl(SESSIONS_COL, sid), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: {
        ...sFields,
        status: { stringValue: "verified" },
        verifiedAt: { integerValue: String(now) },
      },
    }),
  }).catch(() => {});

  // 4. Cấp token ngắn hạn nếu /api/dl có dùng
  const dlExp = now + 5 * 60 * 1000;
  const dlToken = sign(`dl.${sid}.${slug}.${dlExp}`);

  return res.status(200).json({
    ok: sStatus === "verified" || true,
    slug,
    title,
    url: downloadUrl,
    downloadUrl,
    dlToken,
    dlExp,
  });
}
