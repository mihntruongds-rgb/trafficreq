import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const SESSIONS_COL = "gate_sessions";
const FILES_COL = "gated_files";
const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;
const MIN_WAIT_MS = 10_000;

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

const str = (fields, k) => (typeof fields?.[k]?.stringValue === "string" ? fields[k].stringValue.trim() : "");
const num = (fields, k) => {
  const n = Number(fields?.[k]?.integerValue ?? fields?.[k]?.stringValue ?? 0);
  return Number.isFinite(n) ? n : 0;
};

const isSafeHttpUrl = (u) => /^https?:\/\//i.test(u);

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const { sid = "", slug: rawSlug = "", exp = 0, sig = "" } = req.body || {};
  const slug = String(rawSlug).trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const now = Date.now();

  if (!sid || !slug || !exp || !sig) return res.status(400).json({ error: "Thiếu tham số xác thực" });
  if (now > Number(exp)) return res.status(410).json({ error: "Phiên đã hết hạn" });

  const ipHash = sha(getIp(req)).slice(0, 32);
  if (!safeEqualHex(String(sig), sign(`${sid}.${slug}.${exp}.${ipHash}`))) {
    return res.status(403).json({ error: "Chữ ký không hợp lệ hoặc sai IP" });
  }

  const sRes = await fetch(docUrl(SESSIONS_COL, sid));
  if (!sRes.ok) return res.status(404).json({ error: "Không tìm thấy phiên" });
  const sFields = (await sRes.json()).fields || {};

  const createdAt = num(sFields, "createdAt");
  if (str(sFields, "slug") !== slug || (num(sFields, "expiresAt") && now > num(sFields, "expiresAt"))) {
    return res.status(403).json({ error: "Phiên không khớp dữ liệu" });
  }
  if (str(sFields, "ipHash") && str(sFields, "ipHash") !== ipHash) {
    return res.status(403).json({ error: "Sai thiết bị/IP" });
  }
  if (createdAt && now - createdAt < MIN_WAIT_MS) {
    return res.status(429).json({ error: "Vui lòng hoàn thành bước vượt link trước khi xác thực" });
  }

  const fRes = await fetch(docUrl(FILES_COL, slug));
  if (!fRes.ok) {
    return res.status(404).json({ error: `Thiếu file trong Firestore gated_files (slug: ${slug})` });
  }
  const fFields = (await fRes.json()).fields || {};
  const downloadUrl = str(fFields, "url") || str(fFields, "downloadUrl") || str(fFields, "mediafireUrl");
  if (!downloadUrl || !isSafeHttpUrl(downloadUrl)) {
    return res.status(404).json({ error: `File ${slug} thiếu url hợp lệ` });
  }

  const title = str(fFields, "title") || slug;
  const alr = str(fFields, "alr");
  const key = str(fFields, "key");
  const rawGk = str(fFields, "gk");
  const gk = isSafeHttpUrl(rawGk) ? rawGk : "";

  await fetch(docUrl(SESSIONS_COL, sid), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fields: { ...sFields, status: { stringValue: "verified" }, verifiedAt: { integerValue: String(now) } },
    }),
  }).catch(() => {});

  const dlExp = now + 5 * 60 * 1000;
  const dlToken = sign(`dl.${sid}.${slug}.${dlExp}`);

  return res.status(200).json({
    ok: true,
    slug,
    title,
    alr,
    key,
    gk,
    downloadUrl: `/api/dl?sid=${encodeURIComponent(sid)}&slug=${encodeURIComponent(slug)}&exp=${dlExp}&token=${dlToken}`,
  });
}
