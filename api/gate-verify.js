import crypto from "crypto";

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "aether-mihntruong";
const SESSIONS_COL = "gate_sessions";
const FILES_COL = "gated_files";
const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;
const MIN_WAIT_MS = Number(process.env.GATE_MIN_WAIT_MS || 0);
const DL_TTL_MS = 5 * 60 * 1000;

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

function parseCookies(header = "") {
  const out = {};
  header.split(";").forEach((pair) => {
    const idx = pair.indexOf("=");
    if (idx === -1) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  });
  return out;
}

const getStr = (fields, k) => fields?.[k]?.stringValue || "";
const getNum = (fields, k) => Number(fields?.[k]?.integerValue || fields?.[k]?.doubleValue || 0);
const getBool = (fields, k) => Boolean(fields?.[k]?.booleanValue);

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
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  const cookies = parseCookies(req.headers.cookie || "");
  const q = req.query || {};

  const sid = String(body?.sid || q.sid || cookies.l4s_sid || "").trim();
  const slug = String(body?.slug || q.slug || cookies.l4s_slug || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "");
  const exp = Number(body?.exp || q.exp || cookies.l4s_exp || 0);
  const sig = String(body?.sig || q.sig || cookies.l4s_sig || "").trim();

  if (!sid || !slug || !exp || !sig) {
    return res.status(400).json({ ok: false, error: "Thiếu tham số xác thực" });
  }

  const now = Date.now();
  if (now > exp) {
    return res.status(403).json({ ok: false, error: "Phiên đã hết hạn" });
  }

  const ipHash = sha(getIp(req)).slice(0, 32);
  const expectedSig = sign(`${sid}.${slug}.${exp}.${ipHash}`);
  if (sig !== expectedSig) {
    return res.status(403).json({ ok: false, error: "Sai chữ ký hoặc lệch IP" });
  }

  try {
    const sessRes = await fetch(docUrl(SESSIONS_COL, sid));
    if (!sessRes.ok) {
      return res.status(404).json({ ok: false, error: "Không tìm thấy phiên" });
    }
    const sessDoc = await sessRes.json();
    const sf = sessDoc.fields || {};

    if (getStr(sf, "slug") !== slug) {
      return res.status(403).json({ ok: false, error: "Slug không khớp phiên" });
    }
    if (getBool(sf, "used")) {
      return res.status(403).json({ ok: false, error: "Phiên đã được sử dụng" });
    }
    if (now > getNum(sf, "expiresAt")) {
      return res.status(403).json({ ok: false, error: "Phiên đã hết hạn trên server" });
    }
    if (MIN_WAIT_MS > 0 && now - getNum(sf, "createdAt") < MIN_WAIT_MS) {
      const waitSec = Math.ceil((MIN_WAIT_MS - (now - getNum(sf, "createdAt"))) / 1000);
      return res.status(429).json({ ok: false, error: `Vui lòng chờ thêm ${waitSec}s` });
    }

    const fileRes = await fetch(docUrl(FILES_COL, slug));
    if (!fileRes.ok) {
      return res.status(404).json({ ok: false, error: `Chưa cấu hình file (slug: ${slug})` });
    }
    const fileDoc = await fileRes.json();
    const ff = fileDoc.fields || {};

    const dlExp = now + DL_TTL_MS;
    const dlSig = sign(`dl.${sid}.${slug}.${dlExp}.${ipHash}`);
    const downloadUrl = `/api/dl?sid=${encodeURIComponent(sid)}&slug=${encodeURIComponent(slug)}&exp=${dlExp}&sig=${dlSig}`;

    return res.status(200).json({
      ok: true,
      slug,
      title: getStr(ff, "title") || slug,
      alr: getStr(ff, "alr"),
      key: getStr(ff, "key"),
      gk: getStr(ff, "gk"),
      downloadUrl,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || "Lỗi server" });
  }
}
