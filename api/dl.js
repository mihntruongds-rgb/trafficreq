import crypto from "crypto";

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "aether-mihntruong";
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
  return crypto.createHash("sha256").update(payload).digest("hex").slice(0, 24);
}

const getStr = (fields, k) => fields?.[k]?.stringValue || "";
const getBool = (fields, k) => Boolean(fields?.[k]?.booleanValue);

const docUrl = (col, id) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${col}/${encodeURIComponent(id)}`;

export default async function handler(req, res) {
  if (req.method !== "GET") return res.status(405).send("Method not allowed");

  const sid = String(req.query?.sid || "").trim();
  const slug = String(req.query?.slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const exp = Number(req.query?.exp || 0);
  const sig = String(req.query?.sig || "").trim();

  if (!sid || !slug || !exp || !sig) {
    return res.status(400).send("Thiếu tham số tải");
  }

  const now = Date.now();
  if (now > exp) {
    return res.status(403).send("Link tải đã hết hạn");
  }

  const ipHash = sha(getIp(req)).slice(0, 32);
  const expectedSig = crypto
    .createHmac("sha256", SIGN_SECRET)
    .update(`dl.${sid}.${slug}.${exp}.${ipHash}`)
    .digest("hex")
    .slice(0, 24);

  if (sig !== expectedSig) {
    return res.status(403).send("Chữ ký không hợp lệ hoặc lệch IP");
  }

  try {
    const sessRes = await fetch(docUrl(SESSIONS_COL, sid));
    if (!sessRes.ok) return res.status(404).send("Không tìm thấy phiên");
    const sessDoc = await sessRes.json();
    if (getBool(sessDoc.fields, "used")) {
      return res.status(403).send("Link tải này đã được sử dụng");
    }

    const fileRes = await fetch(docUrl(FILES_COL, slug));
    if (!fileRes.ok) return res.status(404).send("Không tìm thấy file");
    const fileDoc = await fileRes.json();
    const targetUrl = getStr(fileDoc.fields, "url");
    if (!/^https?:\/\//i.test(targetUrl)) {
      return res.status(500).send("URL tải chưa hợp lệ");
    }

    // Đánh dấu đã dùng (nếu Rules cho phép update)
    await fetch(`${docUrl(SESSIONS_COL, sid)}?updateMask.fieldPaths=used&updateMask.fieldPaths=usedAt`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          used: { booleanValue: true },
          usedAt: { integerValue: String(now) },
        },
      }),
    }).catch(() => {});

    return res.redirect(302, targetUrl);
  } catch (err) {
    return res.status(500).send(err?.message || "Lỗi server");
  }
}
