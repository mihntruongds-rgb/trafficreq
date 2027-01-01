import crypto from "crypto";

const PROJECT_ID = "aether-mihntruong";
const SESSIONS_COL = "gate_sessions";
const FILES_COL = "gated_files";
const SALT = process.env.TOKEN_SALT || "change_me_salt";
const SIGN_SECRET = process.env.GATE_SIGN_SECRET || SALT;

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

export default async function handler(req, res) {
  if (req.method !== "GET") return res.status(405).send("Method not allowed");

  const sid = String(req.query.sid || "");
  const slug = String(req.query.slug || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
  const exp = Number(req.query.exp || 0);
  const token = String(req.query.token || "");
  const now = Date.now();

  if (!sid || !slug || !exp || !token) return res.status(400).send("Missing params");
  if (now > exp) return res.status(410).send("Download link expired");
  if (!safeEqualHex(token, sign(`dl.${sid}.${slug}.${exp}`))) return res.status(403).send("Invalid token");

  const sRes = await fetch(docUrl(SESSIONS_COL, sid));
  if (!sRes.ok) return res.status(404).send("Session not found");
  const sFields = (await sRes.json()).fields || {};
  if (str(sFields, "status") !== "verified" || str(sFields, "slug") !== slug) {
    return res.status(403).send("Session not verified");
  }

  const fRes = await fetch(docUrl(FILES_COL, slug));
  if (!fRes.ok) return res.status(404).send("File not found");
  const fFields = (await fRes.json()).fields || {};
  const url = str(fFields, "url") || str(fFields, "downloadUrl") || str(fFields, "mediafireUrl");
  if (!/^https?:\/\//i.test(url)) return res.status(400).send("Invalid target URL");

  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  return res.redirect(302, url);
}
