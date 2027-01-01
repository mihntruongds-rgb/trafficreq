const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "aether-mihntruong";
const FILES_COL = "gated_files";

const normSlug = (s) =>
  String(s || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "");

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

  const rawSlugs =
    req.method === "GET"
      ? String(req.query?.slugs || "").split(",")
      : Array.isArray(body?.slugs) ? body.slugs : [];

  const slugs = [...new Set(rawSlugs.map(normSlug).filter(Boolean))].slice(0, 80);

  const existing = [];
  await Promise.all(
    slugs.map(async (slug) => {
      const url = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/${FILES_COL}/${encodeURIComponent(slug)}`;
      const r = await fetch(url).catch(() => null);
      if (r && r.ok) existing.push(slug);
    })
  );

  return res.status(200).json({ ok: true, existing });
}
