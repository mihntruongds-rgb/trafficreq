const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "aether-mihntruong";
const FILES_COL = "gated_files";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  const slugs = Array.isArray(body?.slugs)
    ? [...new Set(body.slugs.map((s) => String(s || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "")).filter(Boolean))].slice(0, 80)
    : [];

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
