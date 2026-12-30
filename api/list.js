const GIST_RAW_URL = process.env.GIST_RAW_URL || "https://gist.githubusercontent.com/mihntruongds-rgb/8f689a72c812a79cc0e1dd497b2aed2f/raw/89947c485241c0f6e472f6323fc1338b352794b1/gistfile1.txt";

export default async function handler(req, res) {
  try {
    const r = await fetch(`${GIST_RAW_URL}?t=${Date.now()}`);
    if (!r.ok) return res.status(502).json({ error: "Không đọc được Gist" });

    const text = await r.text();
    const files = text
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#"))
      .map((line) => {
        const [slug, name, tag, l4sUrl] = line.split("|").map((s) => (s || "").trim());
        return { slug, name: name || slug, tag: tag || "", l4sUrl: l4sUrl || "" };
      })
      .filter((f) => f.slug);

    res.setHeader("Cache-Control", "no-store, max-age=0");
    return res.status(200).json({ files });
  } catch {
    return res.status(500).json({ error: "Lỗi tải danh sách từ Gist" });
  }
}
