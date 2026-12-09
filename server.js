import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

function setCorsHeaders(res) {
  res.set({
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Requested-With, X-Target-Origin, X-Target-Referer",
    "Access-Control-Expose-Headers": "*",
  });
}

// Preflight handler
app.options("*", (req, res) => {
  setCorsHeaders(res);
  res.sendStatus(204);
});

// Serve Naproxide UI on /
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Status route
app.get("/api/health", (req, res) => {
  setCorsHeaders(res);
  res.status(200).json({
    service: "naproxide",
    status: "ok",
    usage: "GET or POST /proxy?url=https://...",
  });
});

// Main proxy route
app.all("/proxy", async (req, res) => {
  setCorsHeaders(res);

  const targetUrl = req.query.url;
  if (!targetUrl) {
    return res.status(400).json({ error: "Missing ?url= query parameter" });
  }

  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return res.status(400).json({ error: "Invalid URL" });
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return res
      .status(400)
      .json({ error: "Only http and https URLs are allowed" });
  }

  const forwardHeaders = {
    "User-Agent": "Mozilla/5.0",
  };

  if (req.header("content-type")) {
    forwardHeaders["Content-Type"] = req.header("content-type");
  }
  if (req.header("authorization")) {
    forwardHeaders["Authorization"] = req.header("authorization");
  }
  if (req.header("x-target-origin")) {
    forwardHeaders["Origin"] = req.header("x-target-origin");
  }
  if (req.header("x-target-referer")) {
    forwardHeaders["Referer"] = req.header("x-target-referer");
  }

  const fetchOptions = {
    method: req.method,
    headers: forwardHeaders,
  };

  if (!["GET", "HEAD"].includes(req.method) && req.body !== undefined) {
    fetchOptions.body =
      typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  }

  try {
    const upstream = await fetch(parsed.toString(), fetchOptions);
    const buffer = Buffer.from(await upstream.arrayBuffer());

    const contentType =
      upstream.headers.get("content-type") || "application/octet-stream";
    res.set("Content-Type", contentType);
    res.status(upstream.status).send(buffer);
  } catch (err) {
    res.status(502).json({
      error: "Failed to fetch target URL",
      details: err.message,
    });
  }
});

if (!process.env.VERCEL) {
  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, () => {
    console.log(`Naproxide running locally on http://localhost:${PORT}`);
  });
}

export default app;
