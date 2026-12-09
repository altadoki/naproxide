import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const BLOCKED_RESPONSE_HEADERS = new Set([
  "x-frame-options",
  "content-security-policy",
  "content-security-policy-report-only",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
  "content-encoding",
  "content-length",
  "transfer-encoding",
]);

function setCorsHeaders(res) {
  res.set({
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Requested-With, X-Target-Origin, X-Target-Referer",
    "Access-Control-Expose-Headers": "*",
  });
}

app.use((req, res, next) => {
  setCorsHeaders(res);
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/api/health", (req, res) => {
  res.status(200).json({ service: "naproxide", status: "ok" });
});

function decodeTargetParam(encoded) {
  if (!encoded || typeof encoded !== "string") return null;
  let base64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  try {
    return Buffer.from(base64, "base64").toString("utf8");
  } catch {
    return null;
  }
}

function encodeTargetParam(targetUrl) {
  return Buffer.from(targetUrl, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeHtmlEntities(str) {
  return str
    .replace(/&amp;/gi, "&")
    .replace(/&#38;/g, "&")
    .replace(/&quot;/gi, '"');
}

function toProxyUrl(rawRef, baseUrl) {
  if (!rawRef) return rawRef;
  const cleaned = decodeHtmlEntities(rawRef.trim());
  if (
    !cleaned ||
    cleaned.startsWith("#") ||
    /^(data:|blob:|javascript:|mailto:|tel:)/i.test(cleaned)
  ) {
    return rawRef;
  }

  try {
    const resolved = new URL(cleaned, baseUrl).toString();
    if (!/^https?:/i.test(resolved)) return rawRef;
    return `/s/${encodeTargetParam(resolved)}`;
  } catch {
    return rawRef;
  }
}

function rewriteSrcset(srcsetValue, baseUrl) {
  return srcsetValue
    .split(",")
    .map((entry) => {
      const part = entry.trim();
      if (!part) return part;
      const match = part.match(/^(\S+)(\s+.*)?$/);
      if (!match) return part;
      const proxied = toProxyUrl(match[1], baseUrl);
      return `${proxied}${match[2] || ""}`;
    })
    .join(", ");
}

function rewriteCss(cssText, baseUrl) {
  let updated = cssText.replace(
    /url\(\s*(['"]?)([^'"()]+)\1\s*\)/gi,
    (_full, quote, urlVal) => {
      const proxied = toProxyUrl(urlVal, baseUrl);
      return `url(${quote}${proxied}${quote})`;
    }
  );

  updated = updated.replace(
    /@import\s+(['"])([^'"]+)\1/gi,
    (_full, quote, urlVal) => {
      const proxied = toProxyUrl(urlVal, baseUrl);
      return `@import ${quote}${proxied}${quote}`;
    }
  );

  return updated;
}

function rewriteHtml(htmlText, baseUrl) {
  // Strip restrictive CSP / Referrer meta tags that block images or subresources
  let updated = htmlText.replace(
    /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi,
    ""
  );

  // Rewrite standard + lazy-loaded image/logo/link attributes
  updated = updated.replace(
    /(\s(?:href|src|action|poster|data-src|data-lazy-src|data-original|data-bg|xlink:href)\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, urlVal) => {
      const proxied = toProxyUrl(urlVal, baseUrl);
      return `${attrPrefix}${quote}${proxied}${quote}`;
    }
  );

  // Rewrite srcset and data-srcset attributes (used heavily for responsive logos & images)
  updated = updated.replace(
    /(\s(?:srcset|data-srcset)\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, srcsetVal) => {
      return `${attrPrefix}${quote}${rewriteSrcset(srcsetVal, baseUrl)}${quote}`;
    }
  );

  // Rewrite inline style="..." url(...)
  updated = updated.replace(
    /(\sstyle\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, styleVal) => {
      return `${attrPrefix}${quote}${rewriteCss(styleVal, baseUrl)}${quote}`;
    }
  );

  // Rewrite <style>...</style> blocks
  updated = updated.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_full, openTag, cssBlock, closeTag) => {
      return `${openTag}${rewriteCss(cssBlock, baseUrl)}${closeTag}`;
    }
  );

  return updated;
}

async function handleProxyRequest(req, res, rawTargetUrl) {
  if (!rawTargetUrl) {
    return res.status(400).json({ error: "Missing target URL" });
  }

  let parsed;
  try {
    parsed = new URL(rawTargetUrl);
  } catch {
    return res.status(400).json({ error: "Invalid URL" });
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return res
      .status(400)
      .json({ error: "Only http and https are allowed" });
  }

  const forwardHeaders = {
    "User-Agent":
      req.header("user-agent") ||
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    Accept: req.header("accept") || "*/*",
    Referer: req.header("x-target-referer") || `${parsed.origin}/`,
  };

  for (const h of ["content-type", "authorization", "range"]) {
    if (req.header(h)) forwardHeaders[h] = req.header(h);
  }
  if (req.header("x-target-origin")) {
    forwardHeaders["Origin"] = req.header("x-target-origin");
  }

  const fetchOptions = {
    method: req.method,
    headers: forwardHeaders,
    redirect: "follow",
  };

  if (!["GET", "HEAD"].includes(req.method)) {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    if (chunks.length > 0) {
      fetchOptions.body = Buffer.concat(chunks);
    }
  }

  try {
    const upstream = await fetch(parsed.toString(), fetchOptions);
    const effectiveUrl = upstream.url || parsed.toString();
    const contentType = upstream.headers.get("content-type") || "";
    const bodyBuffer = Buffer.from(await upstream.arrayBuffer());

    res.status(upstream.status);
    for (const [key, value] of upstream.headers.entries()) {
      if (!BLOCKED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    }

    if (contentType.includes("text/html")) {
      const html = bodyBuffer.toString("utf8");
      return res.send(rewriteHtml(html, effectiveUrl));
    }

    if (contentType.includes("text/css")) {
      const css = bodyBuffer.toString("utf8");
      return res.send(rewriteCss(css, effectiveUrl));
    }

    return res.send(bodyBuffer);
  } catch (err) {
    return res.status(502).json({
      error: "Failed to fetch target URL",
      details: err.message,
    });
  }
}

app.all("/s/:encoded", async (req, res) => {
  const decodedUrl = decodeTargetParam(req.params.encoded);
  if (!decodedUrl) {
    return res.status(400).json({ error: "Invalid encoded target" });
  }
  return handleProxyRequest(req, res, decodedUrl);
});

app.all("/proxy", async (req, res) => {
  return handleProxyRequest(req, res, req.query.url);
});

if (!process.env.VERCEL) {
  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, () => {
    console.log(`Naproxide running locally on http://localhost:${PORT}`);
  });
}

export default app;
