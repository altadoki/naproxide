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

const SKIP_SCHEME_RE = /^(data:|blob:|javascript:|mailto:|tel:)/i;
const HTTP_SCHEME_RE = /^https?:/i;
const BASE_TAG_RE = /<base\b[^>]*href\s*=\s*(["'])([\s\S]*?)\1/i;
const CSP_META_RE =
  /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi;
const BASE_HREF_RE = /(<base\b[^>]*\s+href\s*=\s*)(["'])([\s\S]*?)\2/gi;
const URL_ATTR_RE =
  /(\s(?:href|src|action|poster|data-src|data-lazy-src|data-original|data-bg|xlink:href)\s*=\s*)(["'])([\s\S]*?)\2/gi;
const SRCSET_ATTR_RE =
  /(\s(?:srcset|data-srcset)\s*=\s*)(["'])([\s\S]*?)\2/gi;
const STYLE_ATTR_RE = /(\sstyle\s*=\s*)(["'])([\s\S]*?)\2/gi;
const STYLE_TAG_RE = /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi;
const CSS_URL_RE = /url\(\s*(['"]?)([^'"()]+)\1\s*\)/gi;
const CSS_IMPORT_RE = /@import\s+(['"])([^'"]+)\1/gi;

const PROXY_URL_CACHE = new Map();
const MAX_CACHE_SIZE = 5000;

function cacheSet(map, key, value) {
  if (map.size >= MAX_CACHE_SIZE) {
    const oldestKey = map.keys().next().value;
    map.delete(oldestKey);
  }
  map.set(key, value);
  return value;
}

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
  const mod = base64.length % 4;
  if (mod === 2) base64 += "==";
  else if (mod === 3) base64 += "=";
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
    .replace(/&#38;/gi, "&")
    .replace(/&quot;/gi, '"');
}

@@ -219,9 +219,7 @@
  }

  function rewriteElementAttrs(el) {
    if (!el || !el.getAttributeNames || (el.dataset && el.dataset.naproxideDone === "1")) {
      return;
    }
    if (!el || !el.getAttributeNames) return;
    for (const attr of el.getAttributeNames()) {
      const val = el.getAttribute(attr);
      if (!val) continue;
@@ -247,7 +245,6 @@
        if (proxied !== val) el.setAttribute(attr, proxied);
      }
    }
    if (el.dataset) el.dataset.naproxideDone = "1";
  }

  function reportUrl(upstreamTarget) {
@@ -397,207 +394,229 @@

  const observer = new MutationObserver((mutations) => {
    for (let i = 0; i < mutations.length; i++) {
      const added = mutations[i].addedNodes;
      for (let j = 0; j < added.length; j++) {
        scheduleRewrite(added[j]);
      const m = mutations[i];
      if (m.type === "attributes") {
        scheduleRewrite(m.target);
      } else {
        const added = m.addedNodes;
        for (let j = 0; j < added.length; j++) {
          scheduleRewrite(added[j]);
        }
      }
    }
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: [
      "src",
      "href",
      "poster",
      "action",
      "xlink:href",
      "srcset",
      "data-src",
      "data-srcset",
      "data-lazy-src",
      "data-original",
      "data-bg",
      "data-image",
      "data-hero",
      "data-poster",
    ],
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => scheduleRewrite(document.documentElement), { once: true });
  } else {
    scheduleRewrite(document.documentElement);
  }
})();
</script>`;
}

function rewriteHtml(htmlText, baseUrl) {
  let effectiveBase = baseUrl;

  BASE_TAG_RE.lastIndex = 0;
  const baseMatch = htmlText.match(BASE_TAG_RE);
  if (baseMatch && baseMatch[2]) {
    try {
      effectiveBase = new URL(
        normalizeInputRef(baseMatch[2]),
        baseUrl
      ).toString();
    } catch {
      effectiveBase = baseUrl;
    }
  }

  CSP_META_RE.lastIndex = 0;
  BASE_HREF_RE.lastIndex = 0;
  URL_ATTR_RE.lastIndex = 0;
  SRCSET_ATTR_RE.lastIndex = 0;
  STYLE_ATTR_RE.lastIndex = 0;
  STYLE_TAG_RE.lastIndex = 0;

  let updated = htmlText
    .replace(CSP_META_RE, "")
    .replace(
      BASE_HREF_RE,
      (_full, prefix, quote, val) =>
        `${prefix}${quote}${toProxyUrl(val, baseUrl)}${quote}`
    )
    .replace(URL_ATTR_RE, (_full, attrPrefix, quote, urlVal) => {
      return `${attrPrefix}${quote}${toProxyUrl(urlVal, effectiveBase)}${quote}`;
    })
    .replace(SRCSET_ATTR_RE, (_full, attrPrefix, quote, srcsetVal) => {
      return `${attrPrefix}${quote}${rewriteSrcset(srcsetVal, effectiveBase)}${quote}`;
    })
    .replace(STYLE_ATTR_RE, (_full, attrPrefix, quote, styleVal) => {
      return `${attrPrefix}${quote}${rewriteCss(styleVal, effectiveBase)}${quote}`;
    })
    .replace(STYLE_TAG_RE, (_full, openTag, cssBlock, closeTag) => {
      return `${openTag}${rewriteCss(cssBlock, effectiveBase)}${closeTag}`;
    });

  const hook = buildClientRuntimeHook(effectiveBase);
  const headIdx = updated.search(/<head\b[^>]*>/i);
  if (headIdx !== -1) {
    const closeBracket = updated.indexOf(">", headIdx);
    if (closeBracket !== -1) {
      return `${updated.slice(0, closeBracket + 1)}\n${hook}${updated.slice(closeBracket + 1)}`;
    }
  }

  return `${hook}\n${updated}`;
}

function attachIncomingQueryParams(decodedUrl, reqQuery) {
  if (!reqQuery || typeof reqQuery !== "object") return decodedUrl;
  const keys = Object.keys(reqQuery);
  if (keys.length === 0) return decodedUrl;

  try {
    const target = new URL(decodedUrl);
    for (const key of keys) {
      const val = reqQuery[key];
      if (Array.isArray(val)) {
        target.searchParams.delete(key);
        for (const item of val) {
          target.searchParams.append(key, String(item));
        }
      } else if (val !== undefined) {
        target.searchParams.set(key, String(val));
      }
    }
    return target.toString();
  } catch {
    return decodedUrl;
  }
}

async function handleProxyRequest(req, res, rawTargetUrl) {
  if (!rawTargetUrl) {
    return res.status(400).json({ error: "Missing target URL" });
  }

  let parsed;
  try {
    parsed = new URL(normalizeInputRef(rawTargetUrl));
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
    const headerVal = req.header(h);
    if (headerVal) forwardHeaders[h] = headerVal;
  }
  const targetOrigin = req.header("x-target-origin");
  if (targetOrigin) {
    forwardHeaders["Origin"] = targetOrigin;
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
  const mergedUrl = attachIncomingQueryParams(decodedUrl, req.query);
  return handleProxyRequest(req, res, mergedUrl);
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
