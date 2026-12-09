import express from "express";
import path from "node:path";
import { Readable } from "node:stream";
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
const SCRIPT_TAG_RE =
  /(<script\b(?![^>]*\btype\s*=\s*["']?(?:application\/json|application\/ld\+json|importmap)["']?)[^>]*>)([\s\S]*?)(<\/script>)/gi;
const CSS_URL_RE = /url\(\s*(['"]?)([^'"()]+)\1\s*\)/gi;
const CSS_IMPORT_RE = /@import\s+(['"])([^'"]+)\1/gi;
const JS_ABS_URL_RE = /(["'])(https?:\/\/[^"'\s<>]+|\/\/[^"'\s<>]+)\1/g;
const JS_FETCH_REL_RE = /(\bfetch\s*\(\s*)(["'])(\/[^"'\s<>]+)\2/g;
const JS_LOC_REL_RE =
  /(\b(?:window\.)?location(?:\.href)?\s*=\s*)(["'])(\/[^"'\s<>]+)\2/g;
const JS_CONTENT_TYPE_RE =
  /(?:application|text)\/(?:x-)?(?:javascript|ecmascript|module)/i;

// Bounded caches to avoid repeating URL parsing and base64 encoding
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
    .replace(/&quot;/gi, '"');
}

function normalizeInputRef(rawRef) {
  const cleaned = decodeHtmlEntities(rawRef.trim());
  return cleaned.startsWith("//") ? `https:${cleaned}` : cleaned;
}

function toProxyUrl(rawRef, baseUrl) {
  if (!rawRef) return rawRef;
  const cacheKey = `${baseUrl}\0${rawRef}`;
  const cached = PROXY_URL_CACHE.get(cacheKey);
  if (cached !== undefined) return cached;

  const cleaned = normalizeInputRef(rawRef);
  if (
    !cleaned ||
    cleaned.startsWith("#") ||
    SKIP_SCHEME_RE.test(cleaned)
  ) {
    return cacheSet(PROXY_URL_CACHE, cacheKey, rawRef);
  }

  try {
    const resolved = new URL(cleaned, baseUrl).toString();
    if (!HTTP_SCHEME_RE.test(resolved)) {
      return cacheSet(PROXY_URL_CACHE, cacheKey, rawRef);
    }
    return cacheSet(
      PROXY_URL_CACHE,
      cacheKey,
      `/s/${encodeTargetParam(resolved)}`
    );
  } catch {
    return cacheSet(PROXY_URL_CACHE, cacheKey, rawRef);
  }
}

function rewriteSrcset(srcsetValue, baseUrl) {
  return srcsetValue
    .split(",")
    .map((entry) => {
      const part = entry.trim();
      if (!part) return part;
      const spaceIdx = part.search(/\s/);
      if (spaceIdx === -1) return toProxyUrl(part, baseUrl);
      const urlPart = part.slice(0, spaceIdx);
      const descPart = part.slice(spaceIdx);
      return `${toProxyUrl(urlPart, baseUrl)}${descPart}`;
    })
    .join(", ");
}

function rewriteCss(cssText, baseUrl) {
  CSS_URL_RE.lastIndex = 0;
  CSS_IMPORT_RE.lastIndex = 0;
  return cssText
    .replace(CSS_URL_RE, (_full, quote, urlVal) => {
      return `url(${quote}${toProxyUrl(urlVal, baseUrl)}${quote})`;
    })
    .replace(CSS_IMPORT_RE, (_full, quote, urlVal) => {
      return `@import ${quote}${toProxyUrl(urlVal, baseUrl)}${quote}`;
    });
}

function rewriteJs(jsText, baseUrl) {
  if (jsText.includes('data-naproxide-hook="1"')) {
    return jsText;
  }

  JS_ABS_URL_RE.lastIndex = 0;
  JS_FETCH_REL_RE.lastIndex = 0;
  JS_LOC_REL_RE.lastIndex = 0;

  return jsText
    .replace(JS_ABS_URL_RE, (_full, quote, urlVal) => {
      return `${quote}${toProxyUrl(urlVal, baseUrl)}${quote}`;
    })
    .replace(JS_FETCH_REL_RE, (_full, prefix, quote, relPath) => {
      return `${prefix}${quote}${toProxyUrl(relPath, baseUrl)}${quote}`;
    })
    .replace(JS_LOC_REL_RE, (_full, prefix, quote, relPath) => {
      return `${prefix}${quote}${toProxyUrl(relPath, baseUrl)}${quote}`;
    });
}

function buildClientRuntimeHook(upstreamUrl) {
  const safeUpstream = JSON.stringify(upstreamUrl);
  return `<script data-naproxide-hook="1">
(() => {
  const UPSTREAM_BASE = ${safeUpstream};
  const origin = window.location.origin;
  const cache = new Map();

  function toB64Url(str) {
    const bytes = new TextEncoder().encode(str);
    const chunkSize = 0x8000;
    const chunks = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(chunks.join("")).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  function resolveUpstream(input) {
    if (!input) return null;
    const raw = typeof input === "string" ? input.trim() : String(input);
    if (!raw || raw.startsWith("#") || /^(data:|blob:|javascript:|mailto:|tel:)/i.test(raw)) {
      return null;
    }
    const normalized = raw.startsWith("//") ? "https:" + raw : raw;
    try {
      const resolved = new URL(normalized, UPSTREAM_BASE).toString();
      return /^https?:/i.test(resolved) ? resolved : null;
    } catch {
      return null;
    }
  }

  function resolveProxy(input) {
    if (!input || typeof input !== "string") return input;
    const hit = cache.get(input);
    if (hit !== undefined) return hit;

    const raw = input.trim();
    if (!raw || raw.startsWith("/s/")) {
      cache.set(input, input);
      return input;
    }
    const resolved = resolveUpstream(raw);
    const out = resolved ? origin + "/s/" + toB64Url(resolved) : input;
    if (cache.size < 4000) cache.set(input, out);
    return out;
  }

  function rewriteSrcsetVal(val) {
    if (typeof val !== "string") return val;
    return val
      .split(",")
      .map((part) => {
        const trimmed = part.trim();
        if (!trimmed) return trimmed;
        const idx = trimmed.search(/\\s/);
        if (idx === -1) return resolveProxy(trimmed);
        return resolveProxy(trimmed.slice(0, idx)) + trimmed.slice(idx);
      })
      .join(", ");
  }

  function rewriteElementAttrs(el) {
    if (!el || !el.getAttributeNames || el.dataset && el.dataset.naproxideDone === "1") {
      return;
    }
    for (const attr of el.getAttributeNames()) {
      const val = el.getAttribute(attr);
      if (!val) continue;

      if (attr === "srcset" || attr === "data-srcset") {
        const rewritten = rewriteSrcsetVal(val);
        if (rewritten !== val) el.setAttribute(attr, rewritten);
        continue;
      }

      const isTracked =
        attr === "src" ||
        attr === "href" ||
        attr === "poster" ||
        attr === "action" ||
        attr === "xlink:href" ||
        (attr.startsWith("data-") &&
          (/(src|url|href|img|image|bg|hero|poster|media)/i.test(attr) ||
            /^(\\/|https?:\\/\\/|\\/\\/)/.test(val.trim())));

      if (isTracked) {
        const proxied = resolveProxy(val);
        if (proxied !== val) el.setAttribute(attr, proxied);
      }
    }
    if (el.dataset) el.dataset.naproxideDone = "1";
  }

  function reportUrl(upstreamTarget) {
    try {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage({ type: "NAPROXIDE_URL", url: upstreamTarget }, origin);
      }
    } catch {}
  }

  reportUrl(UPSTREAM_BASE);

  const imgSrcDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
  if (imgSrcDesc && imgSrcDesc.set) {
    Object.defineProperty(HTMLImageElement.prototype, "src", {
      get: imgSrcDesc.get,
      set(val) {
        return imgSrcDesc.set.call(this, resolveProxy(val));
      },
      configurable: true,
    });
  }

  const imgSrcsetDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "srcset");
  if (imgSrcsetDesc && imgSrcsetDesc.set) {
    Object.defineProperty(HTMLImageElement.prototype, "srcset", {
      get: imgSrcsetDesc.get,
      set(val) {
        return imgSrcsetDesc.set.call(this, rewriteSrcsetVal(val));
      },
      configurable: true,
    });
  }

  const origFetch = window.fetch.bind(window);
  window.fetch = function(input, init) {
    if (typeof input === "string" || input instanceof URL) {
      return origFetch(resolveProxy(input.toString()), init);
    }
    if (input && typeof input === "object" && "url" in input) {
      return origFetch(new Request(resolveProxy(input.url), input), init);
    }
    return origFetch(input, init);
  };

  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    return origOpen.call(this, method, resolveProxy(url), ...rest);
  };

  const origWindowOpen = window.open.bind(window);
  window.open = function(url, target, features) {
    return origWindowOpen(url ? resolveProxy(url) : url, target, features);
  };

  function handleHistory(origFn, state, title, url) {
    if (url) {
      const resolved = resolveUpstream(String(url));
      if (resolved) {
        reportUrl(resolved);
        return origFn(state, title, "/s/" + toB64Url(resolved));
      }
    }
    return origFn(state, title, url);
  }

  const origPushState = history.pushState.bind(history);
  const origReplaceState = history.replaceState.bind(history);
  history.pushState = (s, t, u) => handleHistory(origPushState, s, t, u);
  history.replaceState = (s, t, u) => handleHistory(origReplaceState, s, t, u);

  function handleFormNavigation(form) {
    const method = (form.getAttribute("method") || "GET").toUpperCase();
    const rawAction = form.getAttribute("action") || UPSTREAM_BASE;
    const baseTarget = resolveUpstream(rawAction) || UPSTREAM_BASE;
    const params = new URLSearchParams(new FormData(form));

    if (method === "GET") {
      const targetUrl = new URL(baseTarget);
      for (const [k, v] of params.entries()) {
        targetUrl.searchParams.set(k, v);
      }
      const fullTarget = targetUrl.toString();
      reportUrl(fullTarget);
      window.location.href = resolveProxy(fullTarget);
      return true;
    }

    form.setAttribute("action", resolveProxy(baseTarget));
    return false;
  }

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (form instanceof HTMLFormElement && handleFormNavigation(form)) {
      e.preventDefault();
    }
  }, true);

  const origFormSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function() {
    if (handleFormNavigation(this)) return;
    return origFormSubmit.call(this);
  };

  document.addEventListener("click", (e) => {
    const anchor = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!anchor) return;
    const href = anchor.getAttribute("href");
    if (!href || href.startsWith("#")) return;
    const proxied = resolveProxy(href);
    if (typeof proxied === "string" && proxied !== href) {
      anchor.setAttribute("href", proxied);
    }
    const tgt = anchor.getAttribute("target");
    if (tgt === "_blank" || tgt === "_top") {
      anchor.setAttribute("target", "_self");
    }
  }, true);

  const pendingNodes = new Set();
  let rafId = 0;

  function flushPending() {
    rafId = 0;
    const nodes = Array.from(pendingNodes);
    pendingNodes.clear();
    for (const node of nodes) {
      if (!node.isConnected) continue;
      rewriteElementAttrs(node);
      if (node.querySelectorAll) {
        const kids = node.querySelectorAll("[src],[href],[poster],[srcset],[data-src],[data-srcset]");
        for (let i = 0; i < kids.length; i++) {
          rewriteElementAttrs(kids[i]);
        }
      }
    }
  }

  function scheduleRewrite(node) {
    if (!node || node.nodeType !== 1) return;
    if (node.dataset) node.dataset.naproxideDone = "";
    pendingNodes.add(node);
    if (!rafId) {
      rafId = requestAnimationFrame(flushPending);
    }
  }

  const observer = new MutationObserver((mutations) => {
    for (let i = 0; i < mutations.length; i++) {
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
  SCRIPT_TAG_RE.lastIndex = 0;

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
    })
    .replace(SCRIPT_TAG_RE, (_full, openTag, jsBlock, closeTag) => {
      if (!jsBlock.trim() || openTag.includes("data-naproxide-hook")) {
        return `${openTag}${jsBlock}${closeTag}`;
      }
      return `${openTag}${rewriteJs(jsBlock, effectiveBase)}${closeTag}`;
    });

  const hook = buildClientRuntimeHook(effectiveBase);
  const headIdx = updated.search(/<head\b[^>]*>/i);
  if (headIdx !== -1) {
    const closeBracket = updated.indexOf(">", headIdx);
    if (closeBracket !== -1) {
      updated = `${updated.slice(0, closeBracket + 1)}\n${hook}${updated.slice(closeBracket + 1)}`;
      return updated;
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

    res.status(upstream.status);
    for (const [key, value] of upstream.headers.entries()) {
      if (!BLOCKED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    }

    if (contentType.includes("text/html")) {
      const html = Buffer.from(await upstream.arrayBuffer()).toString("utf8");
      return res.send(rewriteHtml(html, effectiveUrl));
    }

    if (contentType.includes("text/css")) {
      const css = Buffer.from(await upstream.arrayBuffer()).toString("utf8");
      return res.send(rewriteCss(css, effectiveUrl));
    }

    if (JS_CONTENT_TYPE_RE.test(contentType)) {
      const js = Buffer.from(await upstream.arrayBuffer()).toString("utf8");
      return res.send(rewriteJs(js, effectiveUrl));
    }

    if (upstream.body) {
      return Readable.fromWeb(upstream.body).pipe(res);
    }

    const bodyBuffer = Buffer.from(await upstream.arrayBuffer());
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
