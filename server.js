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

function normalizeInputRef(rawRef) {
  const cleaned = decodeHtmlEntities(rawRef.trim());
  if (cleaned.startsWith("//")) {
    return `https:${cleaned}`;
  }
  return cleaned;
}

function toProxyUrl(rawRef, baseUrl) {
  if (!rawRef) return rawRef;
  const cleaned = normalizeInputRef(rawRef);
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

function rewriteJs(jsText, baseUrl) {
  if (jsText.includes('data-naproxide-hook="1"')) {
    return jsText;
  }

  let updated = jsText.replace(
    /(["'])(https?:\/\/[^"'\s<>]+|\/\/[^"'\s<>]+)\1/g,
    (_full, quote, urlVal) => {
      const proxied = toProxyUrl(urlVal, baseUrl);
      return `${quote}${proxied}${quote}`;
    }
  );

  updated = updated.replace(
    /(\bfetch\s*\(\s*)(["'])(\/[^"'\s<>]+)\2/g,
    (_full, prefix, quote, relPath) => {
      const proxied = toProxyUrl(relPath, baseUrl);
      return `${prefix}${quote}${proxied}${quote}`;
    }
  );

  updated = updated.replace(
    /(\b(?:window\.)?location(?:\.href)?\s*=\s*)(["'])(\/[^"'\s<>]+)\2/g,
    (_full, prefix, quote, relPath) => {
      const proxied = toProxyUrl(relPath, baseUrl);
      return `${prefix}${quote}${proxied}${quote}`;
    }
  );

  return updated;
}

function buildClientRuntimeHook(upstreamUrl) {
  const safeUpstream = JSON.stringify(upstreamUrl);
  return `<script data-naproxide-hook="1">
(() => {
  const UPSTREAM_BASE = ${safeUpstream};

  function toB64Url(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  function resolveUpstream(input) {
    if (!input) return null;
    const raw = typeof input === "string" ? input.trim() : String(input);
    if (
      !raw ||
      raw.startsWith("#") ||
      /^(data:|blob:|javascript:|mailto:|tel:)/i.test(raw)
    ) {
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
    if (!input) return input;
    const raw = typeof input === "string" ? input.trim() : String(input);
    if (raw.startsWith("/s/")) return input;
    const resolved = resolveUpstream(raw);
    if (!resolved) return input;
    return window.location.origin + "/s/" + toB64Url(resolved);
  }

  function rewriteSrcsetVal(val) {
    if (typeof val !== "string") return val;
    return val
      .split(",")
      .map((part) => {
        const trimmed = part.trim();
        if (!trimmed) return trimmed;
        const m = trimmed.match(/^(\\S+)(\\s+.*)?$/);
        if (!m) return trimmed;
        return \`\${resolveProxy(m[1])}\${m[2] || ""}\`;
      })
      .join(", ");
  }

  function rewriteElementAttrs(el) {
    if (!el || !el.getAttributeNames) return;
    for (const attr of el.getAttributeNames()) {
      const val = el.getAttribute(attr);
      if (!val || typeof val !== "string") continue;

      if (attr === "srcset" || attr === "data-srcset") {
        const rewritten = rewriteSrcsetVal(val);
        if (rewritten !== val) el.setAttribute(attr, rewritten);
        continue;
      }

      const looksLikeUrlAttr =
        attr === "src" ||
        attr === "href" ||
        attr === "poster" ||
        attr === "action" ||
        attr === "xlink:href" ||
        (attr.startsWith("data-") &&
          (/(src|url|href|img|image|bg|hero|poster|media)/i.test(attr) ||
            /^(\\/|https?:\\/\\/|\\/\\/)/.test(val.trim())));

      if (looksLikeUrlAttr) {
        const proxied = resolveProxy(val);
        if (typeof proxied === "string" && proxied !== val) {
          el.setAttribute(attr, proxied);
        }
      }
    }
  }

  function reportUrl(upstreamTarget) {
    try {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage(
          { type: "NAPROXIDE_URL", url: upstreamTarget },
          window.location.origin
        );
      }
    } catch {}
  }

  reportUrl(UPSTREAM_BASE);

  // Hook HTMLImageElement.prototype.src and srcset setters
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
      const proxiedUrl = resolveProxy(input.url);
      return origFetch(new Request(proxiedUrl, input), init);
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

  const origPushState = history.pushState.bind(history);
  history.pushState = function(state, title, url) {
    if (url) {
      const resolved = resolveUpstream(String(url));
      if (resolved) {
        reportUrl(resolved);
        return origPushState(state, title, "/s/" + toB64Url(resolved));
      }
    }
    return origPushState(state, title, url);
  };

  const origReplaceState = history.replaceState.bind(history);
  history.replaceState = function(state, title, url) {
    if (url) {
      const resolved = resolveUpstream(String(url));
      if (resolved) {
        reportUrl(resolved);
        return origReplaceState(state, title, "/s/" + toB64Url(resolved));
      }
    }
    return origReplaceState(state, title, url);
  };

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
    if (!form || !(form instanceof HTMLFormElement)) return;
    if (handleFormNavigation(form)) {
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
    if (anchor.getAttribute("target") === "_blank" || anchor.getAttribute("target") === "_top") {
      anchor.setAttribute("target", "_self");
    }
  }, true);

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === "attributes" && m.target && m.target.nodeType === 1) {
        rewriteElementAttrs(m.target);
      }
      for (const node of m.addedNodes || []) {
        if (!node || node.nodeType !== 1) continue;
        rewriteElementAttrs(node);
        if (node.querySelectorAll) {
          for (const child of node.querySelectorAll("*")) {
            rewriteElementAttrs(child);
          }
        }
      }
    }
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
  });

  document.addEventListener("DOMContentLoaded", () => {
    for (const el of document.querySelectorAll("*")) {
      rewriteElementAttrs(el);
    }
  });
})();
</script>`;
}

function rewriteHtml(htmlText, baseUrl) {
  let effectiveBase = baseUrl;

  const baseMatch = htmlText.match(/<base\b[^>]*href\s*=\s*(["'])([\s\S]*?)\1/i);
  if (baseMatch && baseMatch[2]) {
    try {
      effectiveBase = new URL(normalizeInputRef(baseMatch[2]), baseUrl).toString();
    } catch {
      effectiveBase = baseUrl;
    }
  }

  let updated = htmlText.replace(
    /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi,
    ""
  );

  updated = updated.replace(
    /(<base\b[^>]*\s+href\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, prefix, quote, val) => `${prefix}${quote}${toProxyUrl(val, baseUrl)}${quote}`
  );

  updated = updated.replace(
    /(\s(?:href|src|action|poster|data-src|data-lazy-src|data-original|data-bg|xlink:href)\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, urlVal) => {
      const proxied = toProxyUrl(urlVal, effectiveBase);
      return `${attrPrefix}${quote}${proxied}${quote}`;
    }
  );

  updated = updated.replace(
    /(\s(?:srcset|data-srcset)\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, srcsetVal) => {
      return `${attrPrefix}${quote}${rewriteSrcset(srcsetVal, effectiveBase)}${quote}`;
    }
  );

  updated = updated.replace(
    /(\sstyle\s*=\s*)(["'])([\s\S]*?)\2/gi,
    (_full, attrPrefix, quote, styleVal) => {
      return `${attrPrefix}${quote}${rewriteCss(styleVal, effectiveBase)}${quote}`;
    }
  );

  updated = updated.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_full, openTag, cssBlock, closeTag) => {
      return `${openTag}${rewriteCss(cssBlock, effectiveBase)}${closeTag}`;
    }
  );

  updated = updated.replace(
    /(<script\b(?![^>]*\btype\s*=\s*["']?(?:application\/json|application\/ld\+json|importmap)["']?)[^>]*>)([\s\S]*?)(<\/script>)/gi,
    (_full, openTag, jsBlock, closeTag) => {
      if (!jsBlock.trim() || openTag.includes("data-naproxide-hook")) {
        return `${openTag}${jsBlock}${closeTag}`;
      }
      return `${openTag}${rewriteJs(jsBlock, effectiveBase)}${closeTag}`;
    }
  );

  const hook = buildClientRuntimeHook(effectiveBase);
  if (/<head\b[^>]*>/i.test(updated)) {
    updated = updated.replace(/(<head\b[^>]*>)/i, `$1\n${hook}`);
  } else {
    updated = `${hook}\n${updated}`;
  }

  return updated;
}

function isJavaScriptContentType(contentType) {
  return /(?:application|text)\/(?:x-)?(?:javascript|ecmascript|module)/i.test(
    contentType
  );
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

    if (isJavaScriptContentType(contentType)) {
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
