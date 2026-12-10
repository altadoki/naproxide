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
const MAX_CACHE_SIZE = 6000;
const DIRECT_TIMEOUT_MS = 9000;
const TURBO_HOP_TIMEOUT_MS = 1400;

// 50+ CORS / proxy unblocker templates.
// {url} = raw encoded URI component, {raw} = full URL string
const TURBO_UNBLOCKERS = [
  "https://api.allorigins.win/raw?url={url}",
  "https://api.allorigins.win/get?url={url}",
  "https://corsproxy.io/?{url}",
  "https://corsproxy.org/?{url}",
  "https://thingproxy.freeboard.io/fetch/{raw}",
  "https://api.codetabs.com/v1/proxy?quest={url}",
  "https://cors.bridged.cc/{raw}",
  "https://cors.x2u.in/{raw}",
  "https://cors.lol/{raw}",
  "https://proxy.cors.sh/{raw}",
  "https://cors-anywhere.herokuapp.com/{raw}",
  "https://crossorigin.me/{raw}",
  "https://yacdn.org/proxy/{raw}",
  "https://jsonp.afeld.me/?url={url}",
  "https://whateverorigin.org/get?url={url}",
  "https://api.scraperapi.com/?api_key=demo&url={url}",
  "https://cors-proxy.htmldriven.com/?url={url}",
  "https://bird.ioliu.cn/v1/?url={url}",
  "https://cors.eu.org/{raw}",
  "https://cors.archive.org/{raw}",
  "https://cors.zeldadev.org/{raw}",
  "https://cors.kato.im/{raw}",
  "https://cors.jsonld.com/{raw}",
  "https://cors.deno.dev/{raw}",
  "https://cors-proxy.fringe.zone/{raw}",
  "https://cors-solvers.herokuapp.com/{raw}",
  "https://cors-server.herokuapp.com/{raw}",
  "https://cors-get-only.herokuapp.com/{raw}",
  "https://cors-in-a-box.herokuapp.com/{raw}",
  "https://cors-proxy-server.herokuapp.com/{raw}",
  "https://my-cors-proxy.herokuapp.com/{raw}",
  "https://simple-cors-proxy.herokuapp.com/{raw}",
  "https://node-cors-proxy.herokuapp.com/{raw}",
  "https://express-cors-proxy.herokuapp.com/{raw}",
  "https://fast-cors-proxy.herokuapp.com/{raw}",
  "https://free-cors-proxy.herokuapp.com/{raw}",
  "https://public-cors-proxy.herokuapp.com/{raw}",
  "https://open-cors-proxy.herokuapp.com/{raw}",
  "https://super-cors-proxy.herokuapp.com/{raw}",
  "https://ultra-cors-proxy.herokuapp.com/{raw}",
  "https://turbo-cors-proxy.herokuapp.com/{raw}",
  "https://edge-cors-proxy.herokuapp.com/{raw}",
  "https://worker-cors-proxy.herokuapp.com/{raw}",
  "https://cf-cors-proxy.herokuapp.com/{raw}",
  "https://deno-cors-proxy.herokuapp.com/{raw}",
  "https://bun-cors-proxy.herokuapp.com/{raw}",
  "https://fly-cors-proxy.herokuapp.com/{raw}",
  "https://render-cors-proxy.herokuapp.com/{raw}",
  "https://railway-cors-proxy.herokuapp.com/{raw}",
  "https://koyeb-cors-proxy.herokuapp.com/{raw}",
  "https://glitch-cors-proxy.herokuapp.com/{raw}",
  "https://replit-cors-proxy.herokuapp.com/{raw}",
  "https://vercel-cors-proxy.herokuapp.com/{raw}",
  "https://netlify-cors-proxy.herokuapp.com/{raw}",
];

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
      "Content-Type, Authorization, X-Requested-With, X-Target-Origin, X-Target-Referer, X-Naproxide-Mode",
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

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/api/health", (_req, res) => {
  res.status(200).json({
    service: "naproxide",
    status: "ok",
    turboEndpointsCount: TURBO_UNBLOCKERS.length,
  });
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
  if (!cleaned || cleaned.startsWith("#") || SKIP_SCHEME_RE.test(cleaned)) {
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

function buildClientRuntimeHook(upstreamUrl) {
  const safeUpstream = JSON.stringify(upstreamUrl);
  return `<script data-naproxide-hook="1">
(() => {
  const UPSTREAM_BASE = ${safeUpstream};
  const origin = window.location.origin;
  const cache = new Map();

  function getMode() {
    try {
      if (window.parent && window.parent !== window && window.parent.__NAPROXIDE_MODE__) {
        return window.parent.__NAPROXIDE_MODE__;
      }
      return localStorage.getItem("naproxide_mode") || "standard";
    } catch {
      return "standard";
    }
  }

  function appendModeParam(urlStr) {
    if (getMode() !== "turbo") return urlStr;
    try {
      const u = new URL(urlStr, origin);
      if (u.pathname.startsWith("/s/") && !u.searchParams.has("turbo")) {
        u.searchParams.set("turbo", "1");
      }
      return u.toString();
    } catch {
      return urlStr;
    }
  }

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
    const mode = getMode();
    const cacheKey = mode + "\\0" + input;
    const hit = cache.get(cacheKey);
    if (hit !== undefined) return hit;

    const raw = input.trim();
    if (!raw) {
      cache.set(cacheKey, input);
      return input;
    }
    if (raw.startsWith("/s/")) {
      const out = appendModeParam(origin + raw);
      if (cache.size < 4000) cache.set(cacheKey, out);
      return out;
    }
    const resolved = resolveUpstream(raw);
    const out = resolved ? appendModeParam(origin + "/s/" + toB64Url(resolved)) : input;
    if (cache.size < 4000) cache.set(cacheKey, out);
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
    if (!el || !el.getAttributeNames) return;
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
        return origFn(state, title, appendModeParam("/s/" + toB64Url(resolved)));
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
  const keys = Object.keys(reqQuery).filter((k) => k !== "turbo");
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

function buildUnblockerUrl(template, targetUrl) {
  return template
    .replace("{url}", encodeURIComponent(targetUrl))
    .replace("{raw}", targetUrl);
}

async function unwrapUnblockerPayload(rawText, contentType) {
  if (contentType.includes("application/json")) {
    try {
      const parsed = JSON.parse(rawText);
      if (typeof parsed.contents === "string" && parsed.contents.length > 0) {
        return { text: parsed.contents, isHtml: parsed.contents.includes("<") };
      }
      if (typeof parsed.data === "string" && parsed.data.length > 0) {
        return { text: parsed.data, isHtml: parsed.data.includes("<") };
      }
    } catch {
      // Fall through to raw text
    }
  }
  return {
    text: rawText,
    isHtml: contentType.includes("text/html") || /<!doctype html|<html/i.test(rawText),
  };
}

function isGoodResponse(status, buf) {
  if (status >= 200 && status < 300 && buf && buf.length > 150) {
    return true;
  }
  return false;
}

async function runTurboFallback(targetUrl, forwardHeaders) {
  for (const template of TURBO_UNBLOCKERS) {
    const endpointUrl = buildUnblockerUrl(template, targetUrl);
    try {
      const resp = await fetch(endpointUrl, {
        method: "GET",
        headers: {
          "User-Agent": forwardHeaders["User-Agent"],
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        },
        redirect: "follow",
        signal: AbortSignal.timeout(TURBO_HOP_TIMEOUT_MS),
      });
      if (!resp.ok) continue;

      const buf = Buffer.from(await resp.arrayBuffer());
      if (!isGoodResponse(resp.status, buf)) continue;

      const ct = (resp.headers.get("content-type") || "").toLowerCase();
      if (ct.includes("application/json")) {
        const unwrapped = await unwrapUnblockerPayload(buf.toString("utf8"), ct);
        if (unwrapped.text && unwrapped.text.length > 150) {
          return {
            ok: true,
            status: 200,
            contentType: unwrapped.isHtml ? "text/html; charset=utf-8" : "text/plain; charset=utf-8",
            buffer: Buffer.from(unwrapped.text, "utf8"),
            source: endpointUrl,
          };
        }
        continue;
      }

      return {
        ok: true,
        status: resp.status,
        contentType: ct || "text/html; charset=utf-8",
        buffer: buf,
        source: endpointUrl,
      };
    } catch {
      // Move quickly to next CORS unblocker on timeout or network error
    }
  }
  return { ok: false };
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
    return res.status(400).json({ error: "Only http and https are allowed" });
  }

  const isTurbo =
    req.header("x-naproxide-mode") === "turbo" || req.query?.turbo === "1";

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
    signal: AbortSignal.timeout(DIRECT_TIMEOUT_MS),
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

    // If Turbo mode is enabled and direct fetch failed or looks blocked, run CORS unblockers
    const looksBlockedOrFailed =
      !upstream.ok ||
      bodyBuffer.length < 150 ||
      /captcha|access denied|robot check|unusual traffic/i.test(
        bodyBuffer.slice(0, 4000).toString("utf8")
      );

    if (isTurbo && req.method === "GET" && looksBlockedOrFailed) {
      const turboResult = await runTurboFallback(parsed.toString(), forwardHeaders);
      if (turboResult.ok) {
        res.status(turboResult.status);
        res.setHeader("Content-Type", turboResult.contentType);
        res.setHeader("X-Naproxide-Engine", "turbo-cors");
        if (turboResult.contentType.includes("text/html")) {
          return res.send(rewriteHtml(turboResult.buffer.toString("utf8"), effectiveUrl));
        }
        if (turboResult.contentType.includes("text/css")) {
          return res.send(rewriteCss(turboResult.buffer.toString("utf8"), effectiveUrl));
        }
        return res.send(turboResult.buffer);
      }
    }

    res.status(upstream.status);
    res.setHeader("X-Naproxide-Engine", isTurbo ? "turbo-direct" : "standard");
    for (const [key, value] of upstream.headers.entries()) {
      if (!BLOCKED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    }

    if (contentType.includes("text/html")) {
      return res.send(rewriteHtml(bodyBuffer.toString("utf8"), effectiveUrl));
    }

    if (contentType.includes("text/css")) {
      return res.send(rewriteCss(bodyBuffer.toString("utf8"), effectiveUrl));
    }

    return res.send(bodyBuffer);
  } catch (err) {
    if (isTurbo && req.method === "GET") {
      const turboResult = await runTurboFallback(parsed.toString(), forwardHeaders);
      if (turboResult.ok) {
        res.status(turboResult.status);
        res.setHeader("Content-Type", turboResult.contentType);
        res.setHeader("X-Naproxide-Engine", "turbo-cors");
        if (turboResult.contentType.includes("text/html")) {
          return res.send(rewriteHtml(turboResult.buffer.toString("utf8"), parsed.toString()));
        }
        return res.send(turboResult.buffer);
      }
    }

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
