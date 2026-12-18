import express from "express";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { getProxyDispatcher, getSodiumDispatcher } from "./sodium/index.js";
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
    .replace(/&#38;/gi, "&")
    .replace(/&quot;/gi, '"');
}

function normalizeInputRef(rawRef) {
  const cleaned = decodeHtmlEntities(rawRef.trim());
  return cleaned.startsWith("//") ? `https:${cleaned}` : cleaned;
}

function toProxyUrl(rawRef, baseUrl, proxyOrigin = "") {
  if (!rawRef) return rawRef;
  const cacheKey = `${proxyOrigin}\0${baseUrl}\0${rawRef}`;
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
      `${proxyOrigin}/s/${encodeTargetParam(resolved)}`
    );
  } catch {
    return cacheSet(PROXY_URL_CACHE, cacheKey, rawRef);
  }
}

function rewriteSrcset(srcsetValue, baseUrl, proxyOrigin = "") {
  return srcsetValue
    .split(",")
    .map((entry) => {
      const part = entry.trim();
      if (!part) return part;
      const spaceIdx = part.search(/\s/);
      if (spaceIdx === -1) return toProxyUrl(part, baseUrl, proxyOrigin);
      const urlPart = part.slice(0, spaceIdx);
      const descPart = part.slice(spaceIdx);
      return `${toProxyUrl(urlPart, baseUrl, proxyOrigin)}${descPart}`;
    })
    .join(", ");
}

function rewriteCss(cssText, baseUrl, proxyOrigin = "") {
  CSS_URL_RE.lastIndex = 0;
  CSS_IMPORT_RE.lastIndex = 0;
  return cssText
    .replace(CSS_URL_RE, (_full, quote, urlVal) => {
      return `url(${quote}${toProxyUrl(urlVal, baseUrl, proxyOrigin)}${quote})`;
    })
    .replace(CSS_IMPORT_RE, (_full, quote, urlVal) => {
      return `@import ${quote}${toProxyUrl(urlVal, baseUrl)}${quote}`;
    });
}

function escapeXml(value) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function rewriteXml(xmlText, baseUrl, proxyOrigin = "") {
  const attributePattern = /(\s(?:href|src|action|poster|uri|url)\s*=\s*)(["'])([\s\S]*?)\2/gi;
  const textUrlPattern = /(<(?:[\w.-]+:)?(?:loc|link)\b[^>]*>)([\s\S]*?)(<\/(?:[\w.-]+:)?(?:loc|link)\s*>)/gi;

  let rewritten = xmlText.replace(attributePattern, (_full, prefix, quote, value) => {
    const raw = value.trim();
    if (!raw || raw.startsWith("#") || /^(data:|mailto:|tel:)/i.test(raw)) {
      return _full;
    }
    const leading = value.match(/^\s*/)?.[0] || "";
    const trailing = value.match(/\s*$/)?.[0] || "";
    const proxied = toProxyUrl(raw, baseUrl, proxyOrigin);
    return prefix + quote + escapeXml(leading + proxied + trailing) + quote;
  });

  rewritten = rewritten.replace(textUrlPattern, (_full, openTag, value, closeTag) => {
    const trimmed = value.trim();
    if (!trimmed || trimmed.startsWith("<![CDATA[") || trimmed.startsWith("#")) {
      return _full;
    }
    if (!/^(https?:|\/\/|\.\.?\/)/i.test(trimmed)) return _full;
    const leading = value.match(/^\s*/)?.[0] || "";
    const trailing = value.match(/\s*$/)?.[0] || "";
    return openTag + escapeXml(leading + toProxyUrl(trimmed, baseUrl, proxyOrigin) + trailing) + closeTag;
  });

  return rewritten;
}

function isVerificationChallenge(response, htmlText) {
  if ((response.headers.get("cf-mitigated") || "").toLowerCase() === "challenge") {
    return true;
  }
  if (![403, 429, 503].includes(response.status) && !/text\/html/i.test(response.headers.get("content-type") || "")) {
    return false;
  }
  return /just a moment|challenge-platform|cf-chl-|verify you are human|checking your browser|attention required/i.test(
    htmlText.slice(0, 120000)
  );
}

function challengeNotice(targetUrl) {
  const safeUrl = escapeXml(targetUrl);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Site verification required · Naproxide</title>
<style>
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#0a0e1b;color:#edf2ff}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}
main{max-width:560px;padding:34px;border:1px solid #293653;border-radius:20px;background:#111a2c;box-shadow:0 24px 80px #0008}
h1{margin:0 0 12px;font-size:26px}p{color:#aab7d1;line-height:1.65}
a{display:inline-block;margin-top:12px;padding:12px 17px;border-radius:12px;background:#a9c8ff;color:#091224;text-decoration:none;font-weight:700}
small{display:block;margin-top:22px;color:#8290aa}
</style>
</head>
<body><main>
<h1>This site requires verification</h1>
<p>The website returned an anti-bot or browser verification page. Naproxide cannot complete or bypass that check, and changing the page would likely break the site's verification.</p>
<p>If you have permission to access the site, try opening it directly in your browser or use an official API or an allowlisted integration.</p>
<a href="${safeUrl}" target="_blank" rel="noopener noreferrer">Open the original website</a>
<small>Naproxide · Verification notice</small>
</main></body>
</html>`;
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

  function isLocalProxyUrl(input) {
    try {
      const parsed = new URL(input, origin);
      return parsed.origin === origin && /^\\/(s|sodium)\\//.test(parsed.pathname);
    } catch {
      return false;
    }
  }

  function resolveProxy(input) {
    if (!input || typeof input !== "string") return input;
    if (isLocalProxyUrl(input)) return input;
    const hit = cache.get(input);
    if (hit !== undefined) return hit;

    const raw = input.trim();
    if (!raw || raw.startsWith("/s/") || raw.startsWith("/sodium/")) {
      cache.set(input, input);
      return input;
    }
    const resolved = resolveUpstream(raw);
    const out = resolved ? origin + "/s/" + toB64Url(resolved) : input;
    if (cache.size < 4000) cache.set(input, out);
    return out;
  }

  function resolveApiProxy(input) {
    if (typeof input === "string" && isLocalProxyUrl(input)) return input;
    const resolved = resolveUpstream(input);
    if (!resolved) return input;
    try {
      const sameSite = new URL(resolved).origin === new URL(UPSTREAM_BASE).origin;
      return sameSite
        ? origin + "/sodium/" + toB64Url(resolved)
        : resolveProxy(input);
    } catch {
      return resolveProxy(input);
    }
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
  if ("scrollRestoration" in history) history.scrollRestoration = "auto";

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
      return origFetch(resolveApiProxy(input.toString()), init);
    }
    if (input && typeof input === "object" && "url" in input) {
      return origFetch(new Request(resolveApiProxy(input.url), input), init);
    }
    return origFetch(input, init);
  };

  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    return origOpen.call(this, method, resolveApiProxy(url), ...rest);
  };

  if (window.EventSource) {
    const OriginalEventSource = window.EventSource;
    function RoutedEventSource(url, options) {
      return new OriginalEventSource(resolveApiProxy(String(url)), options);
    }
    RoutedEventSource.prototype = OriginalEventSource.prototype;
    Object.setPrototypeOf(RoutedEventSource, OriginalEventSource);
    window.EventSource = RoutedEventSource;
  }

  if (navigator.sendBeacon) {
    const originalSendBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(url, data) {
      return originalSendBeacon(resolveApiProxy(String(url)), data);
    };
  }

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

  function collectFormEntries(form, submitter) {
    let data;
    try {
      data = submitter ? new FormData(form, submitter) : new FormData(form);
    } catch {
      data = new FormData(form);
    }

    const entries = Array.from(data.entries())
      .filter(([name, value]) => name && typeof value === "string");

    if (submitter && submitter.name && !entries.some(([name, value]) =>
      name === submitter.name && value === String(submitter.value || "")
    )) {
      entries.push([submitter.name, String(submitter.value || "")]);
    }

    if (entries.length) return entries;

    for (const control of Array.from(form.elements || [])) {
      if (!control.name || control.disabled) continue;
      const type = (control.type || "").toLowerCase();
      if ((type === "checkbox" || type === "radio") && !control.checked) continue;
      if (["button", "submit", "reset", "image", "file"].includes(type)) {
        if (control !== submitter) continue;
      }

      if (control.tagName === "SELECT" && control.multiple) {
        for (const option of Array.from(control.options)) {
          if (option.selected && !option.disabled) entries.push([control.name, option.value]);
        }
      } else if (control.value !== undefined) {
        entries.push([control.name, String(control.value)]);
      }
    }

    return entries;
  }

  function handleFormNavigation(form, submitter = null) {
    const method = (form.getAttribute("method") || "GET").toUpperCase();
    const rawAction = form.getAttribute("action") || UPSTREAM_BASE;
    const baseTarget = resolveUpstream(rawAction) || UPSTREAM_BASE;

    if (method === "GET") {
      const targetUrl = new URL(baseTarget);
      const entries = collectFormEntries(form, submitter);
      const submittedKeys = new Set(entries.map(([key]) => key));

      for (const key of submittedKeys) {
        targetUrl.searchParams.delete(key);
      }
      for (const [key, value] of entries) {
        targetUrl.searchParams.append(key, value);
      }

      const fullTarget = targetUrl.toString();
      reportUrl(fullTarget);
      window.location.assign(resolveProxy(fullTarget));
      return true;
    }

    form.setAttribute("action", resolveApiProxy(baseTarget));
    return false;
  }

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (form instanceof HTMLFormElement && handleFormNavigation(form, e.submitter || null)) {
      e.preventDefault();
    }
  }, true);

  const origFormSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function() {
    if (handleFormNavigation(this, null)) return;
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

  const pendingElements = new Set();
  const pendingRoots = new Set();
  let rafId = 0;

  function flushPending() {
    rafId = 0;

    for (const root of pendingRoots) {
      if (!root.isConnected) continue;
      pendingElements.add(root);
      if (root.querySelectorAll) {
        const kids = root.querySelectorAll("[src],[href],[poster],[srcset],[data-src],[data-srcset],[data-original],[data-bg]");
        for (let i = 0; i < kids.length; i++) pendingElements.add(kids[i]);
      }
    }
    pendingRoots.clear();

    const batch = Array.from(pendingElements).slice(0, 180);
    for (const node of batch) {
      pendingElements.delete(node);
      if (node.isConnected) rewriteElementAttrs(node);
    }

    if (pendingElements.size || pendingRoots.size) {
      rafId = requestAnimationFrame(flushPending);
    }
  }

  function scheduleElement(node) {
    if (!node || node.nodeType !== 1) return;
    pendingElements.add(node);
    if (!rafId) rafId = requestAnimationFrame(flushPending);
  }

  function scheduleSubtree(node) {
    if (!node || node.nodeType !== 1) return;
    pendingRoots.add(node);
    if (!rafId) rafId = requestAnimationFrame(flushPending);
  }

  const observer = new MutationObserver((mutations) => {
    for (let i = 0; i < mutations.length; i++) {
      const mutation = mutations[i];
      if (mutation.type === "attributes") {
        scheduleElement(mutation.target);
      } else {
        const added = mutation.addedNodes;
        for (let j = 0; j < added.length; j++) scheduleSubtree(added[j]);
      }
    }
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: [
      "src", "href", "poster", "action", "xlink:href",
      "srcset", "data-src", "data-srcset", "data-lazy-src",
      "data-original", "data-bg", "data-image", "data-hero", "data-poster",
    ],
  });

  function scheduleRewrite(node) {
    scheduleSubtree(node);
  }


  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => scheduleRewrite(document.documentElement), { once: true });
  } else {
    scheduleRewrite(document.documentElement);
  }
})();
</script>`;
}

function rewriteHtml(htmlText, baseUrl, proxyOrigin = "") {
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
        `${prefix}${quote}${toProxyUrl(val, baseUrl, proxyOrigin)}${quote}`
    )
    .replace(URL_ATTR_RE, (_full, attrPrefix, quote, urlVal) => {
      return `${attrPrefix}${quote}${toProxyUrl(urlVal, effectiveBase, proxyOrigin)}${quote}`;
    })
    .replace(SRCSET_ATTR_RE, (_full, attrPrefix, quote, srcsetVal) => {
      return `${attrPrefix}${quote}${rewriteSrcset(srcsetVal, effectiveBase, proxyOrigin)}${quote}`;
    })
    .replace(STYLE_ATTR_RE, (_full, attrPrefix, quote, styleVal) => {
      return `${attrPrefix}${quote}${rewriteCss(styleVal, effectiveBase, proxyOrigin)}${quote}`;
    })
    .replace(STYLE_TAG_RE, (_full, openTag, cssBlock, closeTag) => {
      return `${openTag}${rewriteCss(cssBlock, effectiveBase, proxyOrigin)}${closeTag}`;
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

function isPublicAddress(address) {
  const ip = address.toLowerCase().split("%")[0];
  const version = isIP(ip);
  if (version === 4) {
    const octets = ip.split(".").map(Number);
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || b === 0)) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return false;
    if (a === 203 && b === 0) return false;
    return true;
  }
  if (version === 6) {
    if (ip === "::" || ip === "::1" || ip.startsWith("fe80:") ||
        ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("ff")) return false;
    return ip.startsWith("2") || ip.startsWith("3");
  }
  return false;
}

const DNS_CACHE = new Map();
const DNS_LOOKUPS = new Map();
const DNS_CACHE_TTL = 30000;
const MAX_DNS_CACHE = 256;

async function getValidatedAddresses(hostname) {
  const now = Date.now();
  const cached = DNS_CACHE.get(hostname);
  if (cached && cached.expiresAt > now) {
    DNS_CACHE.delete(hostname);
    DNS_CACHE.set(hostname, cached);
    return cached.addresses;
  }

  const pending = DNS_LOOKUPS.get(hostname);
  if (pending) return pending;

  const lookupPromise = lookup(hostname, { all: true, verbatim: true })
    .then((addresses) => {
      if (!addresses.length || addresses.some(({ address }) => !isPublicAddress(address))) {
        throw new Error("Destination resolves to a private or reserved network");
      }

      if (DNS_CACHE.size >= MAX_DNS_CACHE) {
        DNS_CACHE.delete(DNS_CACHE.keys().next().value);
      }
      DNS_CACHE.set(hostname, { addresses, expiresAt: Date.now() + DNS_CACHE_TTL });
      return addresses;
    })
    .finally(() => DNS_LOOKUPS.delete(hostname));

  DNS_LOOKUPS.set(hostname, lookupPromise);
  return lookupPromise;
}

async function getTargetDispatcher(target, sodium) {
  if (!["http:", "https:"].includes(target.protocol)) {
    throw new Error("Only public HTTP and HTTPS destinations are allowed");
  }

  const hostname = target.hostname.replace("[", "").replace("]", "").toLowerCase();
  if (hostname === "localhost" || hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    throw new Error("Private network destinations are not allowed");
  }

  if (isIP(hostname)) {
    if (!isPublicAddress(hostname)) {
      throw new Error("Private network destinations are not allowed");
    }
    return undefined;
  }

  const addresses = await getValidatedAddresses(hostname);
  return sodium
    ? getSodiumDispatcher(hostname, addresses)
    : getProxyDispatcher(hostname, addresses);
}

async function readTextBody(response) {
  return Buffer.from(await response.arrayBuffer()).toString("utf8");
}

function getProxyOrigin(req) {
  const hostHeader = req.headers["x-forwarded-host"] || req.headers.host || "";
  const protoHeader = req.headers["x-forwarded-proto"] || "https";
  const host = String(hostHeader).split(",")[0].trim();
  const protocol = String(protoHeader).split(",")[0].trim().toLowerCase();

  if (!host || !["http", "https"].includes(protocol)) return "";
  try {
    const parsed = new URL(protocol + "://" + host);
    if (parsed.username || parsed.password || parsed.pathname !== "/") return "";
    return parsed.origin;
  } catch {
    return "";
  }
}

async function handleProxyRequest(req, res, rawTargetUrl, { sodium = false } = {}) {
  if (!rawTargetUrl) return res.status(400).json({ error: "Missing target URL" });

  let target;
  try {
    target = new URL(normalizeInputRef(rawTargetUrl));
  } catch (err) {
    return res.status(400).json({ error: err.message || "Invalid or blocked URL" });
  }

  const forwardHeaders = {
    "User-Agent": req.header("user-agent") ||
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    Accept: req.header("accept") || "*/*",
    "Accept-Language": req.header("accept-language") || "en-US,en;q=0.9",
    Referer: target.origin + "/",
  };

  for (const h of ["content-type", "authorization", "range", "if-none-match", "if-modified-since", "last-event-id"]) {
    const value = req.header(h);
    if (value) forwardHeaders[h] = value;
  }
  const targetOrigin = req.header("x-target-origin");
  if (targetOrigin) forwardHeaders.Origin = targetOrigin;
  const targetReferer = req.header("x-target-referer");
  if (targetReferer) forwardHeaders.Referer = targetReferer;

  let requestBody;
  if (!["GET", "HEAD"].includes(req.method)) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (chunks.length) requestBody = Buffer.concat(chunks);
  }

  const controller = new AbortController();
  const requestedEventStream = sodium && /text\/event-stream/i.test(req.header("accept") || "");
  const timeout = requestedEventStream ? null : setTimeout(() => controller.abort(new Error("Upstream request timed out")), 30000);
  res.on("close", () => {
    if (!res.writableEnded) controller.abort(new Error("Client disconnected"));
  });

  try {
    let method = req.method;
    let body = requestBody;
    let upstream;

    for (let redirects = 0; redirects <= 5; redirects++) {
      const dispatcher = await getTargetDispatcher(target, sodium);
      upstream = await fetch(target.toString(), {
        method,
        headers: forwardHeaders,
        body: ["GET", "HEAD"].includes(method) ? undefined : body,
        redirect: "manual",
        signal: controller.signal,
        ...(dispatcher ? { dispatcher } : {}),
      });

      if (![301, 302, 303, 307, 308].includes(upstream.status)) break;
      const location = upstream.headers.get("location");
      if (!location || redirects === 5) {
        await upstream.body?.cancel();
        throw new Error("Too many redirects");
      }
      const nextTarget = new URL(location, target);
      await upstream.body?.cancel();
      if (upstream.status === 303 ||
          ((upstream.status === 301 || upstream.status === 302) && method === "POST")) {
        method = "GET";
        body = undefined;
        delete forwardHeaders["content-type"];
      }
      target = nextTarget;
    }

    const contentType = upstream.headers.get("content-type") || "";
    res.status(upstream.status);
    const blockedHeaders = new Set([
      ...BLOCKED_RESPONSE_HEADERS,
      "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
      "te", "trailer", "upgrade", "set-cookie",
    ]);
    for (const [key, value] of upstream.headers.entries()) {
      if (!blockedHeaders.has(key.toLowerCase())) res.setHeader(key, value);
    }

    res.setHeader("X-Content-Type-Options", "nosniff");
    if (contentType.includes("text/event-stream")) {
      res.setHeader("Cache-Control", "no-cache, no-transform");
      res.setHeader("X-Accel-Buffering", "no");
    }
    const safeToCache =
      req.method === "GET" &&
      !req.header("authorization") &&
      !upstream.headers.has("set-cookie") &&
      !upstream.headers.has("vary");

    if (!upstream.headers.has("cache-control") && safeToCache) {
      const isStaticAsset =
        contentType.startsWith("image/") ||
        contentType.includes("text/css") ||
        contentType.includes("javascript") ||
        contentType.includes("font/");
      if (isStaticAsset) {
        res.setHeader("Cache-Control", "public, max-age=300, stale-while-revalidate=3600");
      } else if (contentType.includes("text/html")) {
        res.setHeader("Cache-Control", "private, max-age=15, stale-while-revalidate=30");
      }
    }

    if (method === "HEAD" || upstream.status === 204 || upstream.status === 304) {
      await upstream.body?.cancel();
      return res.end();
    }
    if (contentType.includes("text/html")) {
      const html = await readTextBody(upstream);
      if (isVerificationChallenge(upstream, html)) {
        res.status(403);
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        return res.send(challengeNotice(upstream.url || target.toString()));
      }
      return res.send(rewriteHtml(html, upstream.url || target.toString(), getProxyOrigin(req)));
    }
    if (contentType.includes("text/css")) {
      const css = await readTextBody(upstream);
      return res.send(rewriteCss(css, upstream.url || target.toString(), getProxyOrigin(req)));
    }
    if (contentType.includes("xml") || contentType.includes("+xml")) {
      const xml = await readTextBody(upstream);
      res.setHeader("Content-Type", contentType || "application/xml");
      return res.send(rewriteXml(xml, upstream.url || target.toString(), getProxyOrigin(req)));
    }

    if (!upstream.body) return res.end();
    const reader = upstream.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!res.write(Buffer.from(value))) {
          await new Promise((resolve) => res.once("drain", resolve));
        }
      }
      return res.end();
    } finally {
      reader.releaseLock();
    }
  } catch (err) {
    if (res.headersSent) return res.destroy(err);
    const timedOut = controller.signal.aborted;
    return res.status(timedOut ? 504 : 502).json({
      error: timedOut ? "Upstream request timed out or was cancelled" : "Failed to fetch target URL",
      details: err.message,
    });
  } finally {
    if (timeout) clearTimeout(timeout);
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

app.all("/sodium/:encoded", async (req, res) => {
  const decodedUrl = decodeTargetParam(req.params.encoded);
  if (!decodedUrl) {
    return res.status(400).json({ error: "Invalid encoded target" });
  }
  const mergedUrl = attachIncomingQueryParams(decodedUrl, req.query);
  return handleProxyRequest(req, res, mergedUrl, { sodium: true });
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
