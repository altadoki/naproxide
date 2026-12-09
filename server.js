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
app.use((req, res, next) => {
  setCorsHeaders(res);
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

// Serve Naproxide UI on /
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Status route
app.get("/api/health", (req, res) => {
  res.status(200).json({
    service: "naproxide",
    status: "ok",
    usage: "GET or POST /proxy?url=https://...",
  });
});

function toProxyUrl(rawUrl, baseUrl) {
  if (!rawUrl) return rawUrl;
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    /^(javascript|data|mailto|tel|blob):/i.test(trimmed)
  ) {
    return rawUrl;
  }

  try {
    const resolved = new URL(trimmed, baseUrl).toString();
    if (!/^https?:/i.test(resolved)) return rawUrl;
    return `/proxy?url=${encodeURIComponent(resolved)}`;
  } catch {
    return rawUrl;
  }
}

function rewriteCssUrls(css, baseUrl) {
  return css.replace(/url\(\s*(['"]?)([^'"()]+)\1\s*\)/gi, (match, quote, urlVal) => {
    const proxied = toProxyUrl(urlVal, baseUrl);
    if (proxied === urlVal) return match;
    return `url(${quote}${proxied}${quote})`;
  });
}

function createBridgeScript(targetUrl) {
  const safeTarget = JSON.stringify(targetUrl);
  return `<script>
(function() {
  const currentTargetUrl = ${safeTarget};

  try {
    window.parent.postMessage({ type: "naproxide:navigated", url: currentTargetUrl }, "*");
  } catch (_) {}

  function resolveToProxy(input) {
    if (!input || typeof input !== "string") return input;
    const trimmed = input.trim();
    if (!trimmed || trimmed.startsWith("#") || /^(javascript|data|mailto|tel|blob):/i.test(trimmed)) {
      return input;
    }
    if (trimmed.startsWith("/proxy?url=")) return trimmed;
    try {
      const abs = new URL(trimmed, currentTargetUrl).toString();
      if (!/^https?:/i.test(abs)) return input;
      return "/proxy?url=" + encodeURIComponent(abs);
    } catch (_) {
      return input;
    }
  }

  // Intercept link clicks so every page navigation goes through /proxy
  document.addEventListener("click", (e) => {
    const anchor = e.target.closest("a[href]");
    if (!anchor) return;
    const href = anchor.getAttribute("href");
    const proxied = resolveToProxy(href);
    if (proxied && proxied !== href) {
      e.preventDefault();
      window.location.href = proxied;
    }
  }, true);

  // Intercept form submissions
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const action = form.getAttribute("action") || currentTargetUrl;
    const proxiedAction = resolveToProxy(action);
    if (proxiedAction) {
      form.setAttribute("action", proxiedAction);
    }
  }, true);

  // Route native fetch() calls through /proxy when needed
  if (typeof window.fetch === "function") {
    const origFetch = window.fetch.bind(window);
    window.fetch = function(input, init) {
      if (typeof input === "string") {
        return origFetch(resolveToProxy(input), init);
      }
      if (input && typeof input.url === "string") {
        const proxiedUrl = resolveToProxy(input.url);
        if (proxiedUrl !== input.url) {
          return origFetch(new Request(proxiedUrl, input), init);
        }
      }
      return origFetch(input, init);
    };
  }
})();
</script>`;
}

function rewriteHtml(html, baseUrl) {
  // Rewrite inline style url(...)
  let out = rewriteCssUrls(html, baseUrl);

  // Rewrite common HTML attributes that load pages/assets
  out = out.replace(
    /\b(href|src|action|poster|data)=(["'])([^"']*)\2/gi,
    (match, attr, quote, val) => {
      const proxied = toProxyUrl(val, baseUrl);
      return `${attr}=${quote}${proxied}${quote}`;
    }
  );

  const bridge = createBridgeScript(baseUrl);
  if (/<head(\s[^>]*)?>/i.test(out)) {
    out = out.replace(/<head(\s[^>]*)?>/i, (m) => `${m}\n${bridge}`);
  } else {
    out = `${bridge}\n${out}`;
  }

  return out;
}

// Main proxy route
app.all("/proxy", async (req, res) => {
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
    "User-Agent":
      req.header("user-agent") ||
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    Accept: req.header("accept") || "*/*",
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
    redirect: "follow",
  };

  if (!["GET", "HEAD"].includes(req.method) && req.body !== undefined) {
    fetchOptions.body =
      typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  }

  try {
    const upstream = await fetch(parsed.toString(), fetchOptions);
    const finalUrl = upstream.url || parsed.toString();
    const contentType =
      upstream.headers.get("content-type") || "application/octet-stream";

    res.set("Content-Type", contentType);
    // Intentionally do not forward X-Frame-Options or CSP frame-ancestors

    if (contentType.includes("text/html")) {
      const rawHtml = await upstream.text();
      return res.status(upstream.status).send(rewriteHtml(rawHtml, finalUrl));
    }

    if (contentType.includes("text/css")) {
      const rawCss = await upstream.text();
      return res.status(upstream.status).send(rewriteCssUrls(rawCss, finalUrl));
    }

    const buffer = Buffer.from(await upstream.arrayBuffer());
    return res.status(upstream.status).send(buffer);
  } catch (err) {
    return res.status(502).json({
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
