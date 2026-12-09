const ACTIVE_TARGETS = new Map();

function encodeBase64Url(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64Url(encoded) {
  if (!encoded || typeof encoded !== "string") return null;
  let base64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("message", (event) => {
  const data = event.data || {};
  const clientId = event.source && event.source.id;

  if (data.type === "SET_TARGET" && data.targetUrl) {
    if (clientId) {
      ACTIVE_TARGETS.set(clientId, data.targetUrl);
    }
    ACTIVE_TARGETS.set("__latest__", data.targetUrl);
  } else if (data.type === "CLEAR_TARGET") {
    if (clientId) ACTIVE_TARGETS.delete(clientId);
    ACTIVE_TARGETS.delete("__latest__");
  }
});

function getUpstreamBase(request, clientId) {
  const headerTarget = request.headers.get("x-naproxide-target");
  if (headerTarget) return headerTarget;

  const url = new URL(request.url);
  const match = url.pathname.match(/^\/s\/([^/]+)/);
  if (match) {
    const decoded = decodeBase64Url(match[1]);
    if (decoded) return decoded;
  }

  if (clientId && ACTIVE_TARGETS.has(clientId)) {
    return ACTIVE_TARGETS.get(clientId);
  }
  return ACTIVE_TARGETS.get("__latest__") || null;
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const reqUrl = new URL(request.url);

  // Never intercept our own app routes, static files, or existing /s/ proxy calls
  if (
    reqUrl.origin !== self.location.origin ||
    reqUrl.pathname === "/" ||
    reqUrl.pathname === "/sw.js" ||
    reqUrl.pathname.startsWith("/api/") ||
    reqUrl.pathname.startsWith("/s/") ||
    reqUrl.pathname.startsWith("/proxy")
  ) {
    return;
  }

  const upstreamBase = getUpstreamBase(request, event.clientId);
  if (!upstreamBase) {
    return;
  }

  let resolvedUpstream;
  try {
    resolvedUpstream = new URL(
      `${reqUrl.pathname}${reqUrl.search}`,
      upstreamBase
    ).toString();
  } catch {
    return;
  }

  if (!/^https?:/i.test(resolvedUpstream)) {
    return;
  }

  const proxiedUrl = `${self.location.origin}/s/${encodeBase64Url(resolvedUpstream)}`;

  const forwardHeaders = new Headers(request.headers);
  forwardHeaders.set("x-naproxide-target", upstreamBase);

  const init = {
    method: request.method,
    headers: forwardHeaders,
    mode: request.mode === "navigate" ? "cors" : request.mode,
    credentials: request.credentials,
    redirect: "follow",
  };

  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.clone().body;
  }

  event.respondWith(
    fetch(proxiedUrl, init).catch(() => fetch(request))
  );
});
